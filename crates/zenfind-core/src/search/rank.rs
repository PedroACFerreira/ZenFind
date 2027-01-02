//! Bounded top-K chunk ranker, parallel sort/selection, duplicate grouping, and highlighting.

use std::cmp::Ordering;

use rayon::prelude::*;

use crate::index::{LiveEntry, MmapIndex};
use crate::query::{NameMatcher, QueryBranch, SortBy};
use crate::simd::{eq_ascii_casefold, starts_with_ascii_casefold};

/// 4-byte packed candidate handle (`bit 31 == 0` => base `EntryId`, `bit 31 == 1` => live delta index).
pub(crate) const LIVE_BIT: u32 = 1 << 31;

#[inline(always)]
pub(crate) fn cand_is_live(c: u32) -> bool {
    (c & LIVE_BIT) != 0
}

#[inline(always)]
pub(crate) fn cand_live_idx(c: u32) -> usize {
    (c & !LIVE_BIT) as usize
}

#[inline(always)]
pub(crate) fn cand_make_live(idx: usize) -> u32 {
    LIVE_BIT | (idx as u32)
}

#[inline(always)]
pub(crate) fn cand_is_dir(base: &MmapIndex, live: &[LiveEntry], c: u32) -> bool {
    if cand_is_live(c) {
        live[cand_live_idx(c)].is_dir
    } else {
        base.entries()[c as usize].is_dir()
    }
}

#[inline(always)]
pub(crate) fn cand_size(base: &MmapIndex, live: &[LiveEntry], c: u32) -> u64 {
    if !cand_is_live(c) {
        base.size_of(c)
    } else {
        live[cand_live_idx(c)].size
    }
}

#[inline(always)]
pub(crate) fn cand_mtime(base: &MmapIndex, live: &[LiveEntry], c: u32) -> i64 {
    if !cand_is_live(c) {
        base.mtime_of(c)
    } else {
        live[cand_live_idx(c)].mtime_sec
    }
}

#[inline(always)]
pub(crate) fn cand_name<'a>(base: &'a MmapIndex, live: &'a [LiveEntry], c: u32) -> &'a [u8] {
    if !cand_is_live(c) {
        base.name_bytes(c)
    } else {
        live[cand_live_idx(c)].name().as_bytes()
    }
}

pub use crate::simd::cmp_ascii_ci as cmp_bytes_ci;

#[inline(always)]
pub(crate) fn has_any_substring_boost(branches: &[QueryBranch]) -> bool {
    branches.iter().any(|b| {
        !b.unsatisfiable && matches!(b.name_must.first(), Some(NameMatcher::Substring { .. }))
    })
}

#[inline(always)]
pub(crate) fn score_entry_rec(base: &MmapIndex, id: u32, rec: &crate::format::EntryRec) -> i32 {
    -(base.name_len_of(id).min(200) as i32) * 2
        - (rec.depth as i32) * 18
        - if rec.is_hidden() { 40 } else { 0 }
}

#[inline]
fn max_branch_boost(name: &[u8], branches: &[QueryBranch]) -> i32 {
    let mut best = 0i32;
    for b in branches {
        if b.unsatisfiable {
            continue;
        }
        if let Some(NameMatcher::Substring { needle, .. }) = b.name_must.first() {
            if eq_ascii_casefold(name, needle.lower()) {
                return 1000;
            } else if best < 500 && starts_with_ascii_casefold(name, needle.lower()) {
                best = 500;
            }
        }
    }
    best
}

#[inline]
pub(crate) fn score_fields_branches(
    name: &[u8],
    depth: u8,
    is_hidden: bool,
    branches: &[QueryBranch],
) -> i32 {
    max_branch_boost(name, branches)
        - (name.len().min(200) as i32) * 2
        - (depth as i32) * 18
        - if is_hidden { 40 } else { 0 }
}

#[inline(always)]
fn score_base_id_branches(
    base: &MmapIndex,
    id: u32,
    branches: &[QueryBranch],
    sub_boost: bool,
) -> i32 {
    let rec = &base.entries()[id as usize];
    if sub_boost {
        score_fields_branches(base.name_bytes(id), rec.depth, rec.is_hidden(), branches)
    } else {
        score_entry_rec(base, id, rec)
    }
}

/// Pack `(score, mtime)` into a single monotonic `u64` key (larger = better) for fast sorting.
#[inline(always)]
fn pack_relevance_key(score: i32, mtime_u32: u32) -> u64 {
    let s = (score as i64 - i32::MIN as i64) as u64;
    (s << 32) | (mtime_u32 as u64)
}

#[inline(always)]
fn flip_ord(ord: Ordering, desc: bool) -> Ordering {
    if desc { ord.reverse() } else { ord }
}

#[inline]
pub(crate) fn cmp_base_branches(
    base: &MmapIndex,
    a: u32,
    b: u32,
    sort: SortBy,
    branches: &[QueryBranch],
) -> Ordering {
    match sort {
        SortBy::Relevance => {
            let sub_boost = has_any_substring_boost(branches);
            score_base_id_branches(base, b, branches, sub_boost)
                .cmp(&score_base_id_branches(base, a, branches, sub_boost))
                .then_with(|| base.mtime_u32_of(b).cmp(&base.mtime_u32_of(a)))
                .then_with(|| a.cmp(&b))
        }
        SortBy::NameAsc | SortBy::NameDesc => {
            let ord = cmp_bytes_ci(base.name_bytes(a), base.name_bytes(b));
            flip_ord(ord, matches!(sort, SortBy::NameDesc)).then_with(|| a.cmp(&b))
        }
        SortBy::SizeAsc | SortBy::SizeDesc => {
            let ord = base.size_of(a).cmp(&base.size_of(b));
            flip_ord(ord, matches!(sort, SortBy::SizeDesc)).then_with(|| a.cmp(&b))
        }
        SortBy::ModifiedAsc | SortBy::ModifiedDesc => {
            let ord = base.mtime_u32_of(a).cmp(&base.mtime_u32_of(b));
            flip_ord(ord, matches!(sort, SortBy::ModifiedDesc)).then_with(|| a.cmp(&b))
        }
        SortBy::PathAsc => a.cmp(&b),
        SortBy::PathDesc => b.cmp(&a),
    }
}

#[inline]
pub(crate) fn cmp_base(
    base: &MmapIndex,
    a: u32,
    b: u32,
    sort: SortBy,
    branch: &QueryBranch,
) -> Ordering {
    cmp_base_branches(base, a, b, sort, std::slice::from_ref(branch))
}

/// Split `path` into `(root_idx, relative_suffix)` matching `base.roots` ordering.
fn root_and_rel<'a>(base: &MmapIndex, path: &'a [u8]) -> (usize, &'a [u8]) {
    let mut best: Option<(usize, usize, &'a [u8])> = None;
    for (idx, root) in base.roots.iter().enumerate() {
        let r = root.path.trim_end_matches('/').as_bytes();
        if r.is_empty() {
            if path.starts_with(b"/") && best.is_none() {
                best = Some((idx, 1, &path[1..]));
            }
        } else if path == r {
            if best.is_none_or(|(_, len, _)| r.len() > len) {
                best = Some((idx, r.len(), b""));
            }
        } else if let Some(rest) = path.strip_prefix(r).and_then(|s| s.strip_prefix(b"/"))
            && best.is_none_or(|(_, len, _)| r.len() > len)
        {
            best = Some((idx, r.len(), rest));
        }
    }
    best.map_or((usize::MAX, path), |(idx, _, rel)| (idx, rel))
}

/// Compare two paths in exact `.zfn` DFS index order: root index, then component-by-component
/// with direct files preceding direct subdirectories and siblings ordered by `cmp_sibling`.
/// Must agree with base entry ids on every pair, or mixed base/live sorts are not a total order.
fn cmp_dfs_paths(
    base: &MmapIndex,
    pa: &[u8],
    a_is_dir: bool,
    pb: &[u8],
    b_is_dir: bool,
) -> Ordering {
    let (ra, mut rem_a) = root_and_rel(base, pa);
    let (rb, mut rem_b) = root_and_rel(base, pb);
    let ord = ra.cmp(&rb);
    if ord != Ordering::Equal {
        return ord;
    }
    loop {
        match (rem_a.is_empty(), rem_b.is_empty()) {
            (true, true) => return Ordering::Equal,
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            (false, false) => {}
        }
        let (seg_a, more_a, next_a) = match memchr::memchr(b'/', rem_a) {
            Some(pos) => (&rem_a[..pos], true, &rem_a[pos + 1..]),
            None => (rem_a, false, &b""[..]),
        };
        let (seg_b, more_b, next_b) = match memchr::memchr(b'/', rem_b) {
            Some(pos) => (&rem_b[..pos], true, &rem_b[pos + 1..]),
            None => (rem_b, false, &b""[..]),
        };
        if seg_a == seg_b {
            rem_a = next_a;
            rem_b = next_b;
            continue;
        }
        let a_subdir = more_a || a_is_dir;
        let b_subdir = more_b || b_is_dir;
        return match (a_subdir, b_subdir) {
            (false, true) => Ordering::Less,
            (true, false) => Ordering::Greater,
            _ => crate::index::cmp_sibling(seg_a, seg_b),
        };
    }
}

#[inline(always)]
fn cand_path_and_dir<'a>(
    base: &MmapIndex,
    live: &'a [LiveEntry],
    c: u32,
    buf: &'a mut Vec<u8>,
) -> (&'a [u8], bool) {
    if !cand_is_live(c) {
        base.reconstruct_path_bytes(c, buf);
        (buf.as_slice(), base.entries()[c as usize].is_dir())
    } else {
        let le = &live[cand_live_idx(c)];
        (le.full_path.as_bytes(), le.is_dir)
    }
}

#[inline]
pub(crate) fn cmp_cand(
    base: &MmapIndex,
    live: &[LiveEntry],
    a: u32,
    b: u32,
    sort: SortBy,
    branches: &[QueryBranch],
) -> Ordering {
    if !cand_is_live(a) && !cand_is_live(b) {
        return cmp_base_branches(base, a, b, sort, branches);
    }
    match sort {
        SortBy::Relevance => {
            let score = |c: u32| {
                if !cand_is_live(c) {
                    let e = &base.entries()[c as usize];
                    score_fields_branches(base.name_bytes(c), e.depth, e.is_hidden(), branches)
                } else {
                    let le = &live[cand_live_idx(c)];
                    score_fields_branches(le.name().as_bytes(), le.depth, le.is_hidden, branches)
                }
            };
            // Times as `pack_relevance_key` sees them, so short and long lists sort alike.
            let time = |c: u32| cand_mtime(base, live, c).clamp(0, u32::MAX as i64);
            score(b)
                .cmp(&score(a))
                .then_with(|| time(b).cmp(&time(a)))
                .then_with(|| a.cmp(&b))
        }
        SortBy::NameAsc | SortBy::NameDesc => {
            let ord = cmp_bytes_ci(cand_name(base, live, a), cand_name(base, live, b));
            flip_ord(ord, matches!(sort, SortBy::NameDesc)).then_with(|| a.cmp(&b))
        }
        SortBy::SizeAsc | SortBy::SizeDesc => {
            let ord = cand_size(base, live, a).cmp(&cand_size(base, live, b));
            flip_ord(ord, matches!(sort, SortBy::SizeDesc)).then_with(|| a.cmp(&b))
        }
        SortBy::ModifiedAsc | SortBy::ModifiedDesc => {
            let ord = cand_mtime(base, live, a).cmp(&cand_mtime(base, live, b));
            flip_ord(ord, matches!(sort, SortBy::ModifiedDesc)).then_with(|| a.cmp(&b))
        }
        SortBy::PathAsc | SortBy::PathDesc => {
            thread_local! {
                static PATH_BUFS: std::cell::RefCell<(Vec<u8>, Vec<u8>)> =
                    const { std::cell::RefCell::new((Vec::new(), Vec::new())) };
            }
            PATH_BUFS.with(|cell| {
                let (pa, pb) = &mut *cell.borrow_mut();
                let (sa, a_dir) = cand_path_and_dir(base, live, a, pa);
                let (sb, b_dir) = cand_path_and_dir(base, live, b, pb);
                let ord = cmp_dfs_paths(base, sa, a_dir, sb, b_dir);
                flip_ord(ord, matches!(sort, SortBy::PathDesc)).then_with(|| a.cmp(&b))
            })
        }
    }
}

/// Sort `cands` in place using packed parallel key sorts for large numeric/relevance sets (`>= 8k`)
/// and O(L log B + B) sorted merge for mixed base+live `PathAsc`/`PathDesc`!
pub(crate) fn sort_cands(
    base: &MmapIndex,
    live: &[LiveEntry],
    cands: &mut Vec<u32>,
    sort: SortBy,
    branches: &[QueryBranch],
    mixed_live: bool,
) {
    if cands.len() < 2 {
        return;
    }
    if matches!(sort, SortBy::PathAsc | SortBy::PathDesc) && mixed_live && cands.len() >= 64 {
        let mut live_ids: Vec<u32> = Vec::new();
        let mut base_ids: Vec<u32> = Vec::with_capacity(cands.len());
        for &c in cands.iter() {
            if cand_is_live(c) {
                live_ids.push(c);
            } else {
                base_ids.push(c);
            }
        }
        if live_ids.len().saturating_mul(8) < base_ids.len() {
            if matches!(sort, SortBy::PathAsc) {
                if !base_ids.is_sorted() {
                    if base_ids.len() >= 8_192 {
                        base_ids.par_sort_unstable();
                    } else {
                        base_ids.sort_unstable();
                    }
                }
            } else if base_ids.len() >= 8_192 {
                base_ids.par_sort_unstable_by(|a, b| b.cmp(a));
            } else {
                base_ids.sort_unstable_by(|a, b| b.cmp(a));
            }
            live_ids.sort_unstable_by(|a, b| cmp_cand(base, live, *a, *b, sort, branches));
            cands.clear();
            let mut b_cur = 0usize;
            for lid in live_ids {
                let ins = b_cur
                    + base_ids[b_cur..].partition_point(|&bid| {
                        cmp_cand(base, live, bid, lid, sort, branches) == std::cmp::Ordering::Less
                    });
                cands.extend_from_slice(&base_ids[b_cur..ins]);
                cands.push(lid);
                b_cur = ins;
            }
            cands.extend_from_slice(&base_ids[b_cur..]);
            return;
        }
    }
    if cands.len() >= 8_192 {
        fn par_sort_keyed<K: Ord + Send>(
            cands: &mut Vec<u32>,
            desc: bool,
            key_fn: impl Fn(u32) -> K + Sync,
        ) {
            let mut keyed: Vec<(K, u32)> = cands.par_iter().map(|&c| (key_fn(c), c)).collect();
            if desc {
                keyed.par_sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            } else {
                keyed.par_sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            }
            cands.clear();
            cands.extend(keyed.into_iter().map(|(_, c)| c));
        }

        let sub_boost = has_any_substring_boost(branches);
        match sort {
            SortBy::Relevance => {
                par_sort_keyed(cands, true, |c| {
                    let (sc, mt) = if !cand_is_live(c) {
                        (
                            score_base_id_branches(base, c, branches, sub_boost),
                            base.mtime_u32_of(c),
                        )
                    } else {
                        let le = &live[cand_live_idx(c)];
                        (
                            score_fields_branches(
                                le.name().as_bytes(),
                                le.depth,
                                le.is_hidden,
                                branches,
                            ),
                            le.mtime_sec.clamp(0, u32::MAX as i64) as u32,
                        )
                    };
                    pack_relevance_key(sc, mt)
                });
                return;
            }
            SortBy::SizeDesc | SortBy::SizeAsc => {
                par_sort_keyed(cands, matches!(sort, SortBy::SizeDesc), |c| {
                    cand_size(base, live, c)
                });
                return;
            }
            SortBy::ModifiedDesc | SortBy::ModifiedAsc => {
                par_sort_keyed(cands, matches!(sort, SortBy::ModifiedDesc), |c| {
                    cand_mtime(base, live, c)
                });
                return;
            }
            SortBy::PathAsc if !mixed_live => {
                cands.par_sort_unstable();
                return;
            }
            SortBy::PathDesc if !mixed_live => {
                cands.par_sort_unstable_by(|a, b| b.cmp(a));
                return;
            }
            _ => {
                cands.par_sort_unstable_by(|a, b| cmp_cand(base, live, *a, *b, sort, branches));
                return;
            }
        }
    }
    cands.sort_unstable_by(|a, b| cmp_cand(base, live, *a, *b, sort, branches));
}

pub(crate) const CHUNK_BOUND_MAX: usize = 65_536;

#[derive(Clone, Copy, Default)]
pub(crate) struct RankerSeed {
    has_cutoff: bool,
    cutoff_id: u32,
    col_cutoff: u64,
    min_rel_key: u64,
}

/// Whether `sort` lists the largest column values first.
#[inline(always)]
fn col_descending(sort: SortBy) -> bool {
    matches!(sort, SortBy::SizeDesc | SortBy::ModifiedDesc)
}

/// Sort position of an entry with column value `val`, smaller = listed earlier: the value (flipped when
/// descending), then the id that breaks ties.
#[inline(always)]
fn col_rank(desc: bool, val: u32, id: u32) -> u64 {
    ((if desc { !val } else { val } as u64) << 32) | id as u64
}

/// Tightest known bound on the last listed size or date, shared by every chunk of one ranked scan.
///
/// Each chunk publishes the [`col_rank`] of its own `k`-th best entry: `k` matches at least that good
/// exist, so an entry ranked after it can never be listed.
pub(crate) struct SharedCutoff {
    /// `u64::MAX` rules nothing out.
    rank: std::sync::atomic::AtomicU64,
    sort: SortBy,
}

impl SharedCutoff {
    /// `None` when `sort` has no column zone map or the result is not bounded.
    pub fn new(sort: SortBy, take_cap: usize) -> Option<Self> {
        let has_column = matches!(
            sort,
            SortBy::SizeDesc | SortBy::SizeAsc | SortBy::ModifiedDesc | SortBy::ModifiedAsc
        );
        (has_column && take_cap > 0 && take_cap <= CHUNK_BOUND_MAX).then(|| Self {
            rank: std::sync::atomic::AtomicU64::new(u64::MAX),
            sort,
        })
    }

    #[inline(always)]
    pub fn descending(&self) -> bool {
        col_descending(self.sort)
    }

    #[inline(always)]
    fn load(&self) -> u64 {
        self.rank.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[inline]
    fn tighten(&self, rank: u64) {
        self.rank
            .fetch_min(rank, std::sync::atomic::Ordering::Relaxed);
    }

    /// Zone map of the ranked column.
    #[inline(always)]
    pub fn blocks<'b>(&self, base: &'b MmapIndex) -> &'b [crate::format::ColBlock] {
        match self.sort {
            SortBy::SizeDesc | SortBy::SizeAsc => base.size_blocks(),
            _ => base.mtime_blocks(),
        }
    }

    /// Lanes of column block `bi` that can still be listed. A block whose best value cannot be is
    /// answered from its header alone, and one past the bound's id loses every tie too.
    #[inline(always)]
    pub fn contenders(&self, base: &MmapIndex, bi: usize, count: usize) -> u128 {
        let bound = self.load();
        if bound == u64::MAX {
            return u128::MAX;
        }
        let (mut key, id) = ((bound >> 32) as u32, bound as u32);
        if (bi << crate::format::COL_BLOCK_SHIFT) as u32 > id {
            let Some(better) = key.checked_sub(1) else {
                return 0;
            };
            key = better;
        }
        let (lo, hi) = if self.descending() {
            (!key, u32::MAX)
        } else {
            (0, key)
        };
        match self.sort {
            SortBy::SizeDesc | SortBy::SizeAsc => base.size_block_range_mask(bi, count, lo, hi),
            _ => base.mtime_block_range_mask(bi, count, lo, hi),
        }
    }
}

/// Bounded per-chunk top-K accumulator with cutoff pruning across all sort modes
/// (`Relevance` rejects deep entries from the 8-byte `EntryRec` BEFORE touching `name_offs` or `mtime`!).
pub(crate) struct ChunkRanker<'a> {
    base: &'a MmapIndex,
    entries: &'a [crate::format::EntryRec],
    size_blocks: &'a [crate::format::ColBlock],
    size_data: &'a [u8],
    mtime_blocks: &'a [crate::format::ColBlock],
    mtime_data: &'a [u8],
    branches: &'a [QueryBranch],
    sort: SortBy,
    bound_k: Option<usize>,
    prune_at: usize,
    pub(crate) count_only: bool,
    sub_boost: bool,
    /// Worst kept entry, for the name and path sorts.
    cutoff_id: u32,
    /// [`col_rank`] of the worst kept entry, for the size and date sorts.
    col_cutoff: u64,
    min_rel_key: u64,
    has_cutoff: bool,
    shared: Option<&'a SharedCutoff>,
    count: u64,
    local: Vec<u32>,
}

impl<'a> ChunkRanker<'a> {
    #[inline]
    pub fn new(
        base: &'a MmapIndex,
        branch: &'a QueryBranch,
        sort: SortBy,
        take_cap: usize,
    ) -> Self {
        Self::new_branches(base, std::slice::from_ref(branch), sort, take_cap)
    }

    #[inline]
    pub fn new_branches(
        base: &'a MmapIndex,
        branches: &'a [QueryBranch],
        sort: SortBy,
        take_cap: usize,
    ) -> Self {
        let bound_k = (take_cap > 0 && take_cap <= CHUNK_BOUND_MAX).then_some(take_cap);
        Self {
            base,
            entries: base.entries(),
            size_blocks: base.size_blocks(),
            size_data: base.size_data(),
            mtime_blocks: base.mtime_blocks(),
            mtime_data: base.mtime_data(),
            branches,
            sort,
            bound_k,
            prune_at: bound_k
                .map(|k| k.saturating_mul(4).clamp(2_048, 131_072))
                .unwrap_or(usize::MAX),
            count_only: take_cap == 0,
            sub_boost: has_any_substring_boost(branches),
            cutoff_id: 0,
            col_cutoff: u64::MAX,
            min_rel_key: 0,
            has_cutoff: false,
            shared: None,
            count: 0,
            local: Vec::new(),
        }
    }

    /// Exchange cutoffs with the other chunks of the same scan. `shared` must be for the same sort.
    #[inline]
    pub fn share_cutoff(&mut self, shared: Option<&'a SharedCutoff>) {
        self.shared = shared;
    }

    #[inline]
    pub fn apply_seed(&mut self, seed: RankerSeed) {
        if seed.has_cutoff && self.bound_k.is_some() {
            self.has_cutoff = true;
            self.cutoff_id = seed.cutoff_id;
            self.col_cutoff = seed.col_cutoff;
            self.min_rel_key = seed.min_rel_key;
        }
    }

    #[inline]
    pub fn shared_cutoff(&self) -> Option<&'a SharedCutoff> {
        self.shared
    }

    #[inline(always)]
    pub fn min_rel_score(&self) -> Option<i32> {
        self.has_cutoff
            .then(|| ((self.min_rel_key >> 32) as i64 + i32::MIN as i64) as i32)
    }

    #[inline(always)]
    pub fn add_count(&mut self, n: u64) {
        self.count += n;
    }

    #[inline(always)]
    pub fn push(&mut self, id: u32) {
        self.count += 1;
        if !self.count_only {
            self.push_kept(id);
        }
    }

    #[inline(always)]
    fn push_kept(&mut self, id: u32) {
        if let Some(shared) = self.shared {
            // Never looser than this chunk's own cutoff, which `prune_to_k` publishes.
            self.has_cutoff = true;
            self.col_cutoff = shared.load();
        }
        if self.has_cutoff {
            match self.sort {
                SortBy::ModifiedDesc | SortBy::ModifiedAsc
                    if self.misses_col_cutoff(self.mtime_blocks, self.mtime_data, id) =>
                {
                    return;
                }
                SortBy::SizeDesc | SortBy::SizeAsc
                    if self.misses_col_cutoff(self.size_blocks, self.size_data, id) =>
                {
                    return;
                }
                SortBy::Relevance => {
                    let rec = &self.entries[id as usize];
                    let min_score = ((self.min_rel_key >> 32) as i64 + i32::MIN as i64) as i32;
                    // Reject deep/hidden hits from the 8-byte `EntryRec` BEFORE touching `name_offs` or `mtime`!
                    let max_possible = -(rec.depth as i32) * 18
                        - if rec.is_hidden() { 40 } else { 0 }
                        + if self.sub_boost { 1000 } else { 0 };
                    if max_possible < min_score {
                        return;
                    }
                    let min_mt = self.min_rel_key as u32;
                    let base_sc = score_entry_rec(self.base, id, rec);
                    let sc = if self.sub_boost {
                        if base_sc + 1000 < min_score {
                            return;
                        }
                        score_fields_branches(
                            self.base.name_bytes(id),
                            rec.depth,
                            rec.is_hidden(),
                            self.branches,
                        )
                    } else {
                        base_sc
                    };
                    if sc < min_score
                        || (sc == min_score
                            && crate::format::packed_col_get(
                                self.mtime_blocks,
                                self.mtime_data,
                                id,
                            ) < min_mt)
                    {
                        return;
                    }
                }
                SortBy::NameAsc | SortBy::NameDesc
                    if cmp_base_branches(
                        self.base,
                        id,
                        self.cutoff_id,
                        self.sort,
                        self.branches,
                    ) == Ordering::Greater =>
                {
                    return;
                }
                SortBy::PathAsc if id > self.cutoff_id => return,
                SortBy::PathDesc if id < self.cutoff_id => return,
                _ => {}
            }
        }
        self.local.push(id);
        if let Some(k) = self.bound_k
            && self.local.len() >= self.prune_at
        {
            self.prune_to_k(k);
        }
    }

    /// Fold another worker's `ChunkRanker` into `self` without retaining unbounded task buffers.
    pub fn merge(&mut self, mut other: Self) {
        self.count += other.count;
        if self.count_only || other.local.is_empty() {
            return;
        }
        if self.local.is_empty() {
            self.local = other.local;
            self.has_cutoff = other.has_cutoff;
            self.cutoff_id = other.cutoff_id;
            self.col_cutoff = other.col_cutoff;
            self.min_rel_key = other.min_rel_key;
            return;
        }
        for id in other.local.drain(..) {
            self.push_kept(id);
        }
        if let Some(k) = self.bound_k
            && self.local.len() > k
        {
            self.prune_to_k(k);
        }
    }

    /// Whether `id` ranks after the worst kept entry, judged from its block header where that settles it.
    #[inline(always)]
    fn misses_col_cutoff(&self, blocks: &[crate::format::ColBlock], data: &[u8], id: u32) -> bool {
        let desc = col_descending(self.sort);
        let b = &blocks[(id as usize) >> crate::format::COL_BLOCK_SHIFT];
        let (best, worst) = if desc {
            (b.max_val, b.min_val)
        } else {
            (b.min_val, b.max_val)
        };
        col_rank(desc, best, id) > self.col_cutoff
            || (col_rank(desc, worst, id) > self.col_cutoff
                && col_rank(desc, crate::format::packed_col_get(blocks, data, id), id)
                    > self.col_cutoff)
    }

    fn prune_to_k(&mut self, k: usize) {
        if self.local.len() < k || k == 0 {
            return;
        }
        if matches!(self.sort, SortBy::Relevance) {
            let mut keyed: Vec<(u64, u32)> = self
                .local
                .iter()
                .map(|&x| {
                    let sc = score_base_id_branches(self.base, x, self.branches, self.sub_boost);
                    let mt = crate::format::packed_col_get(self.mtime_blocks, self.mtime_data, x);
                    (pack_relevance_key(sc, mt), x)
                })
                .collect();
            if keyed.len() > k {
                keyed.select_nth_unstable_by(k - 1, |a, b| {
                    b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1))
                });
            } else {
                keyed.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            }
            self.min_rel_key = keyed[k - 1].0;
            self.local.clear();
            self.local.extend(keyed[..k].iter().map(|&(_, id)| id));
            self.has_cutoff = true;
            return;
        }
        let cmp = |a: &u32, b: &u32| cmp_base_branches(self.base, *a, *b, self.sort, self.branches);
        if self.local.len() > k {
            self.local.select_nth_unstable_by(k - 1, cmp);
            self.local.truncate(k);
        } else {
            self.local.sort_unstable_by(cmp);
        }
        let worst = self.local[k - 1];
        self.has_cutoff = true;
        self.cutoff_id = worst;
        let desc = col_descending(self.sort);
        self.col_cutoff = match self.sort {
            SortBy::ModifiedDesc | SortBy::ModifiedAsc => {
                let val = crate::format::packed_col_get(self.mtime_blocks, self.mtime_data, worst);
                col_rank(desc, val, worst)
            }
            SortBy::SizeDesc | SortBy::SizeAsc => {
                let val = crate::format::packed_col_get(self.size_blocks, self.size_data, worst);
                // `u32::MAX` stands for any size from 4 GiB up, so there the id does not break the tie.
                col_rank(desc, val, if val == u32::MAX { u32::MAX } else { worst })
            }
            _ => return,
        };
        if let Some(shared) = self.shared {
            shared.tighten(self.col_cutoff);
        }
    }

    #[inline]
    pub fn finish_with_seed(mut self) -> ((u64, Vec<u32>), RankerSeed) {
        if let Some(k) = self.bound_k
            && self.local.len() >= k
            && (!self.has_cutoff || self.shared.is_some() || self.local.len() > k)
        {
            self.prune_to_k(k);
        }
        let seed = RankerSeed {
            has_cutoff: self.has_cutoff,
            cutoff_id: self.cutoff_id,
            col_cutoff: self.col_cutoff,
            min_rel_key: self.min_rel_key,
        };
        ((self.count, self.local), seed)
    }

    #[inline]
    pub fn finish(self) -> (u64, Vec<u32>) {
        self.finish_with_seed().0
    }
}

// ---------- Everything `dupe:`, `sizedupe:`, & `dmdupe:` (collision-safe parallel sort) ----------

#[inline]
fn cmp_bytes_mode(a: &[u8], b: &[u8], match_case: bool) -> Ordering {
    if match_case {
        a.cmp(b)
    } else {
        cmp_bytes_ci(a, b)
    }
}

#[inline]
fn eq_bytes_mode(a: &[u8], b: &[u8], match_case: bool) -> bool {
    if match_case {
        a == b
    } else {
        a.eq_ignore_ascii_case(b)
    }
}

#[inline]
fn sort_u64_pairs(keyed: &mut [(u64, u32)]) {
    if keyed.len() >= 8_192 {
        keyed.par_sort_unstable_by_key(|&(k, _)| k);
    } else {
        keyed.sort_unstable_by_key(|&(k, _)| k);
    }
}

fn filter_dupes_by_key<F>(cands: &mut Vec<u32>, key_fn: F)
where
    F: Fn(u32) -> Option<u64> + Sync,
{
    if cands.len() < 2 {
        cands.clear();
        return;
    }
    let mut keyed: Vec<(u64, u32)> = if cands.len() >= 8_192 {
        cands
            .par_iter()
            .filter_map(|&c| key_fn(c).map(|k| (k, c)))
            .collect()
    } else {
        cands
            .iter()
            .filter_map(|&c| key_fn(c).map(|k| (k, c)))
            .collect()
    };
    if keyed.len() < 2 {
        cands.clear();
        return;
    }
    sort_u64_pairs(&mut keyed);
    cands.clear();
    let n = keyed.len();
    for i in 0..n {
        let k = keyed[i].0;
        if (i > 0 && keyed[i - 1].0 == k) || (i + 1 < n && keyed[i + 1].0 == k) {
            cands.push(keyed[i].1);
        }
    }
}

/// The column whose repeated values `sizedupe:` or `dmdupe:` lists. A value of 0 never counts: that is
/// every folder and empty file by size, and an unknown date.
pub(crate) trait DupeColumn: Copy + Sync {
    /// Values below this are looked up in bitmaps, the few others are sorted.
    const BITMAP_CAP: u64;
    /// log2 of the values covered by each top-level directory slot (`>= PAGE_SHIFT`).
    const L1_SHIFT: u32;
    /// log2 of the values per leaf bitmap page (`>= 6`).
    const PAGE_SHIFT: u32;
    /// Values below this are first gathered per task. Must fit [`LOCAL_DUPE_WORDS`].
    const LOCAL_CAP: u64;
    const LARGEST_FIRST: SortBy;

    fn blocks(self, base: &MmapIndex) -> &[crate::format::ColBlock];
    fn unpack(self, base: &MmapIndex, bi: usize, out: &mut [u32; crate::format::COL_BLOCK_SIZE]);
    /// Column value of `id` as stored, for [`Self::exact`].
    fn stored(self, base: &MmapIndex, id: u32) -> u32;
    /// Full value of `id`, whose column holds `stored`.
    fn exact(self, base: &MmapIndex, id: u32, stored: u32) -> u64;
    fn of_live(self, le: &LiveEntry) -> u64;

    #[inline(always)]
    fn of_cand(self, base: &MmapIndex, live: &[LiveEntry], c: u32) -> u64 {
        if cand_is_live(c) {
            self.of_live(&live[cand_live_idx(c)])
        } else {
            self.exact(base, c, self.stored(base, c))
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct SizeColumn;

impl DupeColumn for SizeColumn {
    const BITMAP_CAP: u64 = 1 << 24; // 16 MiB covers >99.9% of files
    const L1_SHIFT: u32 = 24;
    const PAGE_SHIFT: u32 = 24; // all in one: sizes are spread too widely for smaller ones to pay
    const LOCAL_CAP: u64 = (LOCAL_DUPE_WORDS * 64) as u64;
    const LARGEST_FIRST: SortBy = SortBy::SizeDesc;

    #[inline(always)]
    fn blocks(self, base: &MmapIndex) -> &[crate::format::ColBlock] {
        base.size_blocks()
    }
    #[inline(always)]
    fn unpack(self, base: &MmapIndex, bi: usize, out: &mut [u32; crate::format::COL_BLOCK_SIZE]) {
        base.unpack_size_block(bi, out);
    }
    #[inline(always)]
    fn stored(self, base: &MmapIndex, id: u32) -> u32 {
        base.size_u32_of(id)
    }
    #[inline(always)]
    fn exact(self, base: &MmapIndex, id: u32, stored: u32) -> u64 {
        if stored == u32::MAX {
            base.size_of(id)
        } else {
            stored as u64
        }
    }
    #[inline(always)]
    fn of_live(self, le: &LiveEntry) -> u64 {
        if le.is_dir { 0 } else { le.size }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct MtimeColumn;

impl DupeColumn for MtimeColumn {
    const BITMAP_CAP: u64 = 1 << 32; // only a live entry can be dated past 2106
    const L1_SHIFT: u32 = 16; // 18-hour top buckets; decades without files stay unallocated
    const PAGE_SHIFT: u32 = 10; // 17-minute 256-byte leaves (~4x leaner across sparse 20-year archives)
    const LOCAL_CAP: u64 = 0; // neighbours share dates, so tasks rarely collide
    const LARGEST_FIRST: SortBy = SortBy::ModifiedDesc;

    #[inline(always)]
    fn blocks(self, base: &MmapIndex) -> &[crate::format::ColBlock] {
        base.mtime_blocks()
    }
    #[inline(always)]
    fn unpack(self, base: &MmapIndex, bi: usize, out: &mut [u32; crate::format::COL_BLOCK_SIZE]) {
        base.unpack_mtime_block(bi, out);
    }
    #[inline(always)]
    fn stored(self, base: &MmapIndex, id: u32) -> u32 {
        base.mtime_u32_of(id)
    }
    #[inline(always)]
    fn exact(self, _base: &MmapIndex, _id: u32, stored: u32) -> u64 {
        stored as u64
    }
    #[inline(always)]
    fn of_live(self, le: &LiveEntry) -> u64 {
        le.mtime_sec.max(0) as u64
    }
}

/// Sizes below 256 KiB, in 64 KiB of memory (fits L2).
const LOCAL_DUPE_WORDS: usize = 4_096;
type AtomicBits = std::sync::atomic::AtomicU64;
type RadixL2<W> = Box<[std::sync::OnceLock<Box<[W]>>]>;

/// Generic 2-level sparse radix page table parameterized by `C: DupeColumn` and word tuple `W`,
/// shared by [`ValueDupes`] (`2`-bit saturation) and [`ValueCounts`] (`3`-bit saturation).
struct RadixPages<C, W> {
    column: std::marker::PhantomData<C>,
    l1: Vec<std::sync::OnceLock<RadixL2<W>>>,
}

impl<C: DupeColumn, W: Default> RadixPages<C, W> {
    fn new() -> Self {
        let l1_len = (C::BITMAP_CAP >> C::L1_SHIFT) as usize;
        Self {
            column: std::marker::PhantomData,
            l1: std::iter::repeat_with(std::sync::OnceLock::new)
                .take(l1_len)
                .collect(),
        }
    }

    #[inline(always)]
    fn l2_idx(val: u64) -> usize {
        ((val >> C::PAGE_SHIFT) & ((1u64 << (C::L1_SHIFT - C::PAGE_SHIFT)) - 1)) as usize
    }

    #[inline(always)]
    fn word_in_page(val: u64) -> usize {
        ((val & ((1 << C::PAGE_SHIFT) - 1)) >> 6) as usize
    }

    #[inline(always)]
    fn word(&self, val: u64) -> &W {
        let l2 = self.l1[(val >> C::L1_SHIFT) as usize].get_or_init(|| {
            std::iter::repeat_with(std::sync::OnceLock::new)
                .take(1 << (C::L1_SHIFT - C::PAGE_SHIFT))
                .collect()
        });
        let page = l2[Self::l2_idx(val)].get_or_init(|| {
            std::iter::repeat_with(W::default)
                .take(1 << (C::PAGE_SHIFT - 6))
                .collect()
        });
        &page[Self::word_in_page(val)]
    }

    #[inline(always)]
    fn get_word(&self, val: u64) -> Option<&W> {
        self.l1[(val >> C::L1_SHIFT) as usize]
            .get()
            .and_then(|l2| l2[Self::l2_idx(val)].get())
            .map(|page| &page[Self::word_in_page(val)])
    }
}

/// Which values occur once and which more often, stored in a 2-level sparse radix bitmap so sparse
/// timestamp archives allocate 256-byte leaves only where files actually exist.
pub(crate) struct ValueDupes<C> {
    pages: RadixPages<C, (AtomicBits, AtomicBits)>,
    /// Repeated values from [`DupeColumn::BITMAP_CAP`] up, once finished.
    big: rustc_hash::FxHashSet<u64>,
}

/// Per-task accumulator, flushed once into [`ValueDupes`] to avoid cross-CCD atomic contention. On the
/// heap: Rayon workers have 512 KiB stacks.
pub(crate) struct ValueDupesLocal<C> {
    column: std::marker::PhantomData<C>,
    seen: Option<Box<[(u64, u64); LOCAL_DUPE_WORDS]>>,
    big: Vec<(u64, u32)>,
    small_count: u64,
}

impl<C: DupeColumn> ValueDupesLocal<C> {
    #[inline]
    pub fn new(_column: C) -> Self {
        let seen = (C::LOCAL_CAP > 0).then(|| {
            vec![(0u64, 0u64); LOCAL_DUPE_WORDS]
                .into_boxed_slice()
                .try_into()
                .expect("exact length")
        });
        Self {
            column: std::marker::PhantomData,
            seen,
            big: Vec::new(),
            small_count: 0,
        }
    }

    #[inline(always)]
    pub fn observe(&mut self, shared: &ValueDupes<C>, val: u64, cand_id: u32) {
        if val == 0 {
            return;
        }
        if let Some(seen) = self.seen.as_deref_mut()
            && val < C::LOCAL_CAP
        {
            let bit = 1u64 << (val & 63);
            let (once, twice) = &mut seen[(val >> 6) as usize % LOCAL_DUPE_WORDS];
            *twice |= *once & bit;
            *once |= bit;
            self.small_count += 1;
        } else if val < C::BITMAP_CAP {
            shared.observe_small(val);
            self.small_count += 1;
        } else {
            self.big.push((val, cand_id));
        }
    }

    /// Everything seen from the bitmap cap up, and how many entries were below it.
    pub fn flush_into(self, shared: &ValueDupes<C>) -> (Vec<(u64, u32)>, u64) {
        if let Some(seen) = self.seen.as_deref() {
            for (wi, &(l1, l2)) in seen.iter().enumerate() {
                if l1 == 0 {
                    continue;
                }
                let (seen1, seen2) = shared.pages.word((wi as u64) << 6);
                let prev_s1 = seen1.fetch_or(l1, std::sync::atomic::Ordering::Relaxed);
                let dup_bits = (prev_s1 & l1) | l2;
                if dup_bits != 0 {
                    seen2.fetch_or(dup_bits, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
        (self.big, self.small_count)
    }
}

impl<C: DupeColumn> ValueDupes<C> {
    pub fn new(_column: C) -> Self {
        Self {
            pages: RadixPages::new(),
            big: Default::default(),
        }
    }

    #[inline(always)]
    fn observe_small(&self, val: u64) {
        let (seen1, seen2) = self.pages.word(val);
        let bit = 1u64 << (val & 63);
        if (seen2.load(std::sync::atomic::Ordering::Relaxed) & bit) != 0 {
            return;
        }
        if (seen1.load(std::sync::atomic::Ordering::Relaxed) & bit) != 0 {
            seen2.fetch_or(bit, std::sync::atomic::Ordering::Relaxed);
            return;
        }
        let prev = seen1.fetch_or(bit, std::sync::atomic::Ordering::Relaxed);
        if (prev & bit) != 0 {
            seen2.fetch_or(bit, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Learn the repeated `big` values and return the exact number of entries with a repeated value.
    /// When `take_top_desc > 0` (largest first) and the repeated `big` values already fill the top
    /// `take_top_desc` entries, or are all there is, those entries come back in that order too, so the
    /// caller can skip its second pass.
    pub fn finish(
        &mut self,
        mut big: Vec<(u64, u32)>,
        total_small: u64,
        take_top_desc: usize,
    ) -> (u64, Option<Vec<u32>>) {
        let singletons_small: u64 = self
            .pages
            .l1
            .par_iter_mut()
            .with_min_len(256)
            .filter_map(|b| b.get_mut())
            .map(|l2| {
                l2.iter_mut()
                    .filter_map(|p| p.get_mut())
                    .map(|page| {
                        page.iter_mut()
                            .map(|(s1, s2)| (*s1.get_mut() & !*s2.get_mut()).count_ones() as u64)
                            .sum::<u64>()
                    })
                    .sum::<u64>()
            })
            .sum();
        let mut exact_big_dups = 0u64;
        let mut top_big: Vec<u32> = Vec::new();
        // Largest value first, then lowest id: exactly the order `cmp_cand` gives.
        let cmp_big = |a: &(u64, u32), b: &(u64, u32)| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1));
        if big.len() >= 8_192 {
            big.par_sort_unstable_by(cmp_big);
        } else {
            big.sort_unstable_by(cmp_big);
        }
        for run in big.chunk_by(|a, b| a.0 == b.0).filter(|r| r.len() >= 2) {
            exact_big_dups += run.len() as u64;
            self.big.insert(run[0].0);
            let need = take_top_desc.saturating_sub(top_big.len()).min(run.len());
            top_big.extend(run[..need].iter().map(|&(_, id)| id));
        }
        let exact_total = total_small.saturating_sub(singletons_small) + exact_big_dups;
        let fast_top = (take_top_desc > 0
            && (top_big.len() >= take_top_desc || exact_big_dups == exact_total))
            .then_some(top_big);
        (exact_total, fast_top)
    }

    /// Whether more than one entry has this value, once [finished](Self::finish).
    #[inline(always)]
    pub fn is_dup(&self, val: u64) -> bool {
        if val >= C::BITMAP_CAP {
            return self.big.contains(&val);
        }
        self.pages.get_word(val).is_some_and(|(_, seen2)| {
            (seen2.load(std::sync::atomic::Ordering::Relaxed) >> (val & 63)) & 1 != 0
        })
    }
}

pub(crate) struct NameDupeBuilder<'a> {
    base: &'a MmapIndex,
    aliases: Option<&'a crate::index::CaseFoldAliases>,
    match_case: bool,
    seen1: Vec<std::sync::atomic::AtomicU64>,
    seen2: Vec<std::sync::atomic::AtomicU64>,
}

pub(crate) struct NameDupeOracle<'a> {
    aliases: Option<&'a crate::index::CaseFoldAliases>,
    dup_canon_bits: Vec<u64>,
    keep_live_bits: Vec<u64>,
}

#[inline(always)]
fn set_live_bit(bits: &mut [u64], lc: u32) {
    let idx = cand_live_idx(lc);
    bits[idx >> 6] |= 1u64 << (idx & 63);
}

/// Group `live_cands` by exact or ASCII case-folded filename, resolve each distinct filename
/// against `base`'s unique-name table (reading & populating `LiveEntry`'s `AtomicNameId` cache),
/// and invoke `on_group(matched_base_canon_nid, group_live_cands)` once per distinct filename group.
pub(crate) fn for_each_live_name_group(
    base: &MmapIndex,
    live: &[LiveEntry],
    live_cands: &[u32],
    aliases: Option<&crate::index::CaseFoldAliases>,
    match_case: bool,
    mut on_group: impl FnMut(Option<u32>, &[u32]),
) {
    if live_cands.is_empty() {
        return;
    }
    let canon_of = |nid: u32| match aliases {
        Some(a) => a.canonical_of(nid),
        None => nid,
    };

    let mut keyed_l: Vec<(u64, u32)> = if live_cands.len() >= 2_048 {
        live_cands
            .par_iter()
            .map(|&lc| {
                (
                    crate::simd::hash_name(cand_name(base, live, lc), match_case),
                    lc,
                )
            })
            .collect()
    } else {
        live_cands
            .iter()
            .map(|&lc| {
                (
                    crate::simd::hash_name(cand_name(base, live, lc), match_case),
                    lc,
                )
            })
            .collect()
    };
    sort_u64_pairs(&mut keyed_l);

    // Partition hash runs in-place into contiguous byte-equal slices `[lo, hi)` of `group_members`
    // so 100k+ singletons make ZERO per-group heap allocations!
    let mut group_members: Vec<u32> = Vec::with_capacity(keyed_l.len());
    // `(lname, hash, members_lo, members_hi)`
    let mut unresolved: Vec<(&[u8], u64, usize, usize)> = Vec::new();
    let mut i = 0;
    while i < keyed_l.len() {
        let h = keyed_l[i].0;
        let start = i;
        while i < keyed_l.len() && keyed_l[i].0 == h {
            i += 1;
        }
        let run = &mut keyed_l[start..i];
        if run.len() == 1 {
            let lc = run[0].1;
            if let Some(le) = live.get(cand_live_idx(lc))
                && let Some(res) = le.base_name_lookup(aliases, match_case)
            {
                let matched = match res {
                    crate::index::LiveNameLookup::Matched(c) => Some(c),
                    crate::index::LiveNameLookup::Absent
                    | crate::index::LiveNameLookup::NeedsFallback => None,
                };
                on_group(matched, &[lc]);
                continue;
            }
            let lo = group_members.len();
            group_members.push(lc);
            unresolved.push((cand_name(base, live, lc), h, lo, lo + 1));
            continue;
        }

        // O(run log run) in-place sort + linear group (zero allocation, immune to hash collisions).
        run.sort_unstable_by(|a, b| {
            cmp_bytes_mode(
                cand_name(base, live, a.1),
                cand_name(base, live, b.1),
                match_case,
            )
        });
        let mut g = 0usize;
        while g < run.len() {
            let la = run[g].1;
            let ba = cand_name(base, live, la);
            let lo = group_members.len();
            group_members.push(la);
            g += 1;
            while g < run.len() && eq_bytes_mode(ba, cand_name(base, live, run[g].1), match_case) {
                group_members.push(run[g].1);
                g += 1;
            }
            let hi = group_members.len();
            let slice = &group_members[lo..hi];
            let cached = slice.iter().find_map(|&lc| {
                let le = live.get(cand_live_idx(lc))?;
                let res = le.base_name_lookup(aliases, match_case)?;
                Some((le.base_name_encoding(), res))
            });
            if let Some((_, res)) = cached {
                let matched = match res {
                    crate::index::LiveNameLookup::Matched(c) => Some(c),
                    crate::index::LiveNameLookup::Absent
                    | crate::index::LiveNameLookup::NeedsFallback => None,
                };
                on_group(matched, slice);
            } else {
                unresolved.push((ba, h, lo, hi));
            }
        }
    }

    if unresolved.is_empty() {
        return;
    }

    let mut apply_enc = |enc: u32, slice: &[u32]| {
        let resolved = cand_name(base, live, slice[0]);
        for &lc in slice {
            // The encoding also answers case-sensitive queries: never share it across spellings.
            if cand_name(base, live, lc) == resolved
                && let Some(le) = live.get(cand_live_idx(lc))
            {
                le.set_base_name_encoding(enc);
            }
        }
        let matched_c = if enc == crate::index::LIVE_NAME_ABSENT_ALL {
            None
        } else if (enc & crate::index::LIVE_NAME_CI_ONLY_BIT) == 0 {
            Some(canon_of(enc))
        } else if match_case {
            None
        } else {
            Some(enc & !crate::index::LIVE_NAME_CI_ONLY_BIT)
        };
        on_group(matched_c, slice);
    };

    // Each trigram lookup costs as much as scanning about 2,000 unique names, so for many names one scan wins.
    let scan_all_from = (base.unique_name_count() as usize / 2_048).max(64);
    let resolved_encs: Vec<Option<u32>> = if unresolved.len() >= scan_all_from {
        vec![None; unresolved.len()]
    } else if unresolved.len() >= 16 {
        // Every task may need these, and none of them should be the one to build them.
        base.case_fold_aliases();
        unresolved
            .par_iter()
            .map(|&(lname, _, _, _)| base.resolve_live_name_encoding(lname))
            .collect()
    } else {
        unresolved
            .iter()
            .map(|&(lname, _, _, _)| base.resolve_live_name_encoding(lname))
            .collect()
    };

    let mut unindexed: Vec<(&[u8], usize, usize)> = Vec::new();
    for ((lname, _, lo, hi), enc_opt) in unresolved.into_iter().zip(resolved_encs) {
        match enc_opt {
            Some(enc) => apply_enc(enc, &group_members[lo..hi]),
            None => unindexed.push((lname, lo, hi)),
        }
    }
    if unindexed.is_empty() {
        return;
    }
    let names: Vec<&[u8]> = unindexed.iter().map(|&(lname, _, _)| lname).collect();
    for ((_, lo, hi), enc) in unindexed.iter().zip(scan_name_encodings(base, &names)) {
        apply_enc(enc, &group_members[*lo..*hi]);
    }
}

/// `resolve_live_name_encoding` for many names at once, by one parallel pass over all unique names. Also
/// covers names the trigram index cannot look up. `names` must be distinct.
fn scan_name_encodings(base: &MmapIndex, names: &[&[u8]]) -> Vec<u32> {
    use crate::index::{LIVE_NAME_ABSENT_ALL, LIVE_NAME_CI_ONLY_BIT};

    // Most unique names match nothing: lengths, then one bit per hash, rule them out cheaply.
    let bloom_bits = (names.len() * 32).next_power_of_two().max(4_096);
    let shift = 64 - bloom_bits.trailing_zeros();
    let mut bloom = vec![0u64; bloom_bits / 64];
    let mut by_ci_hash: rustc_hash::FxHashMap<u64, Vec<u32>> =
        rustc_hash::FxHashMap::with_capacity_and_hasher(names.len(), Default::default());
    let mut len_mask = 0u128;
    for (i, name) in names.iter().enumerate() {
        len_mask |= 1u128 << name.len().min(127);
        let h = crate::simd::hash_name(name, false);
        let bit = (h >> shift) as usize;
        bloom[bit >> 6] |= 1u64 << (bit & 63);
        by_ci_hash.entry(h).or_default().push(i as u32);
    }

    let unc = base.unique_name_count() as usize;
    let hits: Vec<(u32, u32, bool)> = (0..unc.div_ceil(4_096))
        .into_par_iter()
        .flat_map_iter(|bi| {
            let n0 = bi * 4_096;
            let mut local = Vec::new();
            for nid in n0 as u32..(n0 + 4_096).min(unc) as u32 {
                if (len_mask >> base.name_len_by_id(nid).min(127)) & 1 == 0 {
                    continue;
                }
                let nb = base.name_bytes_by_id(nid);
                let h = crate::simd::hash_name(nb, false);
                let bit = (h >> shift) as usize;
                if (bloom[bit >> 6] >> (bit & 63)) & 1 == 0 {
                    continue;
                }
                for &i in by_ci_hash.get(&h).into_iter().flatten() {
                    let target = names[i as usize];
                    if crate::simd::eq_ascii_casefold(nb, target) {
                        local.push((i, nid, nb == target));
                    }
                }
            }
            local
        })
        .collect();

    let mut exact: Vec<Option<u32>> = vec![None; names.len()];
    let mut other_case: Vec<Option<u32>> = vec![None; names.len()];
    for (i, nid, is_exact) in hits {
        let slot = if is_exact {
            &mut exact[i as usize]
        } else {
            &mut other_case[i as usize]
        };
        slot.get_or_insert(nid);
    }
    let aliases = base.case_fold_aliases();
    exact
        .into_iter()
        .zip(other_case)
        .map(|(exact, other)| {
            exact
                .filter(|&nid| nid < LIVE_NAME_CI_ONLY_BIT)
                .or_else(|| {
                    let canon = aliases.canonical_of(other?);
                    (canon < LIVE_NAME_CI_ONLY_BIT).then_some(LIVE_NAME_CI_ONLY_BIT | canon)
                })
                .unwrap_or(LIVE_NAME_ABSENT_ALL)
        })
        .collect()
}

impl<'a> NameDupeBuilder<'a> {
    fn alloc_zeroed_atomics(words: usize) -> Vec<std::sync::atomic::AtomicU64> {
        use std::sync::atomic::AtomicU64;
        if std::mem::size_of::<AtomicU64>() == std::mem::size_of::<u64>()
            && std::mem::align_of::<AtomicU64>() == std::mem::align_of::<u64>()
        {
            let mut raw = std::mem::ManuallyDrop::new(vec![0u64; words]);
            unsafe {
                Vec::from_raw_parts(
                    raw.as_mut_ptr().cast::<AtomicU64>(),
                    raw.len(),
                    raw.capacity(),
                )
            }
        } else {
            (0..words).map(|_| AtomicU64::new(0)).collect()
        }
    }

    fn atomics_into_u64s(v: Vec<std::sync::atomic::AtomicU64>) -> Vec<u64> {
        use std::sync::atomic::AtomicU64;
        if std::mem::size_of::<AtomicU64>() == std::mem::size_of::<u64>()
            && std::mem::align_of::<AtomicU64>() == std::mem::align_of::<u64>()
        {
            let mut raw = std::mem::ManuallyDrop::new(v);
            unsafe {
                Vec::from_raw_parts(raw.as_mut_ptr().cast::<u64>(), raw.len(), raw.capacity())
            }
        } else {
            v.into_iter().map(AtomicU64::into_inner).collect()
        }
    }

    pub fn new(base: &'a MmapIndex, match_case: bool) -> Self {
        let words = (base.unique_name_count() as usize).div_ceil(64).max(1);
        let aliases = (!match_case).then(|| base.case_fold_aliases());
        Self {
            base,
            aliases,
            match_case,
            seen1: Self::alloc_zeroed_atomics(words),
            seen2: Self::alloc_zeroed_atomics(words),
        }
    }

    #[inline(always)]
    pub fn canon_nid(&self, nid: u32) -> u32 {
        match self.aliases {
            Some(a) => a.canonical_of(nid),
            None => nid,
        }
    }

    #[inline(always)]
    pub fn observe_nid(&self, nid: u32) {
        let c = self.canon_nid(nid) as usize;
        // A corrupt index may hold a name id past the end: it names nothing, so it has no duplicate.
        let (Some(seen1), Some(seen2)) = (self.seen1.get(c >> 6), self.seen2.get(c >> 6)) else {
            return;
        };
        let bit = 1u64 << (c & 63);
        if (seen2.load(std::sync::atomic::Ordering::Relaxed) & bit) != 0 {
            return;
        }
        if (seen1.load(std::sync::atomic::Ordering::Relaxed) & bit) != 0 {
            seen2.fetch_or(bit, std::sync::atomic::Ordering::Relaxed);
            return;
        }
        let prev = seen1.fetch_or(bit, std::sync::atomic::Ordering::Relaxed);
        if (prev & bit) != 0 {
            seen2.fetch_or(bit, std::sync::atomic::Ordering::Relaxed);
        }
    }

    pub fn finish(self, live: &[LiveEntry], live_cands: &[u32]) -> NameDupeOracle<'a> {
        let mut dup_canon_bits: Vec<u64> = Self::atomics_into_u64s(self.seen2);
        let mut keep_live_bits = if live_cands.is_empty() {
            Vec::new()
        } else {
            vec![0u64; live.len().div_ceil(64)]
        };

        if !live_cands.is_empty() {
            let seen1_words: Vec<u64> = Self::atomics_into_u64s(self.seen1);
            let seen1_has = |c: u32| -> bool {
                let u = c as usize;
                seen1_words
                    .get(u >> 6)
                    .is_some_and(|&w| ((w >> (u & 63)) & 1) != 0)
            };
            for_each_live_name_group(
                self.base,
                live,
                live_cands,
                self.aliases,
                self.match_case,
                |matched_c, slice| {
                    if slice.len() >= 2 {
                        for &lc in slice {
                            set_live_bit(&mut keep_live_bits, lc);
                        }
                    }
                    if let Some(c) = matched_c
                        && seen1_has(c)
                    {
                        dup_canon_bits[(c as usize) >> 6] |= 1u64 << (c & 63);
                        for &lc in slice {
                            set_live_bit(&mut keep_live_bits, lc);
                        }
                    }
                },
            );
        }

        NameDupeOracle {
            aliases: self.aliases,
            dup_canon_bits,
            keep_live_bits,
        }
    }
}

impl NameDupeOracle<'_> {
    #[inline(always)]
    pub fn canon_nid(&self, nid: u32) -> u32 {
        match self.aliases {
            Some(a) => a.canonical_of(nid),
            None => nid,
        }
    }

    #[inline(always)]
    pub fn dup_canon_bits(&self) -> &[u64] {
        &self.dup_canon_bits
    }

    #[inline(always)]
    pub fn is_dup_base_nid(&self, nid: u32) -> bool {
        let c = self.canon_nid(nid) as usize;
        self.dup_canon_bits
            .get(c >> 6)
            .is_some_and(|&w| ((w >> (c & 63)) & 1) != 0)
    }

    #[inline(always)]
    pub fn is_dup_live(&self, lc: u32) -> bool {
        let idx = cand_live_idx(lc);
        self.keep_live_bits
            .get(idx >> 6)
            .is_some_and(|&w| ((w >> (idx & 63)) & 1) != 0)
    }
}

/// Collision-safe `dupe:` verifying exact byte (or ASCII case-folded) equality inside equal-hash runs.
pub(crate) fn filter_dupes_by_name(
    base: &MmapIndex,
    live: &[LiveEntry],
    cands: &mut Vec<u32>,
    match_case: bool,
) {
    if cands.len() < 2 {
        cands.clear();
        return;
    }
    let entries = base.entries();
    // Exact-case base-only fast path for smaller sets: `name_entry_meta` rejects ~75% singleton names in O(1)!
    if match_case && live.is_empty() && cands.len() < 65_536 {
        let meta = base.name_entry_meta();
        filter_dupes_by_key(cands, |c| {
            let nid = entries[c as usize].name_id;
            let m = *meta.get(nid as usize)?;
            ((m & crate::format::NAME_META_MULTI_BIT) != 0).then_some(nid as u64)
        });
        return;
    }
    let unc = base.unique_name_count() as usize;
    if cands.len() >= 16_384 && unc > 0 {
        let builder = NameDupeBuilder::new(base, match_case);
        let live_cands: Vec<u32> = cands
            .par_chunks(16_384)
            .flat_map_iter(|chunk| {
                let mut l_local = Vec::new();
                for &c in chunk {
                    if cand_is_live(c) {
                        l_local.push(c);
                    } else {
                        builder.observe_nid(entries[c as usize].name_id);
                    }
                }
                l_local
            })
            .collect();
        let oracle = builder.finish(live, &live_cands);
        cands.retain(|&c| {
            if cand_is_live(c) {
                oracle.is_dup_live(c)
            } else {
                oracle.is_dup_base_nid(entries[c as usize].name_id)
            }
        });
        return;
    }

    let mut keyed: Vec<(u64, u32)> = if cands.len() >= 8_192 {
        cands
            .par_iter()
            .map(|&c| {
                (
                    crate::simd::hash_name(cand_name(base, live, c), match_case),
                    c,
                )
            })
            .collect()
    } else {
        cands
            .iter()
            .map(|&c| {
                (
                    crate::simd::hash_name(cand_name(base, live, c), match_case),
                    c,
                )
            })
            .collect()
    };
    sort_u64_pairs(&mut keyed);
    cands.clear();
    let same_base_name_id = |a: u32, b: u32| -> bool {
        !cand_is_live(a)
            && !cand_is_live(b)
            && entries[a as usize].name_id == entries[b as usize].name_id
    };
    let same_name = |a: u32, b: u32| -> bool {
        same_base_name_id(a, b)
            || eq_bytes_mode(
                cand_name(base, live, a),
                cand_name(base, live, b),
                match_case,
            )
    };
    let mut i = 0;
    while i < keyed.len() {
        let k = keyed[i].0;
        let start = i;
        while i < keyed.len() && keyed[i].0 == k {
            i += 1;
        }
        let run = &mut keyed[start..i];
        if run.len() < 2 {
            continue;
        }
        let c0 = run[0].1;
        if run.len() == 2 {
            if same_name(c0, run[1].1) {
                cands.push(c0);
                cands.push(run[1].1);
            }
        } else if run[1..].iter().all(|&(_, c)| same_name(c0, c)) {
            cands.extend(run.iter().map(|&(_, c)| c));
        } else {
            run.sort_unstable_by(|a, b| {
                cmp_bytes_mode(
                    cand_name(base, live, a.1),
                    cand_name(base, live, b.1),
                    match_case,
                )
            });
            let mut g = 0usize;
            while g < run.len() {
                let g0 = g;
                let ca = run[g].1;
                g += 1;
                while g < run.len() && same_name(ca, run[g].1) {
                    g += 1;
                }
                if g - g0 >= 2 {
                    cands.extend(run[g0..g].iter().map(|&(_, c)| c));
                }
            }
        }
    }
}

/// Keep the candidates that share their non-zero `column` value with another one.
pub(crate) fn filter_dupes_by_column(
    base: &MmapIndex,
    live: &[LiveEntry],
    cands: &mut Vec<u32>,
    column: impl DupeColumn,
) {
    if cands.len() < 16_384 {
        filter_dupes_by_key(cands, |c| {
            let val = column.of_cand(base, live, c);
            (val > 0).then_some(val)
        });
        return;
    }
    let mut dupes = ValueDupes::new(column);
    let big_all: Vec<(u64, u32)> = cands
        .par_chunks(16_384)
        .flat_map_iter(|chunk| {
            let mut local = ValueDupesLocal::new(column);
            for &c in chunk {
                local.observe(&dupes, column.of_cand(base, live, c), c);
            }
            local.flush_into(&dupes).0
        })
        .collect();
    dupes.finish(big_all, 0, 0);
    cands.retain(|&c| dupes.is_dup(column.of_cand(base, live, c)));
}

pub(crate) fn first_highlight_any(
    branches: &[QueryBranch],
    name: &str,
) -> (Option<u32>, Option<u32>) {
    for b in branches {
        for m in &b.name_must {
            if let Some((s, e)) = m.highlight_range(name) {
                return (Some(s as u32), Some(e as u32));
            }
        }
    }
    (None, None)
}

use crate::format::{COL_BLOCK_SHIFT, COL_BLOCK_SIZE, COL_DUPE_TOP, COL_DUPE_TOPS};
use crate::name_tables::ColDupeTables;

#[inline(always)]
fn col_bit_is_set(bits: &[u64], id: u32) -> bool {
    let wi = (id >> 6) as usize;
    wi < bits.len() && ((bits[wi] >> (id & 63)) & 1) != 0
}

type AtomicBits3 = (
    std::sync::atomic::AtomicU64,
    std::sync::atomic::AtomicU64,
    std::sync::atomic::AtomicU64,
);

struct ValueCounts<C> {
    pages: RadixPages<C, AtomicBits3>,
    big_dup: rustc_hash::FxHashSet<u64>,
    big_pair: rustc_hash::FxHashSet<u64>,
}

impl<C: DupeColumn> ValueCounts<C> {
    fn new(_column: C) -> Self {
        Self {
            pages: RadixPages::new(),
            big_dup: Default::default(),
            big_pair: Default::default(),
        }
    }

    #[inline(always)]
    fn word(&self, val: u64) -> &AtomicBits3 {
        self.pages.word(val)
    }

    #[inline(always)]
    fn observe_small(&self, val: u64) {
        use std::sync::atomic::Ordering::Relaxed;
        let (s1, s2, s3) = self.word(val);
        let bit = 1u64 << (val & 63);
        if (s3.load(Relaxed) & bit) != 0 {
            return;
        }
        let prev1 = s1.fetch_or(bit, Relaxed);
        if (prev1 & bit) != 0 {
            let prev2 = s2.fetch_or(bit, Relaxed);
            if (prev2 & bit) != 0 {
                s3.fetch_or(bit, Relaxed);
            }
        }
    }

    #[inline(always)]
    fn is_dup(&self, val: u64) -> bool {
        if val >= C::BITMAP_CAP {
            return self.big_dup.contains(&val);
        }
        self.pages.get_word(val).is_some_and(|(_, s2, _)| {
            (s2.load(std::sync::atomic::Ordering::Relaxed) >> (val & 63)) & 1 != 0
        })
    }

    #[inline(always)]
    fn is_pair(&self, val: u64) -> bool {
        if val >= C::BITMAP_CAP {
            return self.big_pair.contains(&val);
        }
        self.pages.get_word(val).is_some_and(|(_, s2, s3)| {
            let b2 = s2.load(std::sync::atomic::Ordering::Relaxed);
            let b3 = s3.load(std::sync::atomic::Ordering::Relaxed);
            ((b2 & !b3) >> (val & 63)) & 1 != 0
        })
    }
}

fn build_col_bitmaps<C: DupeColumn>(base: &MmapIndex, column: C) -> (u32, Vec<u64>, Vec<u64>) {
    const LOCAL_WORDS: usize = 4_096;
    const BLOCKS_PER_TASK: usize = 512;
    let ec = base.entry_count();
    if ec == 0 {
        return (0, Vec::new(), Vec::new());
    }
    let blocks = column.blocks(base);
    let mut counts = ValueCounts::new(column);

    // Fold 96 KiB per-worker bitmaps via `fold` + `reduce` (~768 KiB across 8 workers)
    // instead of collecting 741 × 96 KiB (~73 MB) per-task buffers!
    type WorkerLocal = Option<Box<[(u64, u64, u64); LOCAL_WORDS]>>;
    let new_worker_local = || -> WorkerLocal {
        (C::LOCAL_CAP > 0).then(|| {
            vec![(0u64, 0u64, 0u64); LOCAL_WORDS]
                .into_boxed_slice()
                .try_into()
                .expect("exact length")
        })
    };
    let (folded_local, mut big_all) = (0..blocks.len().div_ceil(BLOCKS_PER_TASK))
        .into_par_iter()
        .fold(
            || (new_worker_local(), Vec::<u64>::new()),
            |(mut local, mut big), task| {
                let b_lo = task * BLOCKS_PER_TASK;
                let b_hi = (b_lo + BLOCKS_PER_TASK).min(blocks.len());
                let mut buf = [0u32; COL_BLOCK_SIZE];
                for (bi, blk) in (b_lo..b_hi).zip(&blocks[b_lo..b_hi]) {
                    if blk.max_val == 0 {
                        continue;
                    }
                    let first = (bi << COL_BLOCK_SHIFT) as u32;
                    let count = (ec - first as usize).min(COL_BLOCK_SIZE);
                    if blk.min_val == blk.max_val {
                        buf[..count].fill(blk.min_val);
                    } else {
                        column.unpack(base, bi, &mut buf);
                    }
                    for (lane, &stored) in buf[..count].iter().enumerate() {
                        if stored == 0 {
                            continue;
                        }
                        let val = column.exact(base, first + lane as u32, stored);
                        if val == 0 {
                            continue;
                        }
                        if let Some(seen) = local.as_deref_mut()
                            && val < C::LOCAL_CAP
                        {
                            let bit = 1u64 << (val & 63);
                            let (l1, l2, l3) = &mut seen[(val >> 6) as usize];
                            *l3 |= *l2 & bit;
                            *l2 |= *l1 & bit;
                            *l1 |= bit;
                        } else if val < C::BITMAP_CAP {
                            counts.observe_small(val);
                        } else {
                            big.push(val);
                        }
                    }
                }
                (local, big)
            },
        )
        .reduce(
            || (None, Vec::new()),
            |(la, mut ba), (lb, mut bb)| {
                let merged = match (la, lb) {
                    (Some(mut a), Some(b)) => {
                        for ((a1, a2, a3), &(b1, b2, b3)) in a.iter_mut().zip(b.iter()) {
                            if b1 != 0 {
                                let n3 = *a3 | b3 | (*a2 & b1) | (*a1 & b2);
                                let n2 = *a2 | b2 | (*a1 & b1);
                                *a1 |= b1;
                                *a2 = n2;
                                *a3 = n3;
                            }
                        }
                        Some(a)
                    }
                    (a, b) => a.or(b),
                };
                if ba.len() < bb.len() {
                    std::mem::swap(&mut ba, &mut bb);
                }
                ba.extend_from_slice(&bb);
                (merged, ba)
            },
        );

    if let Some(seen) = folded_local.as_deref() {
        use std::sync::atomic::Ordering::Relaxed;
        for (wi, &(l1, l2, l3)) in seen.iter().enumerate() {
            if l1 == 0 {
                continue;
            }
            let (a1, a2, a3) = counts.word((wi as u64) << 6);
            let s1 = a1.load(Relaxed);
            let s2 = a2.load(Relaxed);
            let s3 = a3.load(Relaxed);
            let n3 = s3 | l3 | (s2 & l1) | (s1 & l2);
            let n2 = s2 | l2 | (s1 & l1);
            let n1 = s1 | l1;
            a1.store(n1, Relaxed);
            if n2 != s2 {
                a2.store(n2, Relaxed);
            }
            if n3 != s3 {
                a3.store(n3, Relaxed);
            }
        }
    }
    drop(folded_local);
    if big_all.len() >= 8_192 {
        big_all.par_sort_unstable();
    } else {
        big_all.sort_unstable();
    }
    for run in big_all.chunk_by(|a, b| a == b).filter(|r| r.len() >= 2) {
        counts.big_dup.insert(run[0]);
        if run.len() == 2 {
            counts.big_pair.insert(run[0]);
        }
    }
    drop(big_all);

    let words = ec.div_ceil(64);
    let mut dupe_bits = vec![0u64; words];
    let mut pair_bits = vec![0u64; words];
    let total: u64 = dupe_bits
        .par_chunks_mut(1_024)
        .zip(pair_bits.par_chunks_mut(1_024))
        .enumerate()
        .map(|(ci, (d_words, p_words))| {
            let b_lo = ci * 512;
            let b_hi = (b_lo + 512).min(blocks.len());
            let mut buf = [0u32; COL_BLOCK_SIZE];
            let mut sub_total = 0u64;
            for (bi, blk) in (b_lo..b_hi).zip(&blocks[b_lo..b_hi]) {
                if blk.max_val == 0 {
                    continue;
                }
                let first = (bi << COL_BLOCK_SHIFT) as u32;
                let count = (ec - first as usize).min(COL_BLOCK_SIZE);
                if blk.min_val == blk.max_val {
                    buf[..count].fill(blk.min_val);
                } else {
                    column.unpack(base, bi, &mut buf);
                }
                let w_rel = (bi - b_lo) * 2;
                for (lane, &stored) in buf[..count].iter().enumerate() {
                    if stored == 0 {
                        continue;
                    }
                    let val = column.exact(base, first + lane as u32, stored);
                    if val != 0 && counts.is_dup(val) {
                        let w = w_rel + (lane >> 6);
                        let bit = 1u64 << (lane & 63);
                        d_words[w] |= bit;
                        sub_total += 1;
                        if counts.is_pair(val) {
                            p_words[w] |= bit;
                        }
                    }
                }
            }
            sub_total
        })
        .sum();
    (total as u32, dupe_bits, pair_bits)
}

#[inline]
fn prefix8_ci(nb: &[u8]) -> u64 {
    let mut p = [0u8; 8];
    let n = nb.len().min(8);
    for i in 0..n {
        p[i] = nb[i].to_ascii_lowercase();
    }
    u64::from_be_bytes(p)
}

#[inline]
fn block128_mask(bits: &[u64], bi: usize, count: usize) -> u128 {
    let w0 = bi << 1;
    let lo = bits.get(w0).copied().unwrap_or(0) as u128;
    let hi = bits.get(w0 + 1).copied().unwrap_or(0) as u128;
    (lo | (hi << 64)) & (u128::MAX >> (COL_BLOCK_SIZE - count))
}

fn finish_top_k(base: &MmapIndex, mut v: Vec<u32>, sort: SortBy, cap: usize) -> Vec<u32> {
    let everything = QueryBranch::default();
    let cmp = |a: &u32, b: &u32| cmp_base(base, *a, *b, sort, &everything);
    if v.len() > cap {
        v.select_nth_unstable_by(cap - 1, cmp);
        v.truncate(cap);
    }
    v.sort_unstable_by(cmp);
    v
}

/// Single-pass block scan computing `(desc, asc)` top-`cap` tables for up to two duplicate bitmaps
/// (`a` and optional `b`) over one column (`Size` or `Modified`), replacing 4 separate full-index
/// scans per column with 1 scan!
fn rank_both_bitmaps_by_col(
    base: &MmapIndex,
    (a_bits, a_total): (&[u64], u32),
    (b_bits, b_total): (&[u64], u32),
    [desc_sort, asc_sort]: [SortBy; 2],
    cap: usize,
) -> ([Vec<u32>; 2], [Vec<u32>; 2]) {
    if cap == 0 || base.entry_count() == 0 || (a_total == 0 && b_total == 0) {
        return ([Vec::new(), Vec::new()], [Vec::new(), Vec::new()]);
    }
    let everything = QueryBranch::default();
    let total = base.entry_count() as u32;
    let active = [a_total > 0, a_total > 0, b_total > 0, b_total > 0];
    let sorts = [desc_sort, asc_sort, desc_sort, asc_sort];
    let cutoffs: [SharedCutoff; 4] =
        std::array::from_fn(|i| SharedCutoff::new(sorts[i], cap).expect("column sort"));
    let push_slot = |ranker: &mut ChunkRanker<'_>,
                     cutoff: &SharedCutoff,
                     bits: &[u64],
                     bi: usize,
                     lo: u32,
                     count: usize| {
        let dup_m = block128_mask(bits, bi, count);
        if dup_m == 0 {
            return;
        }
        let mut mask = dup_m & cutoff.contenders(base, bi, count);
        while mask != 0 {
            let id = lo + mask.trailing_zeros();
            mask &= mask - 1;
            ranker.push(id);
        }
    };
    let best_desc = super::scan::best_col_blocks(cutoffs[0].blocks(base), 0, total, &cutoffs[0]);
    let best_asc = super::scan::best_col_blocks(cutoffs[1].blocks(base), 0, total, &cutoffs[1]);
    for (i, blocks) in [
        (0, &best_desc),
        (1, &best_asc),
        (2, &best_desc),
        (3, &best_asc),
    ] {
        if !active[i] {
            continue;
        }
        let bits = if i < 2 { a_bits } else { b_bits };
        let mut seed_ranker = ChunkRanker::new(base, &everything, sorts[i], cap);
        seed_ranker.share_cutoff(Some(&cutoffs[i]));
        for &bi in blocks {
            let lo = bi << COL_BLOCK_SHIFT;
            let count = (total - lo).min(COL_BLOCK_SIZE as u32) as usize;
            push_slot(&mut seed_ranker, &cutoffs[i], bits, bi as usize, lo, count);
        }
        let _ = seed_ranker.finish();
    }
    let nblocks = total.div_ceil(COL_BLOCK_SIZE as u32);
    let per_task = 512u32;
    let new_quad = || -> [ChunkRanker<'_>; 4] {
        std::array::from_fn(|i| {
            let mut r =
                ChunkRanker::new(base, &everything, sorts[i], if active[i] { cap } else { 0 });
            if active[i] {
                r.share_cutoff(Some(&cutoffs[i]));
            }
            r
        })
    };
    let merged = (0..nblocks.div_ceil(per_task))
        .into_par_iter()
        .fold(new_quad, |mut rs, t| {
            for bi in t * per_task..nblocks.min((t + 1) * per_task) {
                let lo = bi << COL_BLOCK_SHIFT;
                let count = (total - lo).min(COL_BLOCK_SIZE as u32) as usize;
                let bi_u = bi as usize;
                if active[0] {
                    push_slot(&mut rs[0], &cutoffs[0], a_bits, bi_u, lo, count);
                    push_slot(&mut rs[1], &cutoffs[1], a_bits, bi_u, lo, count);
                }
                if active[2] {
                    push_slot(&mut rs[2], &cutoffs[2], b_bits, bi_u, lo, count);
                    push_slot(&mut rs[3], &cutoffs[3], b_bits, bi_u, lo, count);
                }
            }
            rs
        })
        .reduce(new_quad, |mut a, b| {
            for (ra, rb) in a.iter_mut().zip(b) {
                ra.merge(rb);
            }
            a
        });
    let [r0, r1, r2, r3] = merged;
    let finish_one = |r: ChunkRanker<'_>, sort: SortBy, is_active: bool| {
        if is_active {
            finish_top_k(base, r.finish().1, sort, cap)
        } else {
            Vec::new()
        }
    };
    (
        [
            finish_one(r0, desc_sort, active[0]),
            finish_one(r1, asc_sort, active[1]),
        ],
        [
            finish_one(r2, desc_sort, active[2]),
            finish_one(r3, asc_sort, active[3]),
        ],
    )
}

fn seed_name_bounds(base: &MmapIndex, bits: &[u64], cap: usize) -> (u64, u64) {
    if cap == 0 {
        return (0, u64::MAX);
    }
    let mut prefs = Vec::with_capacity(cap * 2);
    for (wi, &w0) in bits.iter().enumerate() {
        let mut w = w0;
        while w != 0 {
            let tz = w.trailing_zeros();
            w &= w - 1;
            let id = (wi as u32) * 64 + tz;
            prefs.push(prefix8_ci(base.name_bytes(id)));
            if prefs.len() >= cap * 4 {
                break;
            }
        }
        if prefs.len() >= cap * 4 {
            break;
        }
    }
    if prefs.len() < cap {
        return (u64::MAX, 0);
    }
    let mut asc = prefs.clone();
    let (_, &mut p_asc, _) = asc.select_nth_unstable(cap - 1);
    let (_, &mut p_desc, _) = prefs.select_nth_unstable_by(cap - 1, |a, b| b.cmp(a));
    (p_asc, p_desc)
}

fn build_both_name_tops(
    base: &MmapIndex,
    s_bits: &[u64],
    s_total: u32,
    m_bits: &[u64],
    m_total: u32,
    cap: usize,
) -> ([Vec<u32>; 2], [Vec<u32>; 2]) {
    let unc = base.unique_name_count() as usize;
    if unc == 0 || cap == 0 || (s_total == 0 && m_total == 0) {
        return ([Vec::new(), Vec::new()], [Vec::new(), Vec::new()]);
    }
    let (s_asc_b, s_desc_b) = if s_total > 0 {
        seed_name_bounds(base, s_bits, cap)
    } else {
        (0, u64::MAX)
    };
    let (m_asc_b, m_desc_b) = if m_total > 0 {
        seed_name_bounds(base, m_bits, cap)
    } else {
        (0, u64::MAX)
    };
    const NAMES_PER_TASK: usize = 32_768;
    let ([sa_all, sd_all], [ma_all, md_all]) = (0..unc.div_ceil(NAMES_PER_TASK))
        .into_par_iter()
        .fold(
            || ([Vec::new(), Vec::new()], [Vec::new(), Vec::new()]),
            |([mut sa, mut sd], [mut ma, mut md]), task| {
                let lo = task * NAMES_PER_TASK;
                let hi = (lo + NAMES_PER_TASK).min(unc);
                for nid in lo..hi {
                    let p = prefix8_ci(base.name_bytes_by_id(nid as u32));
                    let want_sa = s_total > 0 && p <= s_asc_b;
                    let want_sd = s_total > 0 && p >= s_desc_b;
                    let want_ma = m_total > 0 && p <= m_asc_b;
                    let want_md = m_total > 0 && p >= m_desc_b;
                    if !(want_sa || want_sd || want_ma || want_md) {
                        continue;
                    }
                    let (mut s_cnt, mut m_cnt) = (0usize, 0usize);
                    let need_s = want_sa || want_sd;
                    let need_m = want_ma || want_md;
                    base.for_each_entry_of_name_until(nid as u32, |id| {
                        if need_s && s_cnt < cap && col_bit_is_set(s_bits, id) {
                            if want_sa {
                                sa.push(id);
                            }
                            if want_sd {
                                sd.push(id);
                            }
                            s_cnt += 1;
                        }
                        if need_m && m_cnt < cap && col_bit_is_set(m_bits, id) {
                            if want_ma {
                                ma.push(id);
                            }
                            if want_md {
                                md.push(id);
                            }
                            m_cnt += 1;
                        }
                        (need_s && s_cnt < cap) || (need_m && m_cnt < cap)
                    });
                }
                ([sa, sd], [ma, md])
            },
        )
        .reduce(
            || ([Vec::new(), Vec::new()], [Vec::new(), Vec::new()]),
            |([mut sa1, mut sd1], [mut ma1, mut md1]), ([sa2, sd2], [ma2, md2])| {
                sa1.extend_from_slice(&sa2);
                sd1.extend_from_slice(&sd2);
                ma1.extend_from_slice(&ma2);
                md1.extend_from_slice(&md2);
                ([sa1, sd1], [ma1, md1])
            },
        );
    (
        [
            finish_top_k(base, sa_all, SortBy::NameAsc, cap),
            finish_top_k(base, sd_all, SortBy::NameDesc, cap),
        ],
        [
            finish_top_k(base, ma_all, SortBy::NameAsc, cap),
            finish_top_k(base, md_all, SortBy::NameDesc, cap),
        ],
    )
}

fn rank_neg_relevance(
    base: &MmapIndex,
    dupe_bits: &[u64],
    total_dups: u32,
    cap: usize,
) -> Vec<u32> {
    let ec = base.entry_count();
    if ec == 0 || cap == 0 || total_dups as usize >= ec {
        return Vec::new();
    }
    let everything = QueryBranch::default();
    let entries = base.entries();
    let walk_span_into = |ranker: &mut ChunkRanker<'_>, lo: u32, hi: u32| {
        let mut id = lo;
        while id < hi {
            let rec = &entries[id as usize];
            if !col_bit_is_set(dupe_bits, id) {
                ranker.push(id);
            }
            if rec.is_dir()
                && let Some(min_sc) = ranker.min_rel_score()
                && -(rec.depth.saturating_add(1) as i32) * 18 < min_sc
            {
                id = base.subtree_end_of(id).max(id + 1).min(hi);
                continue;
            }
            id += 1;
        }
    };

    let mut seed_ranker = ChunkRanker::new(base, &everything, SortBy::Relevance, cap);
    for r in &base.roots {
        let lo = r.entry_id;
        let hi = lo
            .saturating_add(16_384)
            .min(base.subtree_end_of(lo))
            .min(ec as u32);
        let mut id = lo;
        while id < hi {
            let rec = &entries[id as usize];
            if !col_bit_is_set(dupe_bits, id) {
                seed_ranker.push(id);
            }
            if rec.is_dir() && rec.depth >= 3 {
                id = base.subtree_end_of(id).max(id + 1).min(hi);
                continue;
            }
            id += 1;
        }
    }
    let (_, seed) = seed_ranker.finish_with_seed();

    const CHUNK: u32 = 262_144;
    let nchunks = (ec as u32).div_ceil(CHUNK);
    let new_ranker = || {
        let mut r = ChunkRanker::new(base, &everything, SortBy::Relevance, cap);
        r.apply_seed(seed);
        r
    };
    let cands = (0..nchunks)
        .into_par_iter()
        .fold(new_ranker, |mut ranker, c| {
            let lo = c * CHUNK;
            let hi = (lo + CHUNK).min(ec as u32);
            walk_span_into(&mut ranker, lo, hi);
            ranker
        })
        .reduce(new_ranker, |mut a, b| {
            a.merge(b);
            a
        })
        .finish()
        .1;
    finish_top_k(base, cands, SortBy::Relevance, cap)
}

pub(crate) fn build_all_col_dupe_tables(base: &MmapIndex) -> [ColDupeTables; 2] {
    let cap = COL_DUPE_TOP;
    let (s_total, s_dupe, s_pair) = build_col_bitmaps(base, SizeColumn);
    base.release_cold_pages();
    crate::trim_allocator();
    let (m_total, m_dupe, m_pair) = build_col_bitmaps(base, MtimeColumn);
    base.release_cold_pages();
    crate::trim_allocator();

    let ([s_na, s_nd], [m_na, m_nd]) =
        build_both_name_tops(base, &s_dupe, s_total, &m_dupe, m_total, cap);
    base.release_cold_pages();

    let ([s_sd, s_sa], [m_sd, m_sa]) = rank_both_bitmaps_by_col(
        base,
        (&s_dupe, s_total),
        (&m_dupe, m_total),
        [SortBy::SizeDesc, SortBy::SizeAsc],
        cap,
    );
    base.release_cold_pages();

    let ([s_md, s_ma], [m_md, m_ma]) = rank_both_bitmaps_by_col(
        base,
        (&s_dupe, s_total),
        (&m_dupe, m_total),
        [SortBy::ModifiedDesc, SortBy::ModifiedAsc],
        cap,
    );
    base.release_cold_pages();

    let s_cols = [s_sd, s_sa, s_md, s_ma];
    let m_cols = [m_sd, m_sa, m_md, m_ma];

    let s_neg_rel = rank_neg_relevance(base, &s_dupe, s_total, cap);
    let m_neg_rel = rank_neg_relevance(base, &m_dupe, m_total, cap);
    base.release_cold_pages();

    let pack_tops = |na: Vec<u32>,
                     nd: Vec<u32>,
                     cols: [Vec<u32>; 4],
                     neg_rel: Vec<u32>|
     -> [crate::name_tables::Table<u32>; COL_DUPE_TOPS] {
        let [sd, sa, md, ma] = cols;
        [
            na.into(),
            nd.into(),
            sd.into(),
            sa.into(),
            md.into(),
            ma.into(),
            neg_rel.into(),
        ]
    };

    [
        ColDupeTables {
            total: s_total,
            dupe_bits: s_dupe.into(),
            pair_bits: s_pair.into(),
            tops: pack_tops(s_na, s_nd, s_cols, s_neg_rel),
        },
        ColDupeTables {
            total: m_total,
            dupe_bits: m_dupe.into(),
            pair_bits: m_pair.into(),
            tops: pack_tops(m_na, m_nd, m_cols, m_neg_rel),
        },
    ]
}

pub(super) fn build_single_col_dupe_tables(base: &MmapIndex, is_mtime: bool) -> ColDupeTables {
    let cap = COL_DUPE_TOP;
    let (total, dupe, pair) = if is_mtime {
        build_col_bitmaps(base, MtimeColumn)
    } else {
        build_col_bitmaps(base, SizeColumn)
    };
    base.release_cold_pages();
    let ([na, nd], _) = build_both_name_tops(base, &dupe, total, &[], 0, cap);
    base.release_cold_pages();
    let ([sd, sa], _) = rank_both_bitmaps_by_col(
        base,
        (&dupe, total),
        (&[], 0),
        [SortBy::SizeDesc, SortBy::SizeAsc],
        cap,
    );
    base.release_cold_pages();
    let ([md, ma], _) = rank_both_bitmaps_by_col(
        base,
        (&dupe, total),
        (&[], 0),
        [SortBy::ModifiedDesc, SortBy::ModifiedAsc],
        cap,
    );
    base.release_cold_pages();
    let neg_rel = rank_neg_relevance(base, &dupe, total, cap);
    base.release_cold_pages();
    ColDupeTables {
        total,
        dupe_bits: dupe.into(),
        pair_bits: pair.into(),
        tops: [
            na.into(),
            nd.into(),
            sd.into(),
            sa.into(),
            md.into(),
            ma.into(),
            neg_rel.into(),
        ],
    }
}
