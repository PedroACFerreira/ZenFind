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
    if !cand_is_live(c) {
        base.entries()[c as usize].is_dir()
    } else {
        live[cand_live_idx(c)].is_dir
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
pub(crate) fn has_substring_boost(branch: &QueryBranch) -> bool {
    matches!(
        branch.name_must.first(),
        Some(NameMatcher::Substring { .. })
    )
}

#[inline(always)]
pub(crate) fn score_entry_rec(base: &MmapIndex, id: u32, rec: &crate::format::EntryRec) -> i32 {
    -(base.name_len_of(id).min(200) as i32) * 2
        - (rec.depth as i32) * 18
        - if rec.is_hidden() { 40 } else { 0 }
}

#[inline]
pub(crate) fn score_fields(name: &[u8], depth: u8, is_hidden: bool, branch: &QueryBranch) -> i32 {
    let mut score = 0i32;
    if let Some(NameMatcher::Substring { needle, .. }) = branch.name_must.first() {
        if eq_ascii_casefold(name, &needle.lower) {
            score += 1000;
        } else if starts_with_ascii_casefold(name, &needle.lower) {
            score += 500;
        }
    }
    score -= (name.len().min(200) as i32) * 2;
    score -= (depth as i32) * 18;
    if is_hidden {
        score -= 40;
    }
    score
}

#[inline(always)]
fn score_base_id(base: &MmapIndex, id: u32, branch: &QueryBranch, sub_boost: bool) -> i32 {
    let rec = &base.entries()[id as usize];
    if sub_boost {
        score_fields(base.name_bytes(id), rec.depth, rec.is_hidden(), branch)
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

#[inline]
pub(crate) fn cmp_base(
    base: &MmapIndex,
    a: u32,
    b: u32,
    sort: SortBy,
    branch: &QueryBranch,
) -> Ordering {
    match sort {
        SortBy::Relevance => {
            let sub_boost = has_substring_boost(branch);
            let sa = score_base_id(base, a, branch, sub_boost);
            let sb = score_base_id(base, b, branch, sub_boost);
            sb.cmp(&sa)
                .then_with(|| base.mtime_u32_of(b).cmp(&base.mtime_u32_of(a)))
                .then_with(|| a.cmp(&b))
        }
        SortBy::NameAsc => {
            cmp_bytes_ci(base.name_bytes(a), base.name_bytes(b)).then_with(|| a.cmp(&b))
        }
        SortBy::NameDesc => {
            cmp_bytes_ci(base.name_bytes(b), base.name_bytes(a)).then_with(|| a.cmp(&b))
        }
        SortBy::SizeDesc => base
            .size_of(b)
            .cmp(&base.size_of(a))
            .then_with(|| a.cmp(&b)),
        SortBy::SizeAsc => base
            .size_of(a)
            .cmp(&base.size_of(b))
            .then_with(|| a.cmp(&b)),
        SortBy::ModifiedDesc => base
            .mtime_u32_of(b)
            .cmp(&base.mtime_u32_of(a))
            .then_with(|| a.cmp(&b)),
        SortBy::ModifiedAsc => base
            .mtime_u32_of(a)
            .cmp(&base.mtime_u32_of(b))
            .then_with(|| a.cmp(&b)),
        SortBy::PathAsc => a.cmp(&b),
        SortBy::PathDesc => b.cmp(&a),
    }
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

#[inline]
pub(crate) fn cmp_cand(
    base: &MmapIndex,
    live: &[LiveEntry],
    a: u32,
    b: u32,
    sort: SortBy,
    branch: &QueryBranch,
    _mixed_live: bool,
) -> Ordering {
    if !cand_is_live(a) && !cand_is_live(b) {
        return cmp_base(base, a, b, sort, branch);
    }
    match sort {
        SortBy::Relevance => {
            let score = |c: u32| {
                if !cand_is_live(c) {
                    let e = &base.entries()[c as usize];
                    score_fields(base.name_bytes(c), e.depth, e.is_hidden(), branch)
                } else {
                    let le = &live[cand_live_idx(c)];
                    score_fields(le.name().as_bytes(), le.depth, le.is_hidden, branch)
                }
            };
            score(b)
                .cmp(&score(a))
                .then_with(|| cand_mtime(base, live, b).cmp(&cand_mtime(base, live, a)))
                .then_with(|| a.cmp(&b))
        }
        SortBy::NameAsc => {
            cmp_bytes_ci(cand_name(base, live, a), cand_name(base, live, b)).then_with(|| a.cmp(&b))
        }
        SortBy::NameDesc => {
            cmp_bytes_ci(cand_name(base, live, b), cand_name(base, live, a)).then_with(|| a.cmp(&b))
        }
        SortBy::SizeDesc => cand_size(base, live, b)
            .cmp(&cand_size(base, live, a))
            .then_with(|| a.cmp(&b)),
        SortBy::SizeAsc => cand_size(base, live, a)
            .cmp(&cand_size(base, live, b))
            .then_with(|| a.cmp(&b)),
        SortBy::ModifiedDesc => cand_mtime(base, live, b)
            .cmp(&cand_mtime(base, live, a))
            .then_with(|| a.cmp(&b)),
        SortBy::ModifiedAsc => cand_mtime(base, live, a)
            .cmp(&cand_mtime(base, live, b))
            .then_with(|| a.cmp(&b)),
        SortBy::PathAsc | SortBy::PathDesc => {
            thread_local! {
                static PATH_BUFS: std::cell::RefCell<(Vec<u8>, Vec<u8>)> =
                    const { std::cell::RefCell::new((Vec::new(), Vec::new())) };
            }
            PATH_BUFS.with(|cell| {
                let (pa, pb) = &mut *cell.borrow_mut();
                let (sa, a_dir) = if !cand_is_live(a) {
                    base.reconstruct_path_bytes(a, pa);
                    (pa.as_slice(), base.entries()[a as usize].is_dir())
                } else {
                    let le = &live[cand_live_idx(a)];
                    (le.full_path.as_bytes(), le.is_dir)
                };
                let (sb, b_dir) = if !cand_is_live(b) {
                    base.reconstruct_path_bytes(b, pb);
                    (pb.as_slice(), base.entries()[b as usize].is_dir())
                } else {
                    let le = &live[cand_live_idx(b)];
                    (le.full_path.as_bytes(), le.is_dir)
                };
                let ord = if matches!(sort, SortBy::PathAsc) {
                    cmp_dfs_paths(base, sa, a_dir, sb, b_dir)
                } else {
                    cmp_dfs_paths(base, sb, b_dir, sa, a_dir)
                };
                ord.then_with(|| a.cmp(&b))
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
    branch: &QueryBranch,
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
            live_ids.sort_unstable_by(|a, b| cmp_cand(base, live, *a, *b, sort, branch, true));
            cands.clear();
            let mut b_cur = 0usize;
            for lid in live_ids {
                let ins = b_cur
                    + base_ids[b_cur..].partition_point(|&bid| {
                        cmp_cand(base, live, bid, lid, sort, branch, true)
                            == std::cmp::Ordering::Less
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

        let sub_boost = has_substring_boost(branch);
        match sort {
            SortBy::Relevance => {
                par_sort_keyed(cands, true, |c| {
                    let (sc, mt) = if !cand_is_live(c) {
                        (
                            score_base_id(base, c, branch, sub_boost),
                            base.mtime_u32_of(c),
                        )
                    } else {
                        let le = &live[cand_live_idx(c)];
                        (
                            score_fields(le.name().as_bytes(), le.depth, le.is_hidden, branch),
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
                cands.par_sort_unstable_by(|a, b| {
                    cmp_cand(base, live, *a, *b, sort, branch, mixed_live)
                });
                return;
            }
        }
    }
    cands.sort_unstable_by(|a, b| cmp_cand(base, live, *a, *b, sort, branch, mixed_live));
}

/// Bounded per-chunk top-K accumulator with cutoff pruning for `ModifiedDesc`, `SizeDesc`, and `Relevance`
/// (including queries with substring boosts!).
pub(crate) struct ChunkRanker<'a> {
    base: &'a MmapIndex,
    branch: &'a QueryBranch,
    sort: SortBy,
    bound_k: Option<usize>,
    prune_at: usize,
    count_only: bool,
    sub_boost: bool,
    use_mtime_cutoff: bool,
    use_size_cutoff: bool,
    use_score_cutoff: bool,
    min_mtime: u32,
    min_size: u32,
    min_rel_key: u64,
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
        let bound_k = (take_cap > 0 && take_cap <= 8_192).then_some(take_cap);
        Self {
            base,
            branch,
            sort,
            bound_k,
            prune_at: bound_k.map(|k| (k * 4).max(2_048)).unwrap_or(usize::MAX),
            count_only: take_cap == 0,
            sub_boost: has_substring_boost(branch),
            use_mtime_cutoff: matches!(sort, SortBy::ModifiedDesc),
            use_size_cutoff: matches!(sort, SortBy::SizeDesc),
            use_score_cutoff: matches!(sort, SortBy::Relevance),
            min_mtime: 0,
            min_size: 0,
            min_rel_key: 0,
            count: 0,
            local: Vec::new(),
        }
    }

    #[inline(always)]
    pub fn add_count(&mut self, n: u64) {
        self.count += n;
    }

    #[inline(always)]
    pub fn push(&mut self, id: u32) {
        self.count += 1;
        if self.count_only {
            return;
        }
        if self.use_mtime_cutoff
            && self.min_mtime > 0
            && self.base.mtime_u32_of(id) < self.min_mtime
        {
            return;
        }
        if self.use_size_cutoff && self.min_size > 0 && self.base.size_u32_of(id) < self.min_size {
            return;
        }
        if self.use_score_cutoff && self.min_rel_key > 0 {
            let rec = &self.base.entries()[id as usize];
            let min_score = ((self.min_rel_key >> 32) as i64 + i32::MIN as i64) as i32;
            let min_mt = self.min_rel_key as u32;
            // Reject on score BEFORE unpacking bit-packed `mtime` or touching `name_arena`!
            let base_sc = score_entry_rec(self.base, id, rec);
            if self.sub_boost {
                if base_sc + 1000 < min_score {
                    return;
                }
                let exact_sc = score_fields(
                    self.base.name_bytes(id),
                    rec.depth,
                    rec.is_hidden(),
                    self.branch,
                );
                if exact_sc < min_score
                    || (exact_sc == min_score && self.base.mtime_u32_of(id) < min_mt)
                {
                    return;
                }
            } else if base_sc < min_score
                || (base_sc == min_score && self.base.mtime_u32_of(id) < min_mt)
            {
                return;
            }
        }
        self.local.push(id);
        if let Some(k) = self.bound_k
            && self.local.len() >= self.prune_at
        {
            let cmp = |a: &u32, b: &u32| cmp_base(self.base, *a, *b, self.sort, self.branch);
            self.local.select_nth_unstable_by(k, cmp);
            self.local.truncate(k);
            if self.use_mtime_cutoff {
                self.min_mtime = self
                    .local
                    .iter()
                    .map(|&x| self.base.mtime_u32_of(x))
                    .min()
                    .unwrap_or(0);
            } else if self.use_size_cutoff {
                self.min_size = self
                    .local
                    .iter()
                    .map(|&x| self.base.size_u32_of(x))
                    .min()
                    .unwrap_or(0);
            } else if self.use_score_cutoff {
                let mut min_k = u64::MAX;
                for &x in &self.local {
                    let sc = score_base_id(self.base, x, self.branch, self.sub_boost);
                    let rk = pack_relevance_key(sc, self.base.mtime_u32_of(x));
                    if rk < min_k {
                        min_k = rk;
                    }
                }
                self.min_rel_key = if min_k == u64::MAX { 0 } else { min_k };
            }
        }
    }

    #[inline]
    pub fn finish(mut self) -> (u64, Vec<u32>) {
        if let Some(k) = self.bound_k
            && self.local.len() > k
        {
            let cmp = |a: &u32, b: &u32| cmp_base(self.base, *a, *b, self.sort, self.branch);
            self.local.select_nth_unstable_by(k, cmp);
            self.local.truncate(k);
        }
        (self.count, self.local)
    }
}

// ---------- Everything `dupe:`, `sizedupe:`, & `dmdupe:` (collision-safe parallel sort) ----------

#[inline]
fn hash_bytes_mode(bytes: &[u8], match_case: bool) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    if match_case {
        for &b in bytes {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01B3);
        }
    } else {
        for &b in bytes {
            h ^= b.to_ascii_lowercase() as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01B3);
        }
    }
    h ^ ((bytes.len() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))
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
    if keyed.len() >= 8_192 {
        keyed.par_sort_unstable_by_key(|&(k, _)| k);
    } else {
        keyed.sort_unstable_by_key(|&(k, _)| k);
    }
    cands.clear();
    let n = keyed.len();
    for i in 0..n {
        let k = keyed[i].0;
        let has_prev = i > 0 && keyed[i - 1].0 == k;
        let has_next = i + 1 < n && keyed[i + 1].0 == k;
        if has_prev || has_next {
            cands.push(keyed[i].1);
        }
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
    let mut keyed: Vec<(u64, u32)> = if cands.len() >= 8_192 {
        cands
            .par_iter()
            .map(|&c| (hash_bytes_mode(cand_name(base, live, c), match_case), c))
            .collect()
    } else {
        cands
            .iter()
            .map(|&c| (hash_bytes_mode(cand_name(base, live, c), match_case), c))
            .collect()
    };
    if keyed.len() >= 8_192 {
        keyed.par_sort_unstable_by_key(|&(k, _)| k);
    } else {
        keyed.sort_unstable_by_key(|&(k, _)| k);
    }
    cands.clear();
    let mut i = 0;
    while i < keyed.len() {
        let k = keyed[i].0;
        let start = i;
        while i < keyed.len() && keyed[i].0 == k {
            i += 1;
        }
        let run = &keyed[start..i];
        if run.len() < 2 {
            continue;
        }
        // Verify exact name equality inside each equal-hash run (zero false positives on 64-bit hash collisions).
        let eq = |a: &[u8], b: &[u8]| {
            if match_case {
                a == b
            } else {
                a.eq_ignore_ascii_case(b)
            }
        };
        if run.len() == 2 {
            let na = cand_name(base, live, run[0].1);
            let nb = cand_name(base, live, run[1].1);
            if eq(na, nb) {
                cands.push(run[0].1);
                cands.push(run[1].1);
            }
        } else {
            let first = cand_name(base, live, run[0].1);
            if run[1..]
                .iter()
                .all(|&(_, c)| eq(first, cand_name(base, live, c)))
            {
                cands.extend(run.iter().map(|&(_, c)| c));
            } else {
                for (ai, &(_, ca)) in run.iter().enumerate() {
                    let na = cand_name(base, live, ca);
                    if run
                        .iter()
                        .enumerate()
                        .any(|(bi, &(_, cb))| ai != bi && eq(na, cand_name(base, live, cb)))
                    {
                        cands.push(ca);
                    }
                }
            }
        }
    }
}

pub(crate) fn filter_dupes_by_size(base: &MmapIndex, live: &[LiveEntry], cands: &mut Vec<u32>) {
    filter_dupes_by_key(cands, |c| {
        if cand_is_dir(base, live, c) {
            return None;
        }
        let sz = cand_size(base, live, c);
        (sz > 0).then_some(sz)
    });
}

pub(crate) fn filter_dupes_by_mtime(base: &MmapIndex, live: &[LiveEntry], cands: &mut Vec<u32>) {
    filter_dupes_by_key(cands, |c| {
        let mt = cand_mtime(base, live, c);
        (mt > 0).then_some(mt as u64)
    });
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
