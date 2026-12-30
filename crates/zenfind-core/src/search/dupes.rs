//! Duplicate evaluators (`dupe:`, `sizedupe:`, `dmdupe:`): zero-scan tables, column bitmaps, and streaming fallback.

use rayon::prelude::*;

use crate::format::{COL_BLOCK_SHIFT, COL_BLOCK_SIZE, NAME_META_MULTI_BIT, read_varint};
use crate::index::{CaseFoldAliases, DeltaOverlay, LiveEntry, MmapIndex};
use crate::name_tables::NameDupeTop;
use crate::query::{DupeMode, KindFilter, ParsedQuery, QueryBranch, SortBy};
use crate::search::rank::{
    CHUNK_BOUND_MAX, ChunkRanker, DupeColumn, MtimeColumn, NameDupeBuilder, RankerSeed,
    SharedCutoff, SizeColumn, ValueDupes, ValueDupesLocal, cand_is_live, cand_live_idx,
    cand_make_live, cmp_base, cmp_bytes_ci, cmp_cand, filter_dupes_by_name,
    for_each_live_name_group,
};
use crate::search::verify::{ExtFilter, VerifyFlags};

use super::live_dupes::{NameKey, col_val_of_base};
use super::path_plan::{PathWatermarks, bit_is_set};
use super::plan::{branch_has_regex, has_extra_filters, par_splits};
use super::scan::{ChunkHit, best_col_blocks, mtime_u32_precheck, visit_chunk_hits};

/// Bits of the unique names accepted by `keep` that sort within the first `k` (ties included).
fn first_dup_names(base: &MmapIndex, k: usize, keep: impl Fn(u32) -> bool + Sync) -> Vec<u64> {
    let unc = base.unique_name_count();
    let name = |n: u32| base.name_bytes_by_id(n);
    let prune = |v: &mut Vec<u32>| {
        if v.len() > k {
            let (_, &mut kth, _) =
                v.select_nth_unstable_by(k - 1, |&a, &b| cmp_bytes_ci(name(a), name(b)));
            v.retain(|&n| cmp_bytes_ci(name(n), name(kth)).is_le());
            return Some(kth);
        }
        None
    };
    let mut best: Vec<u32> = (0..unc.div_ceil(65_536))
        .into_par_iter()
        .flat_map_iter(|c| {
            let mut v: Vec<u32> = Vec::new();
            let mut cut: Option<u32> = None;
            let mut next_prune = k.saturating_mul(4).saturating_add(64);
            for n in (c * 65_536)..((c + 1) * 65_536).min(unc) {
                if keep(n) && cut.is_none_or(|w| cmp_bytes_ci(name(n), name(w)).is_le()) {
                    v.push(n);
                    if v.len() >= next_prune {
                        cut = prune(&mut v).or(cut);
                        next_prune = v.len().saturating_mul(2).max(k.saturating_mul(4) + 64);
                    }
                }
            }
            prune(&mut v);
            v
        })
        .collect();
    prune(&mut best);
    let mut bits = vec![0u64; (unc as usize).div_ceil(64)];
    for n in best {
        bits[(n >> 6) as usize] |= 1u64 << (n & 63);
    }
    bits
}

/// Visit the surviving entries of `kind` in `[lo, hi)` whose `column` value is not zero and which `cutoff`
/// leaves in the running, as `f(id, stored value)`, until it returns false.
#[allow(clippy::too_many_arguments)]
fn visit_column_until(
    base: &MmapIndex,
    column: impl DupeColumn,
    (lo, hi): (u32, u32),
    kind: KindFilter,
    delta: &DeltaOverlay,
    cutoff: Option<&SharedCutoff>,
    mut f: impl FnMut(u32, u32) -> bool,
) {
    if lo >= hi {
        return;
    }
    let mut del = delta.cursor_for_range(lo, hi);
    let has_del = del.has_any();
    let blocks = column.blocks(base);
    let mut buf = [0u32; COL_BLOCK_SIZE];
    let first_block = (lo as usize) >> COL_BLOCK_SHIFT;
    let end_block = (hi as usize).div_ceil(COL_BLOCK_SIZE);
    for (bi, blk) in (first_block..).zip(&blocks[first_block..end_block]) {
        if blk.max_val == 0 {
            continue;
        }
        let first = (bi << COL_BLOCK_SHIFT) as u32;
        let lane_lo = lo.saturating_sub(first);
        let lane_hi = (hi - first).min(COL_BLOCK_SIZE as u32);
        let mut mask = (u128::MAX << lane_lo) & (u128::MAX >> (COL_BLOCK_SIZE as u32 - lane_hi));
        match kind {
            KindFilter::Any => {}
            KindFilter::FilesOnly => mask &= !base.dir_mask_block128(bi),
            KindFilter::DirsOnly => mask &= base.dir_mask_block128(bi),
        }
        if let Some(cutoff) = cutoff {
            mask &= cutoff.contenders(base, bi, lane_hi as usize);
        }
        if mask == 0 {
            continue;
        }
        if blk.min_val == blk.max_val {
            buf[lane_lo as usize..lane_hi as usize].fill(blk.min_val);
        } else {
            column.unpack(base, bi, &mut buf);
        }
        let block_has_del = has_del && del.block128_has_deletions_asc(bi);
        if mask == u128::MAX && !block_has_del {
            for (id, &val) in (first..).zip(&buf) {
                if val != 0 && !f(id, val) {
                    return;
                }
            }
            continue;
        }
        while mask != 0 {
            let lane = mask.trailing_zeros();
            mask &= mask - 1;
            let val = buf[lane as usize];
            let id = first + lane;
            if val != 0 && !(block_has_del && del.is_deleted_asc(id)) && !f(id, val) {
                return;
            }
        }
    }
}

/// Bound duplicate `live_hits` pushed into `out` to at most `take_cap` via top-K selection
/// so 150k+ live overlay entries never bloat downstream sorting when `take_cap` is small.
fn push_bounded_live_dups(
    base: &MmapIndex,
    live: &[LiveEntry],
    branch: &QueryBranch,
    sort: SortBy,
    take_cap: usize,
    live_dups: &mut Vec<u32>,
    out: &mut Vec<u32>,
) {
    if take_cap == 0 || live_dups.is_empty() {
        return;
    }
    let branches = std::slice::from_ref(branch);
    if live_dups.len() > take_cap {
        let cmp = |a: &u32, b: &u32| cmp_cand(base, live, *a, *b, sort, branches);
        if live_dups.len() >= 16_384 && take_cap <= CHUNK_BOUND_MAX {
            let chunk_sz = (live_dups.len() / par_splits()).clamp(4_096, 32_768);
            let mut reduced: Vec<u32> = live_dups
                .par_chunks(chunk_sz)
                .fold(Vec::new, |mut acc, slice| {
                    acc.extend_from_slice(slice);
                    if acc.len() >= take_cap * 4 {
                        acc.select_nth_unstable_by(take_cap - 1, cmp);
                        acc.truncate(take_cap);
                    }
                    acc
                })
                .reduce(Vec::new, |mut a, b| {
                    a.extend(b);
                    if a.len() > take_cap {
                        a.select_nth_unstable_by(take_cap - 1, cmp);
                        a.truncate(take_cap);
                    }
                    a
                });
            if reduced.len() > take_cap {
                reduced.select_nth_unstable_by(take_cap - 1, cmp);
                reduced.truncate(take_cap);
            }
            out.extend_from_slice(&reduced);
            return;
        }
        live_dups.select_nth_unstable_by(take_cap - 1, cmp);
        live_dups.truncate(take_cap);
    }
    out.extend_from_slice(live_dups);
}

/// Zero-entry-scan `DupeMode::Name` fast path for unfiltered full-index queries
/// (`take_cap == 0` or `SortBy::NameAsc | SortBy::NameDesc`).
///
/// Reads ONLY `name_entry_meta` + leading varint counts in `name_postings` (+ O(|delta|) deletions
/// and `live_hits`), materializing postings only for the top `take_cap` duplicate names. Case counts
/// when there are no `aliases`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn eval_zero_scan_name_dupe(
    base: &MmapIndex,
    branch: &QueryBranch,
    delta: &DeltaOverlay,
    live_hits: &[u32],
    aliases: Option<&CaseFoldAliases>,
    sort: SortBy,
    take_cap: usize,
) -> (u64, Vec<u32>) {
    use rustc_hash::FxHashMap;

    let total = base.entry_count() as u32;
    let unc = base.unique_name_count() as usize;
    let live = &delta.added;
    let entries = base.entries();
    let name_meta = base.name_entry_meta();
    let name_postings = base.name_postings();

    // 1. Pre-count deleted base entries per `name_id` in O(|deleted|).
    let mut del_by_nid: FxHashMap<u32, u32> = FxHashMap::default();
    if delta.deleted_approx_count() > 0 {
        delta.for_each_deleted_base_id(total, |del_id| {
            let nid = entries[del_id as usize].name_id;
            *del_by_nid.entry(nid).or_insert(0) += 1;
        });
    }
    let has_del = !del_by_nid.is_empty();

    let base_alive_count = |nid: u32| -> u32 {
        let raw = base.name_base_count(nid);
        if raw == 0 || !has_del {
            return raw;
        }
        raw.saturating_sub(del_by_nid.get(&nid).copied().unwrap_or(0))
    };

    // 2. Group `live_hits` into base-matched canonical classes + live-only duplicate groups.
    let match_case = aliases.is_none();
    let mut live_by_canon: FxHashMap<u32, Vec<u32>> = FxHashMap::default();
    let mut live_only_dups: Vec<u32> = Vec::new();
    for_each_live_name_group(
        base,
        live,
        live_hits,
        aliases,
        match_case,
        |matched_c, slice| {
            if let Some(c) = matched_c {
                live_by_canon.entry(c).or_default().extend_from_slice(slice);
            } else if slice.len() >= 2 {
                live_only_dups.extend_from_slice(slice);
            }
        },
    );

    // 3. Accumulate exact counts for all special classes (case-fold alias groups + live-matched).
    let mut special_counts: FxHashMap<u32, u64> = FxHashMap::default();
    if let Some(a) = aliases {
        let counts: Vec<(u32, u32, u32)> = a
            .iter_canon_pairs()
            .map(|(alias, canon)| (canon, base_alive_count(canon), base_alive_count(alias)))
            .collect();
        for (canon, own, alias_count) in counts {
            *special_counts.entry(canon).or_insert(own as u64) += alias_count as u64;
        }
    }
    for (&canon_nid, lcs) in &live_by_canon {
        let e = special_counts
            .entry(canon_nid)
            .or_insert_with(|| base_alive_count(canon_nid) as u64);
        *e += lcs.len() as u64;
    }

    let desc = matches!(sort, SortBy::NameDesc);
    let cmp_name = |a: u32, b: u32| -> std::cmp::Ordering {
        let ord = cmp_bytes_ci(base.name_bytes_by_id(a), base.name_bytes_by_id(b));
        if desc { ord.reverse() } else { ord }
    };
    let prune = |v: &mut Vec<u32>| -> Option<u32> {
        if take_cap > 0 && v.len() > take_cap {
            let (_, &mut kth, _) = v.select_nth_unstable_by(take_cap - 1, |&a, &b| cmp_name(a, b));
            v.retain(|&n| cmp_name(n, kth).is_le());
            return Some(kth);
        }
        None
    };

    // 4. Parallel pass over `name_entry_meta` (`0..unc`), skipping singletons (~78%) in 1 bit test.
    let has_live_map = !live_by_canon.is_empty();
    let chunk_results: Vec<(u64, Vec<u32>)> = name_meta
        .par_chunks(65_536)
        .enumerate()
        .map(|(ci, chunk)| {
            let base_nid = (ci * 65_536) as u32;
            let mut local_sum = 0u64;
            let mut best: Vec<u32> = Vec::new();
            let mut cut: Option<u32> = None;
            let mut next_prune = take_cap.saturating_mul(4).saturating_add(64);
            for (off, &meta) in chunk.iter().enumerate() {
                if meta == u32::MAX || (meta & NAME_META_MULTI_BIT) == 0 {
                    continue;
                }
                let nid = base_nid + off as u32;
                if aliases.is_some_and(|a| a.has_alias_bit(nid)) {
                    continue;
                }
                if has_live_map && live_by_canon.contains_key(&nid) {
                    continue;
                }
                let mut pos = (meta & !NAME_META_MULTI_BIT) as usize;
                let raw = read_varint(name_postings, &mut pos).unwrap_or(0);
                let alive = if has_del {
                    raw.saturating_sub(del_by_nid.get(&nid).copied().unwrap_or(0))
                } else {
                    raw
                };
                if alive < 2 {
                    continue;
                }
                local_sum += alive as u64;
                if take_cap > 0 && cut.is_none_or(|w| cmp_name(nid, w).is_le()) {
                    best.push(nid);
                    if best.len() >= next_prune {
                        cut = prune(&mut best).or(cut);
                        next_prune = best
                            .len()
                            .saturating_mul(2)
                            .max(take_cap.saturating_mul(4).saturating_add(64));
                    }
                }
            }
            prune(&mut best);
            (local_sum, best)
        })
        .collect();

    let mut exact_total: u64 = live_only_dups.len() as u64;
    let mut best_nids: Vec<u32> = Vec::new();
    for (s, v) in chunk_results {
        exact_total += s;
        if take_cap > 0 {
            best_nids.extend_from_slice(&v);
        }
    }
    for (&canon_nid, &cnt) in &special_counts {
        if cnt >= 2 {
            exact_total += cnt;
            if take_cap > 0 && base_alive_count(canon_nid) >= 1 {
                best_nids.push(canon_nid);
            }
        }
    }
    if take_cap > 0
        && let Some(a) = aliases
    {
        for (alias_nid, canon_nid) in a.iter_canon_pairs() {
            if special_counts.get(&canon_nid).copied().unwrap_or(0) >= 2
                && base_alive_count(alias_nid) >= 1
            {
                best_nids.push(alias_nid);
            }
        }
    }

    if take_cap == 0 || exact_total == 0 {
        return (exact_total, Vec::new());
    }

    // 5. Sort surviving top duplicate `name_id`s and materialize only up to `take_cap` base entries,
    // handling `cmp_bytes_ci` ties across distinct spellings (e.g. `"Foo"` & `"foo"`) accurately.
    prune(&mut best_nids);
    best_nids.sort_unstable_by(|&a, &b| cmp_name(a, b).then_with(|| a.cmp(&b)));

    let mut out: Vec<u32> = Vec::with_capacity(take_cap.min(unc.max(1)));
    let mut group_ids: Vec<u32> = Vec::new();
    let mut gi = 0usize;
    while gi < best_nids.len() && out.len() < take_cap {
        let first = best_nids[gi];
        let mut gj = gi + 1;
        while gj < best_nids.len() && cmp_name(first, best_nids[gj]) == std::cmp::Ordering::Equal {
            gj += 1;
        }
        let need = take_cap - out.len();
        if gj - gi == 1 {
            base.expand_name_id_first_alive(first, delta, need, &mut out);
        } else {
            group_ids.clear();
            for &nid in &best_nids[gi..gj] {
                base.expand_name_id_first_alive(nid, delta, need, &mut group_ids);
            }
            if group_ids.len() > need {
                group_ids.select_nth_unstable(need - 1);
                group_ids.truncate(need);
            }
            out.extend_from_slice(&group_ids);
        }
        gi = gj;
    }

    // 6. Fold bounded duplicate live entries into `out` (downstream merges & truncates to `take_cap`).
    let mut live_dups = live_only_dups;
    for (&canon_nid, lcs) in &live_by_canon {
        if special_counts.get(&canon_nid).copied().unwrap_or(0) >= 2 {
            live_dups.extend_from_slice(lcs);
        }
    }
    push_bounded_live_dups(base, live, branch, sort, take_cap, &mut live_dups, &mut out);
    (exact_total, out)
}

/// Entries kept in each [`NameDupeTop`].
const NAME_DUPE_TOP: usize = 2_048;

/// With more deleted base entries than this, counting them name by name is no longer a shortcut.
const MAX_COUNTED_DELETIONS: u64 = 500_000;

/// The unique names of `base` that more than one of its entries has.
struct RepeatedNames {
    /// Entries with such a name.
    total: u64,
    /// One bit per name id.
    bits: Vec<u64>,
}

impl RepeatedNames {
    /// Case counts when there are no `aliases`.
    fn find(base: &MmapIndex, aliases: Option<&CaseFoldAliases>) -> Self {
        const WORDS_PER_TASK: usize = 1_024;
        let unc = base.unique_name_count();
        let mut bits = vec![0u64; (unc as usize).div_ceil(64)];
        let mut total: u64 = bits
            .par_chunks_mut(WORDS_PER_TASK)
            .enumerate()
            .map(|(task, words)| {
                let first = (task * WORDS_PER_TASK * 64) as u32;
                let mut entries = 0u64;
                for nid in first..(first + words.len() as u32 * 64).min(unc) {
                    let n = base.name_base_count(nid);
                    if n >= 2 && !aliases.is_some_and(|a| a.has_alias_bit(nid)) {
                        words[((nid - first) >> 6) as usize] |= 1u64 << (nid & 63);
                        entries += n as u64;
                    }
                }
                entries
            })
            .sum();
        let pairs: Vec<(u32, u32)> = aliases
            .into_iter()
            .flat_map(|a| a.pairs_by_canon())
            .collect();
        for same in pairs.chunk_by(|a, b| a.1 == b.1) {
            let spellings = || same.iter().map(|&(alias, _)| alias).chain([same[0].1]);
            let n: u64 = spellings()
                .map(|nid| base.name_base_count(nid) as u64)
                .sum();
            if n >= 2 {
                total += n;
                for nid in spellings() {
                    bits[(nid >> 6) as usize] |= 1u64 << (nid & 63);
                }
            }
        }
        Self { total, bits }
    }

    /// The first [`NAME_DUPE_TOP`] of their entries in `sort` order.
    fn first_entries(
        &self,
        base: &MmapIndex,
        aliases: Option<&CaseFoldAliases>,
        sort: SortBy,
    ) -> Vec<u32> {
        const CHUNK: u32 = 65_536;
        let cap = NAME_DUPE_TOP;
        let everything = QueryBranch::default();
        let entries = base.entries();
        let total = entries.len() as u32;
        // A corrupt index may hold a name id past the end.
        let repeats = |id: u32| {
            let nid = entries[id as usize].name_id;
            (self.bits.get((nid >> 6) as usize)).is_some_and(|w| (w >> (nid & 63)) & 1 != 0)
        };
        let mut first: Vec<u32> = match sort {
            SortBy::Relevance | SortBy::NameAsc | SortBy::NameDesc => {
                let no_changes = crate::search::empty_delta();
                eval_zero_scan_name_dupe(base, &everything, no_changes, &[], aliases, sort, cap).1
            }
            SortBy::PathAsc | SortBy::PathDesc => {
                let forward = sort == SortBy::PathAsc;
                let chunks = total.div_ceil(CHUNK);
                let mut found = Vec::new();
                let mut done = 0;
                while done < chunks && found.len() < cap {
                    let wave = done..chunks.min(done + 16);
                    done = wave.end;
                    found.par_extend(wave.into_par_iter().flat_map_iter(|c| {
                        let c = if forward { c } else { chunks - 1 - c };
                        let mut ids = c * CHUNK..total.min((c + 1) * CHUNK);
                        let next = move || if forward { ids.next() } else { ids.next_back() };
                        std::iter::from_fn(next).filter(|&id| repeats(id)).take(cap)
                    }));
                }
                found
            }
            SortBy::SizeDesc | SortBy::SizeAsc | SortBy::ModifiedDesc | SortBy::ModifiedAsc => {
                let cutoff = SharedCutoff::new(sort, cap).expect("these sorts have a column");
                // As in `scan_range_parallel`: the most promising blocks give a bound for all others.
                let mut seed_ranker = ChunkRanker::new(base, &everything, sort, cap);
                seed_ranker.share_cutoff(Some(&cutoff));
                for bi in best_col_blocks(cutoff.blocks(base), 0, total, &cutoff) {
                    let lo = bi << COL_BLOCK_SHIFT;
                    let count = (total - lo).min(COL_BLOCK_SIZE as u32);
                    let mut mask = cutoff.contenders(base, bi as usize, count as usize)
                        & (u128::MAX >> (COL_BLOCK_SIZE as u32 - count));
                    while mask != 0 {
                        let id = lo + mask.trailing_zeros();
                        mask &= mask - 1;
                        if repeats(id) {
                            seed_ranker.push(id);
                        }
                    }
                }
                seed_ranker.finish();

                let blocks = total.div_ceil(COL_BLOCK_SIZE as u32);
                let per_task = CHUNK >> COL_BLOCK_SHIFT;
                (0..blocks.div_ceil(per_task))
                    .into_par_iter()
                    .fold(
                        || {
                            let mut r = ChunkRanker::new(base, &everything, sort, cap);
                            r.share_cutoff(Some(&cutoff));
                            r
                        },
                        |mut ranker, t| {
                            for bi in t * per_task..blocks.min((t + 1) * per_task) {
                                let lo = bi << COL_BLOCK_SHIFT;
                                let count = (total - lo).min(COL_BLOCK_SIZE as u32);
                                let mut mask = cutoff.contenders(base, bi as usize, count as usize)
                                    & (u128::MAX >> (COL_BLOCK_SIZE as u32 - count));
                                while mask != 0 {
                                    let id = lo + mask.trailing_zeros();
                                    mask &= mask - 1;
                                    if repeats(id) {
                                        ranker.push(id);
                                    }
                                }
                            }
                            ranker
                        },
                    )
                    .reduce(
                        || ChunkRanker::new(base, &everything, sort, cap),
                        |mut a, b| {
                            a.merge(b);
                            a
                        },
                    )
                    .finish()
                    .1
            }
        };
        let cmp = |a: &u32, b: &u32| cmp_base(base, *a, *b, sort, &everything);
        if first.len() > cap {
            first.select_nth_unstable_by(cap - 1, cmp);
            first.truncate(cap);
        }
        first.sort_unstable_by(cmp);
        first
    }
}

/// What a plain `dupe:` lists in every order but relevance, ignoring case and not: as stored in the name
/// tables of an index file.
pub(crate) fn all_name_dupe_tops(base: &MmapIndex, aliases: &CaseFoldAliases) -> Vec<NameDupeTop> {
    let modes = [Some(aliases), None];
    let names = modes.map(|aliases| RepeatedNames::find(base, aliases));
    let sorts = [
        SortBy::NameAsc,
        SortBy::NameDesc,
        SortBy::PathAsc,
        SortBy::PathDesc,
        SortBy::SizeDesc,
        SortBy::SizeAsc,
        SortBy::ModifiedDesc,
        SortBy::ModifiedAsc,
    ];
    debug_assert!(sorts.iter().enumerate().all(|(i, &s)| s as usize == i + 1));
    let orders = sorts.iter().flat_map(|&sort| [(sort, 0), (sort, 1)]);
    orders
        .map(|(sort, mode)| {
            let top = NameDupeTop {
                total: names[mode].total,
                first: names[mode].first_entries(base, modes[mode], sort).into(),
            };
            // Release cold mmap pages after EACH sort-order pair (`(NameAsc, NameDesc)`,
            // `(PathAsc, PathDesc)`, `(SizeDesc, SizeAsc)`, `(ModifiedDesc, ModifiedAsc)`).
            if matches!(
                sort,
                SortBy::NameDesc | SortBy::PathDesc | SortBy::SizeAsc | SortBy::ModifiedAsc
            ) && mode == 1
            {
                base.release_cold_pages();
            }
            top
        })
        .collect()
}

/// Every base entry that shares its filename: how many, and the first [`NAME_DUPE_TOP`] in `sort` order.
/// Worked out once per index.
pub(crate) fn name_dupe_top(base: &MmapIndex, sort: SortBy, match_case: bool) -> &NameDupeTop {
    if let Some(top) = base.known_name_dupe_top(sort, match_case) {
        return top;
    }
    let aliases = (!match_case).then(|| base.case_fold_aliases());
    let names = RepeatedNames::find(base, aliases);
    let top = NameDupeTop {
        total: names.total,
        first: names.first_entries(base, aliases, sort).into(),
    };
    // Not inside `get_or_init`: the parallel work above must never wait for itself.
    let slot = &base.name_dupe_slot(sort, match_case).top;
    slot.get_or_init(|| top)
}

/// `dupe:` without any filter, from what is stored about the index file and [`LiveNameDupes`]. `None` for
/// any other search, or when the stored entries do not reach far enough.
pub(crate) fn try_eval_unfiltered_name_dupe(
    base: &MmapIndex,
    query: &ParsedQuery,
    delta: &DeltaOverlay,
    flags: VerifyFlags,
    sort: SortBy,
    take_cap: usize,
) -> Option<(u64, Vec<u32>)> {
    let [branch] = &query.branches[..] else {
        return None;
    };
    if query.dupe_mode != DupeMode::Name
        || query.dupe_negated
        || take_cap > NAME_DUPE_TOP
        || base.entry_count() == 0
        || base.unique_name_count() == 0
        || !flags.include_hidden
        || flags.skip_ignored
        || branch.unsatisfiable
        || branch.kind != KindFilter::Any
        || branch.in_dir.is_some()
        || branch.parent_dir.is_some()
        || branch.exts_constrained
        || !branch.exts_include.is_empty()
        || branch.size_range.is_some()
        || branch.mtime_range.is_some()
        || branch.empty_filter.is_some()
        || has_extra_filters(branch, false, false)
        || delta.deleted_approx_count() > MAX_COUNTED_DELETIONS
    {
        return None;
    }
    let match_case = query.modes.match_case;
    // The total is the same in every order.
    let sort = if take_cap == 0 || sort == SortBy::Relevance {
        SortBy::NameAsc
    } else {
        sort
    };
    if base.known_name_dupe_top(sort, match_case).is_none() {
        base.ensure_name_tables();
        // A command that runs one search and exits never profits from working this out.
        let asked = &base.name_dupe_slot(sort, match_case).asked;
        if base.known_name_dupe_top(sort, match_case).is_none()
            && !asked.swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            return None;
        }
    }
    let top = name_dupe_top(base, sort, match_case);
    // Any duplicate not in `first` comes after all of `first`.
    let entries = base.entries();
    let ec = entries.len() as u32;
    if top.first.iter().any(|&id| id >= ec) {
        return None;
    }
    let complete = top.first.len() as u64 >= top.total;
    if delta.alive_count == 0 && !delta.has_deletions() {
        let out: Vec<u32> = top.first.iter().copied().take(take_cap).collect();
        return (complete || out.len() == take_cap).then_some((top.total, out));
    }

    let aliases = (!match_case).then(|| base.case_fold_aliases());
    let by_name = matches!(sort, SortBy::NameAsc | SortBy::NameDesc);
    let in_order = by_name && take_cap > 0;
    let changes = delta
        .name_dupes(match_case)
        .up_to_date(base, delta, aliases, in_order);
    let total = top.total.saturating_add_signed(changes.total_change);
    if take_cap == 0 {
        return Some((total, Vec::new()));
    }

    let mut out: Vec<u32> = top
        .first
        .iter()
        .copied()
        .filter(|&id| {
            let nid = entries[id as usize].name_id;
            !delta.is_base_deleted(id)
                && changes.still_repeats(aliases.map_or(nid, |a| a.canonical_of(nid)))
        })
        .take(take_cap)
        .collect();
    if out.len() < take_cap && !complete {
        return None;
    }
    let mut fresh: Vec<u32> = Vec::new();
    match &changes.order {
        Some(order) if by_name => {
            let mut last: Option<&NameKey> = None;
            let mut names = order.iter();
            let next = || match sort {
                SortBy::NameDesc => names.next_back(),
                _ => names.next(),
            };
            for key in std::iter::from_fn(next) {
                // Names that differ only in case rank equally.
                if fresh.len() >= take_cap && !last.is_some_and(|l| l.same_name(key)) {
                    break;
                }
                changes.push_fresh(key.id, base, delta, take_cap, &mut fresh);
                last = Some(key);
            }
        }
        _ => {
            for id in 0..changes.names.len() as u32 {
                if changes.names[id as usize].has_fresh() {
                    changes.push_fresh(id, base, delta, usize::MAX, &mut fresh);
                }
            }
        }
    }
    push_bounded_live_dups(
        base,
        &delta.added,
        branch,
        sort,
        take_cap,
        &mut fresh,
        &mut out,
    );
    Some((total, out))
}

fn scan_bitmap_path_order(
    dupe_bits: &[u64],
    entry_count: usize,
    negated: bool,
    forward: bool,
    take_cap: usize,
    mut keep: impl FnMut(u32) -> bool,
) -> Vec<u32> {
    if take_cap == 0 || entry_count == 0 || dupe_bits.is_empty() {
        return Vec::new();
    }
    let last_wi = dupe_bits.len() - 1;
    let rem = entry_count & 63;
    let last_mask = if rem == 0 {
        u64::MAX
    } else {
        (1u64 << rem) - 1
    };
    let mut out = Vec::with_capacity(take_cap.min(4_096));

    if forward {
        for (wi, &raw) in dupe_bits.iter().enumerate() {
            let mut w = if negated { !raw } else { raw };
            if wi == last_wi {
                w &= last_mask;
            }
            let base_id = (wi as u32) << 6;
            while w != 0 {
                let tz = w.trailing_zeros();
                w &= w - 1;
                let id = base_id + tz;
                if keep(id) {
                    out.push(id);
                    if out.len() >= take_cap {
                        return out;
                    }
                }
            }
        }
    } else {
        for (wi, &raw) in dupe_bits.iter().enumerate().rev() {
            let mut w = if negated { !raw } else { raw };
            if wi == last_wi {
                w &= last_mask;
            }
            let base_id = (wi as u32) << 6;
            while w != 0 {
                let bit = 63 - w.leading_zeros();
                w &= !(1u64 << bit);
                let id = base_id + bit;
                if keep(id) {
                    out.push(id);
                    if out.len() >= take_cap {
                        return out;
                    }
                }
            }
        }
    }
    out
}

fn rank_base_predicate(
    base: &MmapIndex,
    branch: &QueryBranch,
    sort: SortBy,
    take_cap: usize,
    keep: impl Fn(u32) -> bool + Sync,
) -> Vec<u32> {
    let total = base.entry_count() as u32;
    if total == 0 || take_cap == 0 {
        return Vec::new();
    }
    const CHUNK: u32 = 131_072;
    let mut chunks = Vec::new();
    let mut cur = 0u32;
    if total > 32_768 {
        chunks.push((u32::MAX, 0, 32_768));
        cur = 32_768;
    }
    while cur < total {
        let next = cur.saturating_add(CHUNK).min(total);
        chunks.push((u32::MAX, cur, next));
        cur = next;
    }
    let cutoff = SharedCutoff::new(sort, take_cap);
    if let Some(shared) = &cutoff {
        let mut ranker = ChunkRanker::new(base, branch, sort, take_cap);
        ranker.share_cutoff(Some(shared));
        for bi in best_col_blocks(shared.blocks(base), 0, total, shared) {
            let first = bi << COL_BLOCK_SHIFT;
            let count = (total - first).min(COL_BLOCK_SIZE as u32) as usize;
            let mut mask = shared.contenders(base, bi as usize, count)
                & (u128::MAX >> (COL_BLOCK_SIZE - count));
            while mask != 0 {
                let id = first + mask.trailing_zeros();
                mask &= mask - 1;
                if keep(id) {
                    ranker.push(id);
                }
            }
        }
        ranker.finish();
    }
    rank_chunks(
        base,
        branch,
        sort,
        take_cap,
        &chunks,
        cutoff.is_none(),
        |(_, lo, hi), ranker| {
            ranker.share_cutoff(cutoff.as_ref());
            if let Some(shared) = &cutoff {
                let b_lo = (lo as usize) >> COL_BLOCK_SHIFT;
                let b_hi = (hi as usize).div_ceil(COL_BLOCK_SIZE);
                for bi in b_lo..b_hi {
                    let first = (bi << COL_BLOCK_SHIFT) as u32;
                    let lane_lo = lo.saturating_sub(first);
                    let lane_hi = (hi - first).min(COL_BLOCK_SIZE as u32);
                    let mut mask = shared.contenders(base, bi, lane_hi as usize)
                        & (u128::MAX << lane_lo)
                        & (u128::MAX >> (COL_BLOCK_SIZE as u32 - lane_hi));
                    while mask != 0 {
                        let id = first + mask.trailing_zeros();
                        mask &= mask - 1;
                        if keep(id) {
                            ranker.push(id);
                        }
                    }
                }
            } else {
                for id in lo..hi {
                    if keep(id) {
                        ranker.push(id);
                    }
                }
            }
        },
    )
    .1
}

/// Instant `ZFNCFLD2` evaluator for unfiltered `sizedupe:`, `!sizedupe:`, `dmdupe:`, and `!dmdupe:`.
pub(crate) fn try_eval_unfiltered_col_dupe(
    base: &MmapIndex,
    query: &ParsedQuery,
    delta: &DeltaOverlay,
    flags: VerifyFlags,
    sort: SortBy,
    take_cap: usize,
) -> Option<(u64, Vec<u32>)> {
    let [branch] = &query.branches[..] else {
        return None;
    };
    let is_mtime = match query.dupe_mode {
        DupeMode::Size => false,
        DupeMode::Modified => true,
        DupeMode::None | DupeMode::Name => return None,
    };
    let kind_ok = branch.kind == KindFilter::Any
        || (!is_mtime && !query.dupe_negated && branch.kind == KindFilter::FilesOnly);
    if take_cap > CHUNK_BOUND_MAX
        || base.entry_count() == 0
        || !flags.include_hidden
        || flags.skip_ignored
        || branch.unsatisfiable
        || !kind_ok
        || branch.in_dir.is_some()
        || branch.parent_dir.is_some()
        || branch.exts_constrained
        || !branch.exts_include.is_empty()
        || branch.size_range.is_some()
        || branch.mtime_range.is_some()
        || branch.empty_filter.is_some()
        || has_extra_filters(branch, false, false)
        || delta.deleted_approx_count() > MAX_COUNTED_DELETIONS
    {
        return None;
    }

    #[cfg(test)]
    if base.col_dupes_disabled() {
        return None;
    }

    if base.known_col_dupes(is_mtime).is_none() {
        base.ensure_name_tables();
        let slot = base.col_dupe_slot(is_mtime);
        if base.known_col_dupes(is_mtime).is_none() {
            if !slot.asked.swap(true, std::sync::atomic::Ordering::Relaxed) {
                return None;
            }
            let built = super::rank::build_single_col_dupe_tables(base, is_mtime);
            let _ = slot.tables.set(built);
        }
    }
    let col = base.known_col_dupes(is_mtime)?;
    let ec = base.entry_count();
    let negated = query.dupe_negated;

    if delta.alive_count == 0 && !delta.has_deletions() {
        let total = if negated {
            (ec as u64).saturating_sub(col.total as u64)
        } else {
            col.total as u64
        };
        if total == 0 || take_cap == 0 {
            return Some((total, Vec::new()));
        }
        if matches!(sort, SortBy::PathAsc | SortBy::PathDesc) {
            let out = scan_bitmap_path_order(
                &col.dupe_bits,
                ec,
                negated,
                sort == SortBy::PathAsc,
                take_cap,
                |_| true,
            );
            return Some((total, out));
        }
        if let Some(top) = col
            .top_for(sort, negated)
            .filter(|s| s.iter().all(|&id| (id as usize) < ec))
        {
            let complete = top.len() as u64 >= total;
            if complete || top.len() >= take_cap {
                return Some((total, top[..take_cap.min(top.len())].to_vec()));
            }
        }
        let out = rank_base_predicate(base, branch, sort, take_cap, |id| {
            col.is_dupe(id) != negated
        });
        return Some((total, out));
    }

    let changes = delta
        .col_dupes(is_mtime)
        .up_to_date(base, delta, col, is_mtime);
    let dupe_total = (col.total as u64).saturating_add_signed(changes.total_change);
    let total = if negated {
        ((ec as u64 - delta.deleted_approx_count()) + delta.alive_count).saturating_sub(dupe_total)
    } else {
        dupe_total
    };
    if total == 0 || take_cap == 0 {
        return Some((total, Vec::new()));
    }

    if !negated {
        let keep_stored = |id: u32| -> bool {
            !delta.is_base_deleted(id)
                && (changes.demoted_vals.is_empty()
                    || !changes
                        .demoted_vals
                        .contains(&col_val_of_base(base, is_mtime, id)))
        };
        let mut out = if matches!(sort, SortBy::PathAsc | SortBy::PathDesc) {
            scan_bitmap_path_order(
                &col.dupe_bits,
                ec,
                false,
                sort == SortBy::PathAsc,
                take_cap,
                keep_stored,
            )
        } else if let Some(top) = col
            .top_for(sort, false)
            .filter(|s| s.iter().all(|&id| (id as usize) < ec))
        {
            let v: Vec<u32> = top
                .iter()
                .copied()
                .filter(|&id| keep_stored(id))
                .take(take_cap)
                .collect();
            let complete = top.len() as u64 >= col.total as u64;
            if v.len() >= take_cap || complete {
                v
            } else {
                rank_base_predicate(base, branch, sort, take_cap, |id| {
                    col.is_dupe(id) && keep_stored(id)
                })
            }
        } else {
            rank_base_predicate(base, branch, sort, take_cap, |id| {
                col.is_dupe(id) && keep_stored(id)
            })
        };
        let mut fresh =
            Vec::with_capacity(changes.promoted_base_list.len() + changes.live_dups.len());
        fresh.extend_from_slice(&changes.promoted_base_list);
        fresh.extend_from_slice(&changes.live_dups);
        push_bounded_live_dups(
            base,
            &delta.added,
            branch,
            sort,
            take_cap,
            &mut fresh,
            &mut out,
        );
        return Some((total, out));
    }

    let keep_non_dupe = |id: u32| -> bool {
        if delta.is_base_deleted(id) {
            false
        } else if !col.is_dupe(id) {
            !changes.promoted_base.contains(&id)
        } else {
            !changes.demoted_vals.is_empty()
                && changes
                    .demoted_vals
                    .contains(&col_val_of_base(base, is_mtime, id))
        }
    };
    let mut out = if matches!(sort, SortBy::PathAsc | SortBy::PathDesc) {
        let forward = sort == SortBy::PathAsc;
        if changes.demoted_vals.is_empty() {
            scan_bitmap_path_order(&col.dupe_bits, ec, true, forward, take_cap, |id| {
                !delta.is_base_deleted(id) && !changes.promoted_base.contains(&id)
            })
        } else if forward {
            (0..ec as u32)
                .filter(|&id| keep_non_dupe(id))
                .take(take_cap)
                .collect()
        } else {
            (0..ec as u32)
                .rev()
                .filter(|&id| keep_non_dupe(id))
                .take(take_cap)
                .collect()
        }
    } else if changes.demoted_vals.is_empty()
        && let Some(top) = col
            .top_for(sort, true)
            .filter(|s| s.iter().all(|&id| (id as usize) < ec))
    {
        let v: Vec<u32> = top
            .iter()
            .copied()
            .filter(|&id| !delta.is_base_deleted(id) && !changes.promoted_base.contains(&id))
            .take(take_cap)
            .collect();
        let base_non_dupes = (ec as u64).saturating_sub(col.total as u64);
        if v.len() >= take_cap || top.len() as u64 >= base_non_dupes {
            v
        } else {
            rank_base_predicate(base, branch, sort, take_cap, keep_non_dupe)
        }
    } else {
        rank_base_predicate(base, branch, sort, take_cap, keep_non_dupe)
    };

    let mut fresh: Vec<u32> = delta
        .added
        .iter()
        .enumerate()
        .filter_map(|(slot, le)| {
            (le.alive && !changes.is_live_slot_dup(slot)).then_some(cand_make_live(slot))
        })
        .collect();
    push_bounded_live_dups(
        base,
        &delta.added,
        branch,
        sort,
        take_cap,
        &mut fresh,
        &mut out,
    );
    Some((total, out))
}

/// Two passes over the matches of one branch: learn what repeats, then rank the entries that do
/// (or, when `negated`, the ones that do not).
struct DupeScan<'a> {
    base: &'a MmapIndex,
    branch: &'a QueryBranch,
    delta: &'a DeltaOverlay,
    flags: VerifyFlags,
    extf: &'a ExtFilter<'a>,
    path_wm: Option<&'a PathWatermarks<'a>>,
    /// `(scope folder id, first entry, end)`
    scopes: &'a [(u32, u32, u32)],
    negated: bool,
}

impl<'a> DupeScan<'a> {
    /// Tasks covering all `scopes`, a short one first: its results give the others a head start.
    fn chunks(&self) -> Vec<(u32, u32, u32)> {
        let total_span: usize = self
            .scopes
            .iter()
            .map(|&(_, lo, hi)| (hi - lo) as usize)
            .sum();
        let chunk_size = (total_span / par_splits()).clamp(16_384, 524_288) as u32;
        let mut chunks: Vec<(u32, u32, u32)> = Vec::new();
        for &(scope_dir_id, lo, hi) in self.scopes {
            let mut cur = lo;
            if chunks.is_empty() && hi - lo > 32_768 {
                chunks.push((scope_dir_id, lo, lo + 32_768));
                cur += 32_768;
            }
            while cur < hi {
                let next = cur.saturating_add(chunk_size).min(hi);
                chunks.push((scope_dir_id, cur, next));
                cur = next;
            }
        }
        chunks
    }

    /// Every match in `chunk` that `cutoff` leaves in the running.
    fn visit(
        &self,
        (scope_dir_id, lo, hi): (u32, u32, u32),
        cutoff: Option<&SharedCutoff>,
        mut f: impl FnMut(u32),
    ) {
        let owned = branch_has_regex(self.branch).then(|| self.branch.clone());
        let flags = VerifyFlags {
            scope_dir_id,
            ..self.flags
        };
        visit_chunk_hits(
            self.base,
            lo,
            hi,
            owned.as_ref().unwrap_or(self.branch),
            self.delta,
            flags,
            self.extf,
            None,
            self.path_wm,
            false,
            cutoff,
            |hit| {
                if let ChunkHit::Entry(id) = hit {
                    f(id);
                }
            },
        );
    }

    /// Whether `column` alone tells which entries can count, without looking at anything but their kind.
    fn column_decides(&self) -> bool {
        !self.negated
            && self.branch.size_range.is_none()
            && self.branch.mtime_range.is_none()
            && self.path_wm.is_none()
            && self.flags.include_hidden
            && !self.flags.skip_ignored
            && !has_extra_filters(
                self.branch,
                self.flags.skip_path_must,
                self.flags.skip_path_must_not,
            )
    }

    /// Every entry to list in `chunk` that `cutoff` leaves in the running, until `f` returns false.
    #[inline]
    fn visit_listed<C: DupeColumn>(
        &self,
        column: C,
        dupes: &ValueDupes<C>,
        chunk: (u32, u32, u32),
        cutoff: Option<&SharedCutoff>,
        mut f: impl FnMut(u32) -> bool,
    ) {
        let base = self.base;
        if self.column_decides() {
            let (range, kind) = ((chunk.1, chunk.2), self.branch.kind);
            visit_column_until(base, column, range, kind, self.delta, cutoff, |id, v| {
                !dupes.is_dup(column.exact(base, id, v)) || f(id)
            });
            return;
        }
        let mut more = true;
        self.visit(chunk, cutoff, |id| {
            if more && dupes.is_dup(column.exact(base, id, column.stored(base, id))) != self.negated
            {
                more = f(id);
            }
        });
    }

    fn by_column<C: DupeColumn>(
        &self,
        column: C,
        live_hits: &[u32],
        sort: SortBy,
        take_cap: usize,
    ) -> (u64, Vec<u32>) {
        let (base, branch, delta) = (self.base, self.branch, self.delta);
        let live = &delta.added;
        let column_only = self.column_decides();
        let chunks = self.chunks();

        let mut dupes = ValueDupes::new(column);
        let pass1: Vec<_> = chunks
            .par_iter()
            .map(|&chunk| {
                let mut local = ValueDupesLocal::new(column);
                let mut matches = 0u64;
                if column_only {
                    let range = (chunk.1, chunk.2);
                    visit_column_until(base, column, range, branch.kind, delta, None, |id, v| {
                        local.observe(&dupes, column.exact(base, id, v), id);
                        true
                    });
                } else {
                    self.visit(chunk, None, |id| {
                        matches += 1;
                        local.observe(&dupes, column.exact(base, id, column.stored(base, id)), id);
                    });
                }
                let (big, small) = local.flush_into(&dupes);
                (big, small, matches)
            })
            .collect();
        let mut big_all = Vec::with_capacity(pass1.iter().map(|(v, _, _)| v.len()).sum());
        let (mut total_small, mut matches) = (0u64, live_hits.len() as u64);
        for (big, small, n) in pass1 {
            big_all.extend_from_slice(&big);
            total_small += small;
            matches += n;
        }
        let mut local = ValueDupesLocal::new(column);
        for &lc in live_hits {
            local.observe(&dupes, column.of_live(&live[cand_live_idx(lc)]), lc);
        }
        let (big, small) = local.flush_into(&dupes);
        big_all.extend_from_slice(&big);
        total_small += small;

        let largest_first = !self.negated && sort == C::LARGEST_FIRST;
        let take_top_desc = if largest_first { take_cap } else { 0 };
        let (dup_total, fast_top) = dupes.finish(big_all, total_small, take_top_desc);
        let exact_total = if self.negated {
            matches - dup_total
        } else {
            dup_total
        };
        if exact_total == 0 || take_cap == 0 {
            return (exact_total, Vec::new());
        }
        // Everything listed is past the bitmap and was sorted already.
        if let Some(top) = fast_top {
            return (exact_total, top);
        }

        let mut out = if sort == SortBy::PathAsc {
            // The exact total is known, so take the lowest ids and stop once there are enough.
            let first_of = |chunk, cap: usize| -> Vec<u32> {
                let mut local = Vec::with_capacity(cap.min(256));
                self.visit_listed(column, &dupes, chunk, None, |id| {
                    local.push(id);
                    local.len() < cap
                });
                local
            };
            let mut acc: Vec<u32> = Vec::new();
            for wave in chunks.chunks(8) {
                let need = take_cap - acc.len();
                let found: Vec<Vec<u32>> = wave.par_iter().map(|&c| first_of(c, need)).collect();
                acc.extend(found.into_iter().flatten().take(need));
                if acc.len() >= take_cap {
                    break;
                }
            }
            acc
        } else {
            let cutoff = SharedCutoff::new(sort, take_cap);
            if let Some(shared) = &cutoff {
                // As in `scan_range_parallel`: the most promising blocks give a bound for all others.
                let mut ranker = ChunkRanker::new(base, branch, sort, take_cap);
                ranker.share_cutoff(cutoff.as_ref());
                for &(scope_dir_id, lo, hi) in self.scopes {
                    for bi in best_col_blocks(shared.blocks(base), lo, hi, shared) {
                        let first = bi << COL_BLOCK_SHIFT;
                        let end = (first + COL_BLOCK_SIZE as u32).min(hi);
                        let block = (scope_dir_id, first.max(lo), end);
                        self.visit_listed(column, &dupes, block, None, |id| {
                            ranker.push(id);
                            true
                        });
                    }
                }
                ranker.finish();
            }
            rank_chunks(
                base,
                branch,
                sort,
                take_cap,
                &chunks,
                cutoff.is_none(),
                |chunk, ranker| {
                    ranker.share_cutoff(cutoff.as_ref());
                    self.visit_listed(column, &dupes, chunk, cutoff.as_ref(), |id| {
                        ranker.push(id);
                        true
                    });
                },
            )
            .1
        };
        let mut live_dups: Vec<u32> = live_hits
            .iter()
            .copied()
            .filter(|&lc| dupes.is_dup(column.of_live(&live[cand_live_idx(lc)])) != self.negated)
            .collect();
        push_bounded_live_dups(base, live, branch, sort, take_cap, &mut live_dups, &mut out);
        (exact_total, out)
    }

    fn by_name(
        &self,
        live_hits: &[u32],
        match_case: bool,
        sort: SortBy,
        take_cap: usize,
    ) -> (u64, Vec<u32>) {
        let (base, branch) = (self.base, self.branch);
        let live = &self.delta.added;
        if base.unique_name_count() == 0 && live_hits.is_empty() {
            return (0, Vec::new());
        }
        let entries = base.entries();
        let chunks = self.chunks();
        let builder = NameDupeBuilder::new(base, match_case);
        chunks.par_iter().for_each(|&chunk| {
            self.visit(chunk, None, |id| {
                builder.observe_nid(entries[id as usize].name_id);
            });
        });
        let oracle = builder.finish(live, live_hits);
        // Names repeat ~10x: pick the first `take_cap` duplicate names once, then rank only their entries.
        let first_names = (sort == SortBy::NameAsc && take_cap > 0 && !self.negated)
            .then(|| first_dup_names(base, take_cap, |nid| oracle.is_dup_base_nid(nid)));

        let rank_all = |names: Option<&[u64]>| {
            rank_chunks(
                base,
                branch,
                sort,
                take_cap,
                &chunks,
                true,
                |chunk, ranker| {
                    self.visit(chunk, None, |id| {
                        let nid = entries[id as usize].name_id;
                        if oracle.is_dup_base_nid(nid) != self.negated {
                            if names.is_none_or(|n| bit_is_set(n, nid)) {
                                ranker.push(id);
                            } else {
                                ranker.add_count(1);
                            }
                        }
                    });
                },
            )
        };
        let (mut exact_total, mut out) = rank_all(first_names.as_deref());
        if first_names.is_some() && (out.len() as u64) < exact_total.min(take_cap as u64) {
            (exact_total, out) = rank_all(None);
        }
        let mut live_dups: Vec<u32> = live_hits
            .iter()
            .copied()
            .filter(|&lc| oracle.is_dup_live(lc) != self.negated)
            .collect();
        exact_total += live_dups.len() as u64;
        push_bounded_live_dups(base, live, branch, sort, take_cap, &mut live_dups, &mut out);
        (exact_total, out)
    }
}

/// Rank all `chunks` in parallel using worker-folded `ChunkRanker`s, after the first chunk alone
/// if its seed cutoff can spare the remaining workers work.
fn rank_chunks<'a>(
    base: &'a MmapIndex,
    branch: &'a QueryBranch,
    sort: SortBy,
    take_cap: usize,
    chunks: &[(u32, u32, u32)],
    seed_from_first: bool,
    visit_into: impl Fn((u32, u32, u32), &mut ChunkRanker<'a>) + Sync,
) -> (u64, Vec<u32>) {
    if chunks.is_empty() {
        return (0, Vec::new());
    }
    let (rest, seed, first_res) =
        if seed_from_first && let Some((&first, others)) = chunks.split_first() {
            let mut r0 = ChunkRanker::new(base, branch, sort, take_cap);
            visit_into(first, &mut r0);
            let (out0, sd) = r0.finish_with_seed();
            (others, sd, Some(out0))
        } else {
            (chunks, RankerSeed::default(), None)
        };

    let mut merged = rest
        .par_iter()
        .fold(
            || {
                let mut r = ChunkRanker::new(base, branch, sort, take_cap);
                r.apply_seed(seed);
                r
            },
            |mut ranker, &c| {
                visit_into(c, &mut ranker);
                ranker
            },
        )
        .reduce(
            || ChunkRanker::new(base, branch, sort, take_cap),
            |mut a, b| {
                a.merge(b);
                a
            },
        );

    if let Some((c0_total, c0_hits)) = first_res {
        let kept_len = c0_hits.len() as u64;
        for id in c0_hits {
            merged.push(id);
        }
        if c0_total > kept_len {
            merged.add_count(c0_total - kept_len);
        }
    }
    merged.finish()
}

/// `dupe:` / `sizedupe:` / `dmdupe:` without listing every match first. `None` when the branch narrows
/// the search in a way that makes listing the matches cheap.
#[allow(clippy::too_many_arguments)]
pub(crate) fn try_eval_streaming_dupe(
    base: &MmapIndex,
    branch: &QueryBranch,
    delta: &DeltaOverlay,
    live_hits: &[u32],
    dupe_mode: DupeMode,
    negated: bool,
    match_case: bool,
    flags: VerifyFlags,
    sort: SortBy,
    take_cap: usize,
) -> Option<(u64, Vec<u32>)> {
    if dupe_mode == DupeMode::None
        || take_cap > CHUNK_BOUND_MAX
        || branch.parent_dir.is_some()
        || !branch.exts_include.is_empty()
        || !branch.name_must.is_empty()
        || !branch.child_must.is_empty()
        || branch.empty_filter.is_some()
    {
        return None;
    }
    if branch.unsatisfiable {
        return Some((0, Vec::new()));
    }
    let total = base.entry_count() as u32;
    if total == 0 && live_hits.is_empty() {
        return Some((0, Vec::new()));
    }
    let Some(extf) = ExtFilter::build_with_flags(base, branch, flags.include_hidden) else {
        return live_hits.is_empty().then_some((0, Vec::new()));
    };
    if let Some(ref mr) = branch.mtime_range
        && mtime_u32_precheck(mr).is_none()
    {
        return live_hits.is_empty().then_some((0, Vec::new()));
    }

    let scopes: Vec<(u32, u32, u32)> = if let Some(ref dir_str) = branch.in_dir {
        let rs = base.resolve_scope_ranges(dir_str);
        if rs.is_empty() && live_hits.is_empty() {
            return Some((0, Vec::new()));
        }
        rs
    } else if total > 0 {
        vec![(u32::MAX, 0u32, total)]
    } else {
        Vec::new()
    };

    let path_wm = PathWatermarks::build(base, branch, flags);
    let mut flags = flags;
    flags.skip_path_must |= path_wm.covers_all_must;
    flags.skip_path_must_not |= path_wm.covers_all_must_not;
    let path_wm = (!path_wm.is_empty()).then_some(&path_wm);

    // Unfiltered `dupe:` never touches the entry table, except for the entries it lists. Most of the
    // time `try_eval_unfiltered_name_dupe` has answered it before.
    if dupe_mode == DupeMode::Name
        && !negated
        && total > 0
        && base.unique_name_count() > 0
        && branch.kind == KindFilter::Any
        && branch.in_dir.is_none()
        && branch.size_range.is_some().then_some(()).is_none()
        && branch.mtime_range.is_none()
        && !branch.exts_constrained
        && extf.excluded_ranges.is_empty()
        && !has_extra_filters(branch, false, false)
        && flags.include_hidden
        && !flags.skip_ignored
        && path_wm.is_none()
        && delta.deleted_approx_count() <= MAX_COUNTED_DELETIONS
        && (take_cap == 0 || matches!(sort, SortBy::NameAsc | SortBy::NameDesc))
    {
        let aliases = (!match_case).then(|| base.case_fold_aliases());
        return Some(eval_zero_scan_name_dupe(
            base, branch, delta, live_hits, aliases, sort, take_cap,
        ));
    }

    let scan = DupeScan {
        base,
        branch,
        delta,
        flags,
        extf: &extf,
        path_wm,
        scopes: &scopes,
        negated,
    };
    Some(match dupe_mode {
        DupeMode::None => return None,
        DupeMode::Name => scan.by_name(live_hits, match_case, sort, take_cap),
        DupeMode::Size => scan.by_column(SizeColumn, live_hits, sort, take_cap),
        DupeMode::Modified => scan.by_column(MtimeColumn, live_hits, sort, take_cap),
    })
}

/// Top-K-aware `DupeMode::Name` filter over pre-selected branch candidates (`dupe: *.rs`,
/// `dupe: *.rs | *.toml`, etc.): selects the top `take_cap` duplicate canonical names directly
/// from `NameDupeOracle::dup_canon_bits` before scanning `cands`, avoiding retaining or sorting
/// hundreds of thousands of duplicate entries when `take_cap` is bounded.
#[allow(clippy::too_many_arguments)]
pub(super) fn filter_and_bound_dupes_by_name(
    base: &MmapIndex,
    live: &[LiveEntry],
    branches: &[QueryBranch],
    mut cands: Vec<u32>,
    match_case: bool,
    negated: bool,
    sort: SortBy,
    take_cap: usize,
) -> (u64, Vec<u32>) {
    if cands.is_empty() {
        return (0, Vec::new());
    }
    let unc = base.unique_name_count() as usize;
    if cands.len() < 16_384 || unc == 0 {
        let mut all = if negated { cands.clone() } else { Vec::new() };
        filter_dupes_by_name(base, live, &mut cands, match_case);
        if negated {
            cands.sort_unstable();
            all.retain(|c| cands.binary_search(c).is_err());
            cands = all;
        }
        return (cands.len() as u64, cands);
    }

    let entries = base.entries();
    let builder = NameDupeBuilder::new(base, match_case);
    let live_cands: Vec<u32> = cands
        .par_chunks(32_768)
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

    if take_cap == 0 {
        let base_cnt: u64 = cands
            .par_chunks(32_768)
            .map(|chunk| {
                let mut n = 0u64;
                for &c in chunk {
                    if !cand_is_live(c)
                        && oracle.is_dup_base_nid(entries[c as usize].name_id) != negated
                    {
                        n += 1;
                    }
                }
                n
            })
            .sum();
        let live_cnt = live_cands
            .iter()
            .filter(|&&lc| oracle.is_dup_live(lc) != negated)
            .count() as u64;
        return (base_cnt + live_cnt, Vec::new());
    }

    if !negated && take_cap <= CHUNK_BOUND_MAX && matches!(sort, SortBy::NameAsc | SortBy::NameDesc)
    {
        let desc = matches!(sort, SortBy::NameDesc);
        let cmp_n = |a: u32, b: u32| {
            let o = cmp_bytes_ci(base.name_bytes_by_id(a), base.name_bytes_by_id(b));
            if desc { o.reverse() } else { o }
        };
        let prune = |v: &mut Vec<u32>| -> Option<u32> {
            if v.len() > take_cap {
                let (_, &mut kth, _) = v.select_nth_unstable_by(take_cap - 1, |&a, &b| cmp_n(a, b));
                v.retain(|&n| cmp_n(n, kth).is_le());
                return Some(kth);
            }
            None
        };
        let dup_words = oracle.dup_canon_bits();
        let min_prune = take_cap.saturating_mul(4).saturating_add(64);
        let mut best_nids: Vec<u32> = dup_words
            .par_chunks(2_048)
            .enumerate()
            .flat_map_iter(|(ci, words)| {
                let word_base = (ci * 2_048) as u32;
                let mut v = Vec::new();
                let mut cut: Option<u32> = None;
                let mut next_prune = min_prune;
                for (wi, &raw) in words.iter().enumerate() {
                    let mut w = raw;
                    let base_nid = (word_base + wi as u32) << 6;
                    while w != 0 {
                        let nid = base_nid + w.trailing_zeros();
                        w &= w - 1;
                        if cut.is_none_or(|kth| cmp_n(nid, kth).is_le()) {
                            v.push(nid);
                            if v.len() >= next_prune {
                                cut = prune(&mut v).or(cut);
                                next_prune = v.len().saturating_mul(2).max(min_prune);
                            }
                        }
                    }
                }
                prune(&mut v);
                v
            })
            .collect();
        prune(&mut best_nids);
        best_nids.sort_unstable();
        best_nids.dedup();
        let mut bloom = 0u64;
        let top_bits = if best_nids.len() <= 64 {
            for &n in &best_nids {
                bloom |= 1u64 << (n.wrapping_mul(0x9E37_79B9) >> 26);
            }
            Vec::new()
        } else {
            let mut bits = vec![0u64; dup_words.len()];
            for &n in &best_nids {
                if let Some(slot) = bits.get_mut((n >> 6) as usize) {
                    *slot |= 1u64 << (n & 63);
                }
            }
            bits
        };
        let is_top_canon = |canon: u32| -> bool {
            if top_bits.is_empty() {
                (bloom & (1u64 << (canon.wrapping_mul(0x9E37_79B9) >> 26))) != 0
                    && best_nids.binary_search(&canon).is_ok()
            } else {
                bit_is_set(&top_bits, canon)
            }
        };

        let (base_total, mut out) = cands
            .par_chunks(32_768)
            .map(|chunk| {
                let mut ranker = ChunkRanker::new_branches(base, branches, sort, take_cap);
                let mut extra = 0u64;
                for &c in chunk {
                    if cand_is_live(c) {
                        continue;
                    }
                    let canon = oracle.canon_nid(entries[c as usize].name_id);
                    if bit_is_set(dup_words, canon) {
                        if is_top_canon(canon) {
                            ranker.push(c);
                        } else {
                            extra += 1;
                        }
                    }
                }
                ranker.add_count(extra);
                ranker
            })
            .reduce(
                || ChunkRanker::new_branches(base, branches, sort, take_cap),
                |mut a, b| {
                    a.merge(b);
                    a
                },
            )
            .finish();
        let mut live_dups: Vec<u32> = live_cands
            .into_iter()
            .filter(|&lc| oracle.is_dup_live(lc))
            .collect();
        let exact_total = base_total + live_dups.len() as u64;
        if live_dups.len() > take_cap {
            let cmp = |a: &u32, b: &u32| cmp_cand(base, live, *a, *b, sort, branches);
            live_dups.select_nth_unstable_by(take_cap - 1, cmp);
            live_dups.truncate(take_cap);
        }
        out.extend_from_slice(&live_dups);
        return (exact_total, out);
    }

    if take_cap <= CHUNK_BOUND_MAX {
        let cutoff = SharedCutoff::new(sort, take_cap);
        let (base_total, mut out) = cands
            .par_chunks(32_768)
            .map(|chunk| {
                let mut ranker = ChunkRanker::new_branches(base, branches, sort, take_cap);
                ranker.share_cutoff(cutoff.as_ref());
                for &c in chunk {
                    if !cand_is_live(c)
                        && oracle.is_dup_base_nid(entries[c as usize].name_id) != negated
                    {
                        ranker.push(c);
                    }
                }
                ranker
            })
            .reduce(
                || ChunkRanker::new_branches(base, branches, sort, take_cap),
                |mut a, b| {
                    a.merge(b);
                    a
                },
            )
            .finish();
        let mut live_dups: Vec<u32> = live_cands
            .into_iter()
            .filter(|&lc| oracle.is_dup_live(lc) != negated)
            .collect();
        let exact_total = base_total + live_dups.len() as u64;
        if live_dups.len() > take_cap {
            let cmp = |a: &u32, b: &u32| cmp_cand(base, live, *a, *b, sort, branches);
            live_dups.select_nth_unstable_by(take_cap - 1, cmp);
            live_dups.truncate(take_cap);
        }
        out.extend_from_slice(&live_dups);
        return (exact_total, out);
    }

    let kept: Vec<u32> = cands
        .par_chunks(32_768)
        .flat_map_iter(|chunk| {
            let mut local = Vec::new();
            for &c in chunk {
                let is_dup = if cand_is_live(c) {
                    oracle.is_dup_live(c)
                } else {
                    oracle.is_dup_base_nid(entries[c as usize].name_id)
                };
                if is_dup != negated {
                    local.push(c);
                }
            }
            local
        })
        .collect();
    (kept.len() as u64, kept)
}

/// Top-K-aware `DupeMode::Size | DupeMode::Modified` filter over pre-selected candidates,
/// streaming survivors directly into `ChunkRanker` + `SharedCutoff` when `take_cap` is bounded.
#[allow(clippy::too_many_arguments)]
pub(super) fn filter_and_bound_dupes_by_column<C: DupeColumn>(
    base: &MmapIndex,
    live: &[LiveEntry],
    branches: &[QueryBranch],
    mut cands: Vec<u32>,
    column: C,
    negated: bool,
    sort: SortBy,
    take_cap: usize,
) -> (u64, Vec<u32>) {
    if cands.is_empty() {
        return (0, Vec::new());
    }
    if cands.len() < 16_384 {
        let mut all = if negated { cands.clone() } else { Vec::new() };
        crate::search::rank::filter_dupes_by_column(base, live, &mut cands, column);
        if negated {
            cands.sort_unstable();
            all.retain(|c| cands.binary_search(c).is_err());
            cands = all;
        }
        return (cands.len() as u64, cands);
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

    if take_cap <= CHUNK_BOUND_MAX {
        let cutoff = SharedCutoff::new(sort, take_cap);
        let (base_total, mut out) = cands
            .par_chunks(32_768)
            .map(|chunk| {
                let mut ranker = ChunkRanker::new_branches(base, branches, sort, take_cap);
                ranker.share_cutoff(cutoff.as_ref());
                for &c in chunk {
                    if !cand_is_live(c) && dupes.is_dup(column.of_cand(base, live, c)) != negated {
                        ranker.push(c);
                    }
                }
                ranker
            })
            .reduce(
                || ChunkRanker::new_branches(base, branches, sort, take_cap),
                |mut a, b| {
                    a.merge(b);
                    a
                },
            )
            .finish();
        let mut live_dups: Vec<u32> = cands
            .iter()
            .copied()
            .filter(|&c| {
                cand_is_live(c) && dupes.is_dup(column.of_live(&live[cand_live_idx(c)])) != negated
            })
            .collect();
        let exact_total = base_total + live_dups.len() as u64;
        if take_cap == 0 {
            return (exact_total, Vec::new());
        }
        if live_dups.len() > take_cap {
            let cmp = |a: &u32, b: &u32| cmp_cand(base, live, *a, *b, sort, branches);
            live_dups.select_nth_unstable_by(take_cap - 1, cmp);
            live_dups.truncate(take_cap);
        }
        out.extend_from_slice(&live_dups);
        return (exact_total, out);
    }

    let kept: Vec<u32> = cands
        .par_chunks(32_768)
        .flat_map_iter(|chunk| {
            let mut local = Vec::new();
            for &c in chunk {
                if dupes.is_dup(column.of_cand(base, live, c)) != negated {
                    local.push(c);
                }
            }
            local
        })
        .collect();
    (kept.len() as u64, kept)
}
