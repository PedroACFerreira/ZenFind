//! Parallel range/interval scanning, `matching_name_bits` arena prefiltering, and `AtomicBitset` OR-union evaluation.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rayon::prelude::*;

use crate::format::{COL_BLOCK_SHIFT, COL_BLOCK_SIZE, ColBlock};
use crate::index::{DeltaOverlay, MmapIndex};
use crate::query::{KindFilter, NameMatcher, QueryBranch, SortBy};
use crate::search::rank::{CHUNK_BOUND_MAX, ChunkRanker, RankerSeed, SharedCutoff};
use crate::search::verify::{
    ExtFilter, ParentSkipCache, VerifyFlags, enclosing_skip_end, kind_matches, matchers_pass,
    verify_entry,
};
use crate::simd::popcount_u128;

use super::path_plan::{PathWatermarks, bit_is_set};
use super::plan::{branch_has_regex, has_extra_filters, par_splits, unicode_sk_names};

/// Concurrent deduplicating bitmap of base `entry_id`s (~6 MB for 48M entries) used to evaluate
/// multi-branch `OR` queries without allocating, sorting, or deduplicating unbounded `Vec<u32>`s per branch.
pub(crate) struct AtomicBitset {
    words: Vec<AtomicU64>,
    entry_count: usize,
    min_word: AtomicUsize,
    max_word: AtomicUsize,
    count: AtomicU64,
}

impl AtomicBitset {
    pub(crate) fn new(entry_count: usize) -> Self {
        let num_words = entry_count.div_ceil(64);
        let mut words = Vec::with_capacity(num_words);
        words.resize_with(num_words, || AtomicU64::new(0));
        Self {
            words,
            entry_count,
            min_word: AtomicUsize::new(usize::MAX),
            max_word: AtomicUsize::new(0),
            count: AtomicU64::new(0),
        }
    }

    #[inline(always)]
    pub(crate) fn total_count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }

    /// Set `id` and update thread-local `(lo_w, hi_w)` bounds; returns `true` iff newly set.
    #[inline(always)]
    pub(crate) fn set_local(&self, id: u32, lo_w: &mut usize, hi_w: &mut usize) -> bool {
        let wi = (id >> 6) as usize;
        let Some(cell) = self.words.get(wi) else {
            return false;
        };
        let mask = 1u64 << (id & 63);
        if (cell.load(Ordering::Relaxed) & mask) != 0 {
            return false;
        }
        let prev = cell.fetch_or(mask, Ordering::Relaxed);
        if (prev & mask) == 0 {
            if wi < *lo_w {
                *lo_w = wi;
            }
            if wi > *hi_w {
                *hi_w = wi;
            }
            true
        } else {
            false
        }
    }

    #[inline]
    pub(crate) fn finish_batch(&self, added: u64, lo_w: usize, hi_w: usize) {
        if added > 0 {
            self.count.fetch_add(added, Ordering::Relaxed);
            self.min_word.fetch_min(lo_w, Ordering::Relaxed);
            self.max_word.fetch_max(hi_w, Ordering::Relaxed);
        }
    }

    pub(crate) fn insert_slice(&self, ids: &[u32]) {
        if ids.is_empty() {
            return;
        }
        let mut added = 0u64;
        let mut lo_w = usize::MAX;
        let mut hi_w = 0usize;
        for &id in ids {
            if self.set_local(id, &mut lo_w, &mut hi_w) {
                added += 1;
            }
        }
        self.finish_batch(added, lo_w, hi_w);
    }

    #[inline]
    fn active_word_range(&self) -> Option<(usize, usize)> {
        if self.total_count() == 0 || self.words.is_empty() {
            return None;
        }
        let lo = self.min_word.load(Ordering::Relaxed);
        let hi = self
            .max_word
            .load(Ordering::Relaxed)
            .min(self.words.len() - 1);
        (lo <= hi).then_some((lo, hi))
    }

    /// Extract up to `cap` entries in `PathAsc` (`desc = false`) or `PathDesc` (`desc = true`) order.
    pub(crate) fn take_path_order(&self, cap: usize, desc: bool) -> Vec<u32> {
        let Some((lo, hi)) = self.active_word_range() else {
            return Vec::new();
        };
        if cap == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(cap.min(self.total_count() as usize).min(65_536));
        if !desc {
            for (wi, cell) in (lo..).zip(&self.words[lo..=hi]) {
                let mut w = cell.load(Ordering::Relaxed);
                let base_id = (wi as u32) << 6;
                while w != 0 {
                    let tz = w.trailing_zeros();
                    w &= w - 1;
                    out.push(base_id + tz);
                    if out.len() >= cap {
                        return out;
                    }
                }
            }
        } else {
            for (off, cell) in self.words[lo..=hi].iter().enumerate().rev() {
                let mut w = cell.load(Ordering::Relaxed);
                let base_id = ((lo + off) as u32) << 6;
                while w != 0 {
                    let bit = 63 - w.leading_zeros();
                    w &= !(1u64 << bit);
                    out.push(base_id + bit);
                    if out.len() >= cap {
                        return out;
                    }
                }
            }
        }
        out
    }

    /// Collect all set bits in ascending `entry_id` order (already unique and sorted).
    pub(crate) fn collect_all_sorted(&self) -> Vec<u32> {
        let Some((lo, hi)) = self.active_word_range() else {
            return Vec::new();
        };
        let total = self.total_count() as usize;
        if total < 8_192 || hi - lo < 512 {
            let mut out = Vec::with_capacity(total);
            for (wi, cell) in (lo..).zip(&self.words[lo..=hi]) {
                let mut w = cell.load(Ordering::Relaxed);
                let base_id = (wi as u32) << 6;
                while w != 0 {
                    let tz = w.trailing_zeros();
                    w &= w - 1;
                    out.push(base_id + tz);
                }
            }
            return out;
        }
        const WORDS_PER_TASK: usize = 2_048;
        let slice = &self.words[lo..=hi];
        slice
            .par_chunks(WORDS_PER_TASK)
            .enumerate()
            .flat_map_iter(|(ci, chunk)| {
                let base_wi = lo + ci * WORDS_PER_TASK;
                let mut local = Vec::new();
                for (off, cell) in chunk.iter().enumerate() {
                    let mut w = cell.load(Ordering::Relaxed);
                    let base_id = ((base_wi + off) as u32) << 6;
                    while w != 0 {
                        let tz = w.trailing_zeros();
                        w &= w - 1;
                        local.push(base_id + tz);
                    }
                }
                local
            })
            .collect()
    }

    /// Rank set bits directly into top-`cap` using multi-branch relevance (`branches`) and worker-folded `ChunkRanker`s.
    pub(crate) fn rank_into_top_k(
        &self,
        base: &MmapIndex,
        branches: &[QueryBranch],
        sort: SortBy,
        cap: usize,
    ) -> Vec<u32> {
        let Some((lo, hi)) = self.active_word_range() else {
            return Vec::new();
        };
        if cap == 0 {
            return Vec::new();
        }
        if matches!(sort, SortBy::PathAsc | SortBy::PathDesc) {
            return self.take_path_order(cap, sort == SortBy::PathDesc);
        }

        let total = self.total_count();
        if total <= 4_096 || hi - lo < 512 {
            let mut ranker = ChunkRanker::new_branches(base, branches, sort, cap);
            for (wi, cell) in (lo..).zip(&self.words[lo..=hi]) {
                let mut w = cell.load(Ordering::Relaxed);
                let base_id = (wi as u32) << 6;
                while w != 0 {
                    let tz = w.trailing_zeros();
                    w &= w - 1;
                    ranker.push(base_id + tz);
                }
            }
            return ranker.finish().1;
        }

        let cutoff = SharedCutoff::new(sort, cap);
        if let Some(shared) = &cutoff {
            let id_lo = (lo as u32) << 6;
            let id_hi = (((hi + 1) << 6).min(self.entry_count)) as u32;
            let mut seed_ranker = ChunkRanker::new_branches(base, branches, sort, cap);
            seed_ranker.share_cutoff(Some(shared));
            for bi in best_col_blocks(shared.blocks(base), id_lo, id_hi, shared) {
                let w0_idx = (bi as usize) * 2;
                let w0 = self
                    .words
                    .get(w0_idx)
                    .map_or(0, |c| c.load(Ordering::Relaxed));
                let w1 = self
                    .words
                    .get(w0_idx + 1)
                    .map_or(0, |c| c.load(Ordering::Relaxed));
                let bits128 = (w0 as u128) | ((w1 as u128) << 64);
                if bits128 == 0 {
                    continue;
                }
                let first = bi << COL_BLOCK_SHIFT;
                let count = (self.entry_count - first as usize).min(COL_BLOCK_SIZE);
                let mut mask = bits128
                    & shared.contenders(base, bi as usize, count)
                    & (u128::MAX >> (COL_BLOCK_SIZE - count));
                while mask != 0 {
                    let lane = mask.trailing_zeros();
                    mask &= mask - 1;
                    seed_ranker.push(first + lane);
                }
            }
            seed_ranker.finish();

            let b_lo = lo / 2;
            let b_hi = hi / 2;
            const BLOCKS_PER_TASK: usize = 1_024;
            let num_tasks = (b_hi - b_lo + 1).div_ceil(BLOCKS_PER_TASK);
            let merged = (0..num_tasks)
                .into_par_iter()
                .fold(
                    || ChunkRanker::new_branches(base, branches, sort, cap),
                    |mut ranker, ti| {
                        ranker.share_cutoff(Some(shared));
                        let start_b = b_lo + ti * BLOCKS_PER_TASK;
                        let end_b = (start_b + BLOCKS_PER_TASK - 1).min(b_hi);
                        for bi in start_b..=end_b {
                            let w0_idx = bi * 2;
                            let w0 = self
                                .words
                                .get(w0_idx)
                                .map_or(0, |c| c.load(Ordering::Relaxed));
                            let w1 = self
                                .words
                                .get(w0_idx + 1)
                                .map_or(0, |c| c.load(Ordering::Relaxed));
                            let bits128 = (w0 as u128) | ((w1 as u128) << 64);
                            if bits128 == 0 {
                                continue;
                            }
                            let first = (bi << COL_BLOCK_SHIFT) as u32;
                            let count = (self.entry_count - first as usize).min(COL_BLOCK_SIZE);
                            let mut mask = bits128
                                & shared.contenders(base, bi, count)
                                & (u128::MAX >> (COL_BLOCK_SIZE - count));
                            while mask != 0 {
                                let lane = mask.trailing_zeros();
                                mask &= mask - 1;
                                ranker.push(first + lane);
                            }
                        }
                        ranker
                    },
                )
                .reduce(
                    || ChunkRanker::new_branches(base, branches, sort, cap),
                    |mut a, b| {
                        a.merge(b);
                        a
                    },
                );
            return merged.finish().1;
        }

        // Seed exact relevance / name cutoff from the first active words before Rayon fold-reduce.
        let mut seed_ranker = ChunkRanker::new_branches(base, branches, sort, cap);
        let mut rem_lo = lo;
        let mut seeded = 0u64;
        let seed_goal = cap.saturating_mul(2).clamp(512, 8_192) as u64;
        while rem_lo <= hi && seeded < seed_goal {
            let mut w = self.words[rem_lo].load(Ordering::Relaxed);
            let base_id = (rem_lo as u32) << 6;
            while w != 0 {
                let tz = w.trailing_zeros();
                w &= w - 1;
                seed_ranker.push(base_id + tz);
                seeded += 1;
            }
            rem_lo += 1;
        }
        let (seed_out, seed) = seed_ranker.finish_with_seed();
        if rem_lo > hi {
            return seed_out.1;
        }

        const WORDS_PER_TASK: usize = 2_048;
        let num_tasks = (hi - rem_lo + 1).div_ceil(WORDS_PER_TASK);
        let mut merged = (0..num_tasks)
            .into_par_iter()
            .fold(
                || {
                    let mut r = ChunkRanker::new_branches(base, branches, sort, cap);
                    r.apply_seed(seed);
                    r
                },
                |mut ranker, ti| {
                    let w_start = rem_lo + ti * WORDS_PER_TASK;
                    let w_end = (w_start + WORDS_PER_TASK - 1).min(hi);
                    for (wi, cell) in (w_start..).zip(&self.words[w_start..=w_end]) {
                        let mut w = cell.load(Ordering::Relaxed);
                        let base_id = (wi as u32) << 6;
                        while w != 0 {
                            let tz = w.trailing_zeros();
                            w &= w - 1;
                            ranker.push(base_id + tz);
                        }
                    }
                    ranker
                },
            )
            .reduce(
                || ChunkRanker::new_branches(base, branches, sort, cap),
                |mut a, b| {
                    a.merge(b);
                    a
                },
            );
        for id in seed_out.1 {
            merged.push(id);
        }
        merged.finish().1
    }
}

#[inline]
pub(super) fn size_u32_precheck(sr: &crate::query::RangeFilter<u64>) -> (u32, u32, bool) {
    let lo = sr.min.unwrap_or(0).min(u32::MAX as u64) as u32;
    let hi = sr.max.unwrap_or(u64::MAX).min(u32::MAX as u64) as u32;
    let allow_large = sr.max.is_none_or(|m| m >= u32::MAX as u64);
    (lo, hi, allow_large)
}

#[inline(always)]
fn size_pre_ok(sz: u32, lo: u32, hi: u32, allow_large: bool) -> bool {
    if sz == u32::MAX {
        allow_large
    } else {
        sz >= lo && sz <= hi
    }
}

/// Returns `Some((lo_u32, hi_u32))` or `None` if range is strictly outside `[0, u32::MAX]` (unsatisfiable).
#[inline]
pub(super) fn mtime_u32_precheck(mr: &crate::query::RangeFilter<i64>) -> Option<(u32, u32)> {
    if let Some(mx) = mr.max
        && mx < 0
    {
        return None;
    }
    if let Some(mn) = mr.min
        && mn > u32::MAX as i64
    {
        return None;
    }
    let lo = mr.min.unwrap_or(0).clamp(0, u32::MAX as i64) as u32;
    let hi = mr.max.unwrap_or(i64::MAX).clamp(0, u32::MAX as i64) as u32;
    (lo <= hi).then_some((lo, hi))
}

#[inline(always)]
pub(super) fn col_pre_ok(
    base: &MmapIndex,
    id: u32,
    size_pre: Option<(u32, u32, bool)>,
    mtime_pre: Option<(u32, u32)>,
) -> bool {
    if let Some((slo, shi, al)) = size_pre
        && !size_pre_ok(base.size_u32_of(id), slo, shi, al)
    {
        return false;
    }
    if let Some((mlo, mhi)) = mtime_pre {
        let mt = base.mtime_u32_of(id);
        if mt < mlo || mt > mhi {
            return false;
        }
    }
    true
}

/// Exact column check for `preverified_ext` file postings (also resolves `u32::MAX` >= 4 GiB sentinel).
#[inline(always)]
pub(super) fn col_pre_ok_exact(
    base: &MmapIndex,
    id: u32,
    size_pre: Option<(u32, u32, bool)>,
    size_range: Option<&crate::query::RangeFilter<u64>>,
    mtime_pre: Option<(u32, u32)>,
) -> bool {
    col_pre_ok(base, id, size_pre, mtime_pre)
        && !(size_pre.is_some()
            && base.size_u32_of(id) == u32::MAX
            && size_range.is_some_and(|sr| !sr.matches(base.size_of(id))))
}

/// Flatten arbitrary `path:` DFS intervals into balanced work slices (~64k entries each) for parallel execution.
#[allow(clippy::too_many_arguments)]
pub(super) fn scan_intervals_parallel(
    base: &MmapIndex,
    intervals: &[(u32, u32)],
    branch: &QueryBranch,
    delta: &DeltaOverlay,
    flags: VerifyFlags,
    extf: &ExtFilter<'_>,
    sort: SortBy,
    take_cap: usize,
    bitmap: Option<&AtomicBitset>,
) -> (u64, Vec<u32>) {
    if intervals.len() == 1 {
        return scan_range_parallel(
            base,
            intervals[0].0,
            intervals[0].1,
            branch,
            delta,
            flags,
            extf,
            sort,
            take_cap,
            bitmap,
        );
    }
    let total_span: usize = intervals.iter().map(|&(a, b)| (b - a) as usize).sum();
    let target_chunk = (total_span / par_splits()).clamp(4_096, 262_144) as u32;
    let mut sub_ranges: Vec<(u32, u32)> = Vec::with_capacity(intervals.len().max(par_splits()));
    for &(lo, hi) in intervals {
        let mut cur = lo;
        while cur < hi {
            let next = cur.saturating_add(target_chunk).min(hi);
            sub_ranges.push((cur, next));
            cur = next;
        }
    }
    // Group tiny adjacent sub-ranges into batches so Rayon dispatch overhead stays near zero.
    let mut batches: Vec<Vec<(u32, u32)>> = Vec::new();
    let mut cur_batch: Vec<(u32, u32)> = Vec::new();
    let mut cur_len = 0u32;
    for r in sub_ranges {
        let len = r.1 - r.0;
        if !cur_batch.is_empty() && cur_len.saturating_add(len) > target_chunk {
            batches.push(std::mem::take(&mut cur_batch));
            cur_len = 0;
        }
        cur_batch.push(r);
        cur_len = cur_len.saturating_add(len);
    }
    if !cur_batch.is_empty() {
        batches.push(cur_batch);
    }

    let path_wm = PathWatermarks::build(base, branch, flags);
    let mut flags = flags;
    flags.skip_path_must |= path_wm.covers_all_must;
    flags.skip_path_must_not |= path_wm.covers_all_must_not;
    let pwm_ref = (!path_wm.is_empty()).then_some(&path_wm);

    let clone_re = branch_has_regex(branch);
    if let Some(bm) = bitmap {
        batches.into_par_iter().for_each(|batch| {
            let owned_branch = clone_re.then(|| branch.clone());
            let b = owned_branch.as_ref().unwrap_or(branch);
            let mut added = 0u64;
            let mut lo_w = usize::MAX;
            let mut hi_w = 0usize;
            for (lo, hi) in batch {
                visit_chunk_hits(
                    base,
                    lo,
                    hi,
                    b,
                    delta,
                    flags,
                    extf,
                    None,
                    pwm_ref,
                    false,
                    None,
                    |hit| {
                        if let ChunkHit::Entry(id) = hit
                            && bm.set_local(id, &mut lo_w, &mut hi_w)
                        {
                            added += 1;
                        }
                    },
                );
            }
            bm.finish_batch(added, lo_w, hi_w);
        });
        return (0, Vec::new());
    }

    batches
        .into_par_iter()
        .fold(
            || ChunkRanker::new(base, branch, sort, take_cap),
            |mut ranker, batch| {
                let owned_branch = clone_re.then(|| branch.clone());
                let b = owned_branch.as_ref().unwrap_or(branch);
                for (lo, hi) in batch {
                    scan_chunk_into_ranker(
                        base,
                        lo,
                        hi,
                        b,
                        delta,
                        flags,
                        extf,
                        None,
                        pwm_ref,
                        &mut ranker,
                    );
                }
                ranker
            },
        )
        .reduce(
            || ChunkRanker::new(base, branch, sort, take_cap),
            |mut a, b| {
                a.merge(b);
                a
            },
        )
        .finish()
}

/// Test each distinct filename once: bit `name_id` is set when the branch's name filters accept it.
/// Entries outnumber distinct names ~3:1 and names sit in id order in the arena, so a wide scan
/// needs one bit test per entry instead of a random name read. `None` when it would not pay off:
/// a narrow range, or a cheaper filter that already rules out most entries before their name is read.
fn matching_name_bits(
    base: &MmapIndex,
    branch: &QueryBranch,
    flags: VerifyFlags,
    range_len: usize,
) -> Option<Vec<u64>> {
    let names = base.unique_name_count() as usize;
    let min_range = if flags.skip_ignored || !flags.include_hidden {
        names.saturating_mul(2)
    } else {
        names
    };
    if (branch.name_must.is_empty() && branch.name_must_not.is_empty())
        || range_len < min_range
        || branch.size_range.is_some()
        || branch.mtime_range.is_some()
        || !branch.exts_include.is_empty()
        || (!flags.skip_path_must && !branch.path_must.is_empty())
        || branch.kind == KindFilter::DirsOnly
    {
        return None;
    }
    let must_span_sub = branch.name_must.iter().find(|m| m.can_reject_arena_span());
    // A regex's longest required literal rules out 64 names at a time just like a plain term.
    let regex_literal = branch
        .name_must
        .iter()
        .filter_map(|m| match m {
            NameMatcher::Regex {
                required_literals, ..
            } => Some(required_literals),
            _ => None,
        })
        .flatten()
        .max_by_key(|l| l.len())
        .map(|l| NameMatcher::Substring {
            needle: crate::simd::CaseFoldNeedle::new(l),
            raw: l.clone(),
            case_sensitive: false,
            whole_word: false,
        });
    let sk_names = if must_span_sub.is_none() {
        unicode_sk_names(base, &branch.name_must)
    } else {
        &[]
    };
    let must_span_sub = must_span_sub.or(regex_literal.as_ref());
    let arena = base.name_arena();
    let mut bits = vec![0u64; names.div_ceil(64)];
    let clone_re = branch_has_regex(branch);
    const WORDS: usize = 1_024;
    bits.par_chunks_mut(WORDS)
        .enumerate()
        .for_each(|(ci, words)| {
            let owned = clone_re.then(|| branch.clone());
            let b = owned.as_ref().unwrap_or(branch);
            for (wi, word) in words.iter_mut().enumerate() {
                let first = (ci * WORDS + wi) * 64;
                let end = (first + 64).min(names);
                if first >= end {
                    break;
                }
                if let Some(sub_m) = must_span_sub {
                    let s0 = base.name_start_off(first);
                    let s1 = base.name_end_off(end - 1);
                    if let Some(span) = arena.get(s0..s1)
                        && !sub_m.matches_arena_span(span, b.match_diacritics)
                    {
                        continue;
                    }
                }
                for nid in first..end {
                    let name = base.name_bytes_by_id(nid as u32);
                    let ok =
                        matchers_pass(name, &b.name_must, &b.name_must_not, b.match_diacritics);
                    *word |= (ok as u64) << (nid & 63);
                }
            }
        });
    for &nid in sk_names {
        let name = base.name_bytes_by_id(nid);
        if matchers_pass(
            name,
            &branch.name_must,
            &branch.name_must_not,
            branch.match_diacritics,
        ) {
            bits[(nid >> 6) as usize] |= 1u64 << (nid & 63);
        }
    }
    Some(bits)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn scan_range_parallel(
    base: &MmapIndex,
    range_start: u32,
    range_end: u32,
    branch: &QueryBranch,
    delta: &DeltaOverlay,
    flags: VerifyFlags,
    extf: &ExtFilter<'_>,
    sort: SortBy,
    take_cap: usize,
    bitmap: Option<&AtomicBitset>,
) -> (u64, Vec<u32>) {
    let range_len = (range_end - range_start) as usize;
    if range_len == 0 {
        return (0, Vec::new());
    }
    if let Some(ref mr) = branch.mtime_range
        && mtime_u32_precheck(mr).is_none()
    {
        return (0, Vec::new());
    }

    let path_wm = PathWatermarks::build(base, branch, flags);
    let mut flags = flags;
    flags.skip_path_must |= path_wm.covers_all_must;
    flags.skip_path_must_not |= path_wm.covers_all_must_not;
    let pwm_ref = (!path_wm.is_empty()).then_some(&path_wm);

    let name_bits = matching_name_bits(base, branch, flags, range_len);
    flags.skip_name_must |= name_bits.is_some();
    let chunk_size = (range_len / par_splits()).clamp(16_384, 524_288);
    let num_chunks = range_len.div_ceil(chunk_size);

    if let Some(bm) = bitmap {
        let clone_re = branch_has_regex(branch);
        if num_chunks == 1 {
            let mut added = 0u64;
            let mut lo_w = usize::MAX;
            let mut hi_w = 0usize;
            visit_chunk_hits(
                base,
                range_start,
                range_end,
                branch,
                delta,
                flags,
                extf,
                name_bits.as_deref(),
                pwm_ref,
                false,
                None,
                |hit| {
                    if let ChunkHit::Entry(id) = hit
                        && bm.set_local(id, &mut lo_w, &mut hi_w)
                    {
                        added += 1;
                    }
                },
            );
            bm.finish_batch(added, lo_w, hi_w);
            return (0, Vec::new());
        }
        (0..num_chunks).into_par_iter().for_each(|ci| {
            let owned_branch = clone_re.then(|| branch.clone());
            let b = owned_branch.as_ref().unwrap_or(branch);
            let lo = range_start + (ci * chunk_size) as u32;
            let hi = (lo + chunk_size as u32).min(range_end);
            let mut added = 0u64;
            let mut lo_w = usize::MAX;
            let mut hi_w = 0usize;
            visit_chunk_hits(
                base,
                lo,
                hi,
                b,
                delta,
                flags,
                extf,
                name_bits.as_deref(),
                pwm_ref,
                false,
                None,
                |hit| {
                    if let ChunkHit::Entry(id) = hit
                        && bm.set_local(id, &mut lo_w, &mut hi_w)
                    {
                        added += 1;
                    }
                },
            );
            bm.finish_batch(added, lo_w, hi_w);
        });
        return (0, Vec::new());
    }

    let cutoff = SharedCutoff::new(sort, take_cap);
    if let Some(shared) = &cutoff
        && !columns_rule_out_most(base, branch, range_start, range_end)
    {
        // Rank the most promising column blocks first: their k-th best rules out nearly all others.
        let mut ranker = ChunkRanker::new(base, branch, sort, take_cap);
        ranker.share_cutoff(cutoff.as_ref());
        for bi in best_col_blocks(shared.blocks(base), range_start, range_end, shared) {
            let first = bi << COL_BLOCK_SHIFT;
            scan_chunk_into_ranker(
                base,
                first.max(range_start),
                (first + COL_BLOCK_SIZE as u32).min(range_end),
                branch,
                delta,
                flags,
                extf,
                name_bits.as_deref(),
                pwm_ref,
                &mut ranker,
            );
        }
        // Only the published cutoff is kept: the scan below visits these blocks again.
        ranker.finish();
    }
    if num_chunks == 1 {
        return scan_single_chunk(
            base,
            range_start,
            range_end,
            branch,
            delta,
            flags,
            extf,
            sort,
            take_cap,
            name_bits.as_deref(),
            pwm_ref,
            RankerSeed::default(),
            cutoff.as_ref(),
        )
        .0;
    }

    let (chunk0_res, seed, rem_start) =
        if cutoff.is_none() && take_cap > 0 && take_cap <= CHUNK_BOUND_MAX {
            let hi0 = (range_start + 32_768).min(range_end);
            let (r0, sd) = scan_single_chunk(
                base,
                range_start,
                hi0,
                branch,
                delta,
                flags,
                extf,
                sort,
                take_cap,
                name_bits.as_deref(),
                pwm_ref,
                RankerSeed::default(),
                None,
            );
            (Some(r0), sd, hi0)
        } else {
            (None, RankerSeed::default(), range_start)
        };

    let rem_len = (range_end - rem_start) as usize;
    let rem_chunks = rem_len.div_ceil(chunk_size);
    let clone_re = branch_has_regex(branch);
    let mut merged = (0..rem_chunks)
        .into_par_iter()
        .fold(
            || {
                let mut r = ChunkRanker::new(base, branch, sort, take_cap);
                r.apply_seed(seed);
                r.share_cutoff(cutoff.as_ref());
                r
            },
            |mut ranker, ci| {
                let owned_branch = clone_re.then(|| branch.clone());
                let b = owned_branch.as_ref().unwrap_or(branch);
                let lo = rem_start + (ci * chunk_size) as u32;
                let hi = (lo + chunk_size as u32).min(range_end);
                scan_chunk_into_ranker(
                    base,
                    lo,
                    hi,
                    b,
                    delta,
                    flags,
                    extf,
                    name_bits.as_deref(),
                    pwm_ref,
                    &mut ranker,
                );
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

    if let Some((c0_total, c0_hits)) = chunk0_res {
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

/// Whether the size and date filters alone reject over three quarters of the column blocks in `[lo, hi)`, judged from
/// 256 evenly spaced block headers.
fn columns_rule_out_most(base: &MmapIndex, branch: &QueryBranch, lo: u32, hi: u32) -> bool {
    let size = branch.size_range.as_ref().map(size_u32_precheck);
    let mtime = branch.mtime_range.as_ref().and_then(mtime_u32_precheck);
    if size.is_none() && mtime.is_none() {
        return false;
    }
    let (sizes, mtimes) = (base.size_blocks(), base.mtime_blocks());
    let first = (lo >> COL_BLOCK_SHIFT) as usize;
    let end = (hi as usize).div_ceil(COL_BLOCK_SIZE).min(sizes.len());
    let step = (end.saturating_sub(first) / 256).max(1);
    let overlaps = |b: &ColBlock, lo: u32, hi: u32| b.max_val >= lo && b.min_val <= hi;
    let (mut seen, mut kept) = (0usize, 0usize);
    for bi in (first..end).step_by(step) {
        seen += 1;
        let keep = size.is_none_or(|(lo, hi, _)| overlaps(&sizes[bi], lo, hi))
            && mtime.is_none_or(|(lo, hi)| overlaps(&mtimes[bi], lo, hi));
        kept += usize::from(keep);
    }
    kept * 4 < seen
}

/// Up to 256 column blocks overlapping `[lo, hi)`, at most a quarter of them, picked for the best
/// value their header promises.
pub(super) fn best_col_blocks(
    blocks: &[ColBlock],
    lo: u32,
    hi: u32,
    cutoff: &SharedCutoff,
) -> Vec<u32> {
    let first = (lo >> COL_BLOCK_SHIFT) as usize;
    let end = (hi as usize).div_ceil(COL_BLOCK_SIZE).min(blocks.len());
    let take = (end.saturating_sub(first) / 4).min(256);
    if take == 0 {
        return Vec::new();
    }
    let desc = cutoff.descending();
    // Smaller is better, ties in id order.
    let key = |bi: u32| {
        let b = &blocks[bi as usize];
        (if desc { !b.max_val } else { b.min_val }, bi)
    };
    let keep_best = |v: &mut Vec<(u32, u32)>| {
        if v.len() > take {
            v.select_nth_unstable(take - 1);
            v.truncate(take);
        }
    };
    let mut best: Vec<(u32, u32)> = (first as u32..end as u32)
        .into_par_iter()
        .with_min_len(16_384)
        .fold(Vec::new, |mut v, bi| {
            v.push(key(bi));
            if v.len() >= 8 * take {
                keep_best(&mut v);
            }
            v
        })
        .reduce(Vec::new, |mut a, b| {
            a.extend(b);
            keep_best(&mut a);
            a
        });
    keep_best(&mut best);
    best.into_iter().map(|(_, bi)| bi).collect()
}

#[allow(clippy::too_many_arguments)]
fn scan_single_chunk<'a>(
    base: &'a MmapIndex,
    lo: u32,
    hi: u32,
    branch: &'a QueryBranch,
    delta: &DeltaOverlay,
    flags: VerifyFlags,
    extf: &ExtFilter<'_>,
    sort: SortBy,
    take_cap: usize,
    name_bits: Option<&[u64]>,
    path_wm: Option<&PathWatermarks<'_>>,
    seed: RankerSeed,
    cutoff: Option<&'a SharedCutoff>,
) -> ((u64, Vec<u32>), RankerSeed) {
    let mut ranker = ChunkRanker::new(base, branch, sort, take_cap);
    ranker.apply_seed(seed);
    ranker.share_cutoff(cutoff);
    scan_chunk_into_ranker(
        base,
        lo,
        hi,
        branch,
        delta,
        flags,
        extf,
        name_bits,
        path_wm,
        &mut ranker,
    );
    ranker.finish_with_seed()
}

#[derive(Clone, Copy)]
pub(super) enum ChunkHit {
    Bulk(u64),
    Entry(u32),
}

#[allow(clippy::too_many_arguments)]
fn scan_chunk_into_ranker<'a>(
    base: &'a MmapIndex,
    lo: u32,
    hi: u32,
    branch: &QueryBranch,
    delta: &DeltaOverlay,
    flags: VerifyFlags,
    extf: &ExtFilter<'_>,
    name_bits: Option<&[u64]>,
    path_wm: Option<&PathWatermarks<'_>>,
    ranker: &mut ChunkRanker<'a>,
) {
    let count_only = ranker.count_only;
    let cutoff = ranker.shared_cutoff();
    visit_chunk_hits(
        base,
        lo,
        hi,
        branch,
        delta,
        flags,
        extf,
        name_bits,
        path_wm,
        count_only,
        cutoff,
        |hit| match hit {
            ChunkHit::Bulk(n) => ranker.add_count(n),
            ChunkHit::Entry(id) => ranker.push(id),
        },
    );
}

/// Report every match in `[lo, hi)` to `on_hit`. With `count_only` or a `cutoff`, matches that need no
/// ranking (all of them, or those that cannot be listed any more) may arrive as `Bulk` counts.
#[allow(clippy::too_many_arguments)]
pub(super) fn visit_chunk_hits(
    base: &MmapIndex,
    lo: u32,
    hi: u32,
    branch: &QueryBranch,
    delta: &DeltaOverlay,
    flags: VerifyFlags,
    extf: &ExtFilter<'_>,
    name_bits: Option<&[u64]>,
    path_wm: Option<&PathWatermarks<'_>>,
    count_only: bool,
    cutoff: Option<&SharedCutoff>,
    mut on_hit: impl FnMut(ChunkHit),
) {
    if lo >= hi || (branch.size_range.is_some() && branch.kind == KindFilter::DirsOnly) {
        return;
    }
    let entries = base.entries();
    let skip_hidden = !flags.include_hidden && branch.hidden_filter.is_none();
    let do_dfs_jump = flags.skip_ignored || skip_hidden;

    let empty_zero_files = branch.empty_filter == Some(true)
        && branch.kind == KindFilter::FilesOnly
        && branch.size_range.is_none();
    let size_pre = branch
        .size_range
        .as_ref()
        .map(size_u32_precheck)
        .or_else(|| empty_zero_files.then_some((0, 0, false)));
    let mtime_pre = match branch.mtime_range {
        Some(ref mr) => match mtime_u32_precheck(mr) {
            Some(p) => Some(p),
            None => return,
        },
        None => None,
    };

    let start_id = if do_dfs_jump {
        enclosing_skip_end(
            base,
            lo,
            flags.scope_dir_id,
            flags.skip_ignored,
            skip_hidden,
        )
        .map_or(lo, |end| end.min(hi))
    } else {
        lo
    };
    if start_id >= hi {
        return;
    }

    let mut path_buf = String::new();
    let (start_id, mut pos_until) = match path_wm {
        Some(pwm) => pwm.seed_for_chunk(base, start_id, hi, branch.match_diacritics, &mut path_buf),
        None => (start_id, Vec::new()),
    };
    if start_id >= hi {
        return;
    }

    let no_extra = branch.exts_include.is_empty()
        && (branch.empty_filter.is_none() || empty_zero_files)
        && !has_extra_filters(branch, flags.skip_path_must, flags.skip_path_must_not);
    let pwm_neg_only = path_wm.is_none_or(|pwm| pwm.pos.is_empty());
    // Whole blocks can be counted without reading an entry when nothing depends on the folder above.
    let cutoff = cutoff.filter(|_| no_extra && !do_dfs_jump && path_wm.is_none());

    if no_extra
        && pwm_neg_only
        && (cutoff.is_some()
            || mtime_pre.is_some()
            || (size_pre.is_some() && branch.kind != KindFilter::DirsOnly))
    {
        let mblocks = base.mtime_blocks();
        let sblocks = base.size_blocks();
        let b_start = (start_id as usize) >> COL_BLOCK_SHIFT;
        let b_end = ((hi as usize) - 1) >> COL_BLOCK_SHIFT;
        let mut del_cur = delta.cursor_for_range(start_id, hi);
        let chunk_has_del = del_cur.has_any();
        let mut skip_cache = ParentSkipCache::new();
        let mut last_neg_ok_parent = u32::MAX;
        let mut ancestors = Vec::new();
        let mut skip_until = start_id;
        for bi in b_start..=b_end {
            let base_id = (bi << COL_BLOCK_SHIFT) as u32;
            let bhi = hi.min(base_id + COL_BLOCK_SIZE as u32);
            if bhi <= skip_until {
                continue;
            }
            if let Some((mlo, mhi)) = mtime_pre {
                let mblk = &mblocks[bi];
                if mblk.max_val < mlo || mblk.min_val > mhi {
                    continue;
                }
            }
            let mut s_has_sentinel = false;
            if let Some((slo, shi, al)) = size_pre {
                let sblk = &sblocks[bi];
                s_has_sentinel = sblk.max_val == u32::MAX;
                if (!s_has_sentinel && (sblk.max_val < slo || sblk.min_val > shi))
                    || (s_has_sentinel && !al && sblk.min_val > shi)
                {
                    continue;
                }
            }
            let blo = start_id.max(base_id).max(skip_until);
            let lane_lo = (blo - base_id) as usize;
            let lane_hi = (bhi - base_id) as usize;
            let hi_mask = if lane_hi == COL_BLOCK_SIZE {
                u128::MAX
            } else {
                (1u128 << lane_hi) - 1
            };
            let mut mask = hi_mask & (u128::MAX << lane_lo);

            if let Some((mlo, mhi)) = mtime_pre {
                let mblk = &mblocks[bi];
                if mblk.min_val < mlo || mblk.max_val > mhi {
                    mask &= base.mtime_block_range_mask(bi, lane_hi, mlo, mhi);
                    if mask == 0 {
                        continue;
                    }
                }
            }

            let mut need_exact_sentinel = false;
            if let Some((slo, shi, al)) = size_pre {
                mask &= !base.dir_mask_block128(bi);
                if mask == 0 {
                    continue;
                }
                need_exact_sentinel = s_has_sentinel && al;
                let sblk = &sblocks[bi];
                if need_exact_sentinel || sblk.min_val < slo || sblk.max_val > shi {
                    mask &= base.size_block_range_mask(bi, lane_hi, slo, shi);
                    if mask == 0 {
                        continue;
                    }
                }
            } else {
                match branch.kind {
                    KindFilter::Any => {}
                    KindFilter::FilesOnly => mask &= !base.dir_mask_block128(bi),
                    KindFilter::DirsOnly => mask &= base.dir_mask_block128(bi),
                }
                if mask == 0 {
                    continue;
                }
            }

            if count_only
                && !do_dfs_jump
                && !chunk_has_del
                && path_wm.is_none()
                && !need_exact_sentinel
            {
                on_hit(ChunkHit::Bulk(popcount_u128(mask) as u64));
                continue;
            }

            let mut block_has_del = chunk_has_del && del_cur.block128_has_deletions_asc(bi);
            if let Some(cutoff) = cutoff
                && !need_exact_sentinel
            {
                if block_has_del {
                    let mut rest = mask;
                    while rest != 0 {
                        let lane = rest.trailing_zeros();
                        rest &= rest - 1;
                        if del_cur.is_deleted_asc(base_id + lane) {
                            mask &= !(1u128 << lane);
                        }
                    }
                    block_has_del = false;
                }
                let listable = mask & cutoff.contenders(base, bi, lane_hi);
                if listable != mask {
                    on_hit(ChunkHit::Bulk(popcount_u128(mask & !listable) as u64));
                    mask = listable;
                }
            }
            while mask != 0 {
                let lane = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                let id = base_id + lane as u32;
                if need_exact_sentinel
                    && base.size_u32_of(id) == u32::MAX
                    && !branch
                        .size_range
                        .as_ref()
                        .is_none_or(|sr| sr.matches(base.size_of(id)))
                {
                    continue;
                }
                if do_dfs_jump
                    && let Some(end) = skip_cache.check(
                        base,
                        id,
                        flags.scope_dir_id,
                        flags.skip_ignored,
                        skip_hidden,
                    )
                {
                    skip_until = end;
                    let next_id = end.max(id + 1);
                    if next_id >= bhi {
                        break;
                    }
                    mask &= u128::MAX << ((next_id - base_id) as usize);
                    continue;
                }
                if let Some(pwm) = path_wm
                    && let Some(end) = pwm.check_neg_sparse(
                        base,
                        id,
                        branch.match_diacritics,
                        &mut last_neg_ok_parent,
                        &mut ancestors,
                        &mut path_buf,
                    )
                {
                    skip_until = skip_until.max(end);
                    let next_id = end.max(id + 1);
                    if next_id >= bhi {
                        break;
                    }
                    mask &= u128::MAX << ((next_id - base_id) as usize);
                    continue;
                }
                if !(block_has_del && del_cur.is_deleted_asc(id)) {
                    on_hit(ChunkHit::Entry(id));
                }
            }
        }
        return;
    }

    if no_extra && mtime_pre.is_none() && size_pre.is_none() {
        let mut del_cur = delta.cursor_for_range(start_id, hi);
        let chunk_has_del = del_cur.has_any();
        if count_only && !do_dfs_jump && !chunk_has_del && path_wm.is_none() {
            let total_span = (hi - start_id) as u64;
            let dirs_in_span = || {
                let dirs_hi = base.dir_rank_inclusive(hi - 1);
                let dirs_lo = if start_id == 0 {
                    0
                } else {
                    base.dir_rank_inclusive(start_id - 1)
                };
                (dirs_hi - dirs_lo) as u64
            };
            match branch.kind {
                KindFilter::Any => on_hit(ChunkHit::Bulk(total_span)),
                KindFilter::DirsOnly => on_hit(ChunkHit::Bulk(dirs_in_span())),
                KindFilter::FilesOnly => {
                    on_hit(ChunkHit::Bulk(total_span.saturating_sub(dirs_in_span())))
                }
            }
            return;
        }
        let ignored_ids = if flags.skip_ignored {
            base.ignored_dir_name_ids()
        } else {
            &[]
        };
        let diac = branch.match_diacritics;
        let mut neg_below_until = 0u32;
        let mut id = start_id;
        while id < hi {
            if id < neg_below_until {
                id = neg_below_until.min(hi);
                continue;
            }
            let rec = &entries[id as usize];
            if do_dfs_jump
                && ((skip_hidden && rec.is_hidden())
                    || (flags.skip_ignored && rec.is_dir() && ignored_ids.contains(&rec.name_id)))
            {
                id = base.subtree_end_of(id).max(id + 1);
                continue;
            }
            if let Some(pwm) = path_wm {
                let mut neg_self = false;
                for nw in &pwm.neg {
                    let (s_hit, d_hit) =
                        nw.entry_matches_uncovered(base, id, rec, diac, &mut path_buf);
                    if s_hit {
                        neg_self = true;
                        if d_hit {
                            id = base.subtree_end_of(id).max(id + 1);
                        } else {
                            id += 1;
                        }
                        break;
                    }
                    if d_hit {
                        neg_below_until = neg_below_until.max(base.subtree_end_of(id));
                    }
                }
                if neg_self {
                    continue;
                }
                let mut all_pos = true;
                for (pi, pw) in pwm.pos.iter().enumerate() {
                    if id < pos_until[pi] {
                        continue;
                    }
                    let (s_hit, d_hit) =
                        pw.entry_matches_uncovered(base, id, rec, diac, &mut path_buf);
                    if d_hit {
                        pos_until[pi] = base.subtree_end_of(id).min(hi);
                    }
                    if !s_hit {
                        all_pos = false;
                    }
                }
                if !all_pos {
                    id += 1;
                    continue;
                }
            }
            if kind_matches(branch.kind, rec.is_dir())
                && !(chunk_has_del && del_cur.is_deleted_asc(id))
            {
                on_hit(ChunkHit::Entry(id));
            }
            id += 1;
        }
        return;
    }

    let pure_empty_dirs = branch.empty_filter == Some(true)
        && branch.kind == KindFilter::DirsOnly
        && size_pre.is_none()
        && mtime_pre.is_none()
        && branch.exts_include.is_empty()
        && path_wm.is_none()
        && !has_extra_filters(branch, flags.skip_path_must, flags.skip_path_must_not);
    if pure_empty_dirs {
        let dirs = base.dirs();
        let d_lo = dirs.partition_point(|d| d.entry_id < start_id);
        let d_hi = dirs.partition_point(|d| d.entry_id < hi);
        let live_nonempty = delta.live_nonempty(base);
        let mut del_cur = delta.cursor_for_range(start_id, hi);
        let chunk_has_del = del_cur.has_any();
        let has_any_del = delta.has_deletions();
        let mut skip_cache = ParentSkipCache::new();
        let mut skip_until = start_id;
        for d in dirs.get(d_lo..d_hi).unwrap_or_default() {
            let id = d.entry_id;
            if id < skip_until {
                continue;
            }
            if id as usize >= entries.len() {
                break; // Corrupt index.
            }
            if do_dfs_jump
                && let Some(end) = skip_cache.check(
                    base,
                    id,
                    flags.scope_dir_id,
                    flags.skip_ignored,
                    skip_hidden,
                )
            {
                skip_until = end;
                continue;
            }
            if chunk_has_del && del_cur.is_deleted_asc(id) {
                continue;
            }
            if !live_nonempty.is_empty() && live_nonempty.contains(&id) {
                continue;
            }
            let is_empty = if d.subtree_end == id + 1 {
                true
            } else if !has_any_del || !delta.is_base_deleted(id + 1) {
                false
            } else {
                let end = d.subtree_end.min(entries.len() as u32);
                let mut child = base.subtree_end_of(id + 1).min(end);
                let mut all_del = true;
                while child < end {
                    if !delta.is_base_deleted(child) {
                        all_del = false;
                        break;
                    }
                    let next = base.subtree_end_of(child).min(end);
                    if next <= child {
                        break;
                    }
                    child = next;
                }
                all_del
            };
            if is_empty && !base.dir_has_live_nested_root(delta, id) {
                on_hit(ChunkHit::Entry(id));
            }
        }
        return;
    }

    let pure_empty_any = branch.empty_filter == Some(true)
        && branch.kind == KindFilter::Any
        && size_pre.is_none()
        && mtime_pre.is_none()
        && branch.exts_include.is_empty()
        && path_wm.is_none()
        && !has_extra_filters(branch, flags.skip_path_must, flags.skip_path_must_not);
    if pure_empty_any {
        // Every empty file AND every directory has `size == 0` in `size_blocks`, so any 128-entry
        // block with `sblk.min_val > 0` contains neither empty files nor directories!
        let s_blocks = base.size_blocks();
        let live_nonempty = delta.live_nonempty(base);
        let mut del_cur = delta.cursor_for_range(start_id, hi);
        let chunk_has_del = del_cur.has_any();
        let has_any_del = delta.has_deletions();
        let has_excl = !extf.excluded_ranges.is_empty();
        let ignored_ids = if flags.skip_ignored {
            base.ignored_dir_name_ids()
        } else {
            &[]
        };
        let mut id = start_id;
        while id < hi {
            if has_excl && let Some(excl_end) = extf.excluded_end(id) {
                id = excl_end.max(id + 1);
                continue;
            }
            let b_idx = (id as usize) >> crate::format::COL_BLOCK_SHIFT;
            let b_end = (((b_idx + 1) << crate::format::COL_BLOCK_SHIFT) as u32).min(hi);
            if let Some(sb) = s_blocks.get(b_idx)
                && sb.min_val > 0
            {
                id = b_end;
                continue;
            }
            while id < b_end {
                if has_excl && let Some(excl_end) = extf.excluded_end(id) {
                    id = excl_end.max(id + 1);
                    if id >= b_end {
                        break;
                    }
                    continue;
                }
                let rec = &entries[id as usize];
                if do_dfs_jump
                    && ((skip_hidden && rec.is_hidden())
                        || (flags.skip_ignored
                            && rec.is_dir()
                            && ignored_ids.contains(&rec.name_id)))
                {
                    id = base.subtree_end_of(id).max(id + 1);
                    continue;
                }
                if !rec.is_dir() {
                    if base.size_u32_of(id) == 0 && !(chunk_has_del && del_cur.is_deleted_asc(id)) {
                        on_hit(ChunkHit::Entry(id));
                    }
                } else if !(chunk_has_del && del_cur.is_deleted_asc(id))
                    && (live_nonempty.is_empty() || !live_nonempty.contains(&id))
                {
                    let sub_end = base.subtree_end_of(id);
                    let is_empty = if sub_end == id + 1 {
                        true
                    } else if !has_any_del || !delta.is_base_deleted(id + 1) {
                        false
                    } else {
                        let end = sub_end.min(entries.len() as u32);
                        let mut child = base.subtree_end_of(id + 1).min(end);
                        let mut all_del = true;
                        while child < end {
                            if !delta.is_base_deleted(child) {
                                all_del = false;
                                break;
                            }
                            let next = base.subtree_end_of(child).min(end);
                            if next <= child {
                                break;
                            }
                            child = next;
                        }
                        all_del
                    };
                    if is_empty && !base.dir_has_live_nested_root(delta, id) {
                        on_hit(ChunkHit::Entry(id));
                    }
                }
                id += 1;
            }
        }
        return;
    }

    let mut del_cur = delta.cursor_for_range(start_id, hi);
    let chunk_has_del = del_cur.has_any();
    let jump_flags = VerifyFlags {
        include_hidden: flags.include_hidden || skip_hidden,
        skip_ignored: false,
        skip_deletion_check: true,
        ..flags
    };

    let pre_ok = |id: u32| {
        name_bits.is_none_or(|bits| bit_is_set(bits, entries[id as usize].name_id))
            && branch
                .len_range
                .as_ref()
                .is_none_or(|r| r.matches(base.name_len_of(id) as _))
            && branch
                .depth_range
                .is_none_or(|r| r.matches(entries[id as usize].depth as _))
            && col_pre_ok(base, id, size_pre, mtime_pre)
    };

    let has_excl = !extf.excluded_ranges.is_empty();
    let ignored_ids = if flags.skip_ignored {
        base.ignored_dir_name_ids()
    } else {
        &[]
    };
    let diac = branch.match_diacritics;

    // Directories-only chunk scan (`childcount:>100`, `folder: ...`): walk `base.dirs()` (~3.7M)
    // instead of all 31.8M entries (`8.5x` fewer iterations) and bound `child_count_range` in O(1)!
    if branch.kind == KindFilter::DirsOnly && path_wm.is_none() {
        let dirs = base.dirs();
        let d_lo = dirs.partition_point(|d| d.entry_id < start_id);
        let d_hi = dirs.partition_point(|d| d.entry_id < hi);
        let min_cc = branch
            .child_count_range
            .as_ref()
            .and_then(|r| r.min)
            .unwrap_or(0);
        let live_nonempty = if min_cc > 0 && delta.alive_count > 0 {
            Some(delta.live_nonempty(base))
        } else {
            None
        };
        let mut skip_until = start_id;
        for d in dirs.get(d_lo..d_hi).unwrap_or_default() {
            let id = d.entry_id;
            if id < skip_until {
                continue;
            }
            if has_excl && let Some(excl_end) = extf.excluded_end(id) {
                skip_until = excl_end.max(id + 1);
                continue;
            }
            let Some(rec) = entries.get(id as usize) else {
                break;
            };
            if do_dfs_jump
                && ((skip_hidden && rec.is_hidden())
                    || (flags.skip_ignored && ignored_ids.contains(&rec.name_id)))
            {
                skip_until = d.subtree_end.max(id + 1);
                continue;
            }
            // Total descendants `(d.subtree_end - id - 1)` upper-bounds base direct children!
            if min_cc > 0
                && d.subtree_end.saturating_sub(id + 1) < min_cc
                && live_nonempty.is_none_or(|ln| !ln.contains(&id))
                && !base.nested_roots().iter().any(|&(pid, _)| pid == id)
            {
                continue;
            }
            if pre_ok(id)
                && !(chunk_has_del && del_cur.is_deleted_asc(id))
                && verify_entry(base, id, branch, delta, jump_flags, extf, &mut path_buf)
            {
                on_hit(ChunkHit::Entry(id));
            }
        }
        return;
    }

    let mut neg_below_until = 0u32;
    let mut id = start_id;
    while id < hi {
        if id < neg_below_until {
            id = neg_below_until.min(hi);
            continue;
        }
        if has_excl && let Some(excl_end) = extf.excluded_end(id) {
            id = excl_end.max(id + 1);
            continue;
        }
        let rec = &entries[id as usize];
        if do_dfs_jump
            && ((skip_hidden && rec.is_hidden())
                || (flags.skip_ignored && rec.is_dir() && ignored_ids.contains(&rec.name_id)))
        {
            id = base.subtree_end_of(id).max(id + 1);
            continue;
        }
        if let Some(pwm) = path_wm {
            let mut neg_self = false;
            for nw in &pwm.neg {
                let (s_hit, d_hit) = nw.entry_matches_uncovered(base, id, rec, diac, &mut path_buf);
                if s_hit {
                    neg_self = true;
                    if d_hit {
                        id = base.subtree_end_of(id).max(id + 1);
                    } else {
                        id += 1;
                    }
                    break;
                }
                if d_hit {
                    neg_below_until = neg_below_until.max(base.subtree_end_of(id));
                }
            }
            if neg_self {
                continue;
            }
            let mut all_pos = true;
            for (pi, pw) in pwm.pos.iter().enumerate() {
                if id < pos_until[pi] {
                    continue;
                }
                let (s_hit, d_hit) = pw.entry_matches_uncovered(base, id, rec, diac, &mut path_buf);
                if d_hit {
                    pos_until[pi] = base.subtree_end_of(id).min(hi);
                }
                if !s_hit {
                    all_pos = false;
                }
            }
            if !all_pos {
                id += 1;
                continue;
            }
        }
        if pre_ok(id)
            && !(chunk_has_del && del_cur.is_deleted_asc(id))
            && verify_entry(base, id, branch, delta, jump_flags, extf, &mut path_buf)
        {
            on_hit(ChunkHit::Entry(id));
        }
        id += 1;
    }
}
