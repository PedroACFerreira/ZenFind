//! Lean, sub-millisecond query executor over `MmapIndex` (`ZFNIDX04`) + `DeltaOverlay`.

mod dupes;
mod listing;
mod live_dupes;
mod path_plan;
mod plan;
mod rank;
mod scan;
mod verify;

#[cfg(test)]
mod dupe_tests;
#[cfg(test)]
mod tests;

use std::time::Instant;

use rayon::prelude::*;

use crate::index::{DeltaOverlay, LiveIndex, MmapIndex, compute_ascii_query_sig};
use crate::query::{DupeMode, KindFilter, NameMatcher, ParsedQuery, QueryBranch, SortBy};
pub use crate::stats::{
    DirStats, ExtStat, FileStat, SubdirStat, compute_dir_stats, compute_live_dir_stats,
    compute_stats_with_delta,
};
pub use crate::tree::{render_cached_tree, render_live_tree};
pub(crate) use dupes::all_name_dupe_tops;
#[cfg(test)]
pub(super) use listing::push_hit;
pub use listing::{
    Encoding, HitRef, Listing, PathsResponse, RawPathsBuf, SearchHit, SearchOptions,
    SearchResponse, read_hits,
};
pub(crate) use live_dupes::{LiveColDupeCell, LiveDupeCell};
pub(crate) use rank::build_all_col_dupe_tables;
pub use rank::cmp_bytes_ci;
pub(crate) use verify::{enclosing_skip_end, os_str};
pub use verify::{path_has_hidden_component, path_has_ignored_component};

use dupes::{
    filter_and_bound_dupes_by_name, try_eval_streaming_dupe, try_eval_unfiltered_col_dupe,
    try_eval_unfiltered_name_dupe,
};
use listing::PathCache;
use plan::{eval_branch_base, eval_branch_base_into_bitmap};
use rank::{
    CHUNK_BOUND_MAX, MtimeColumn, SizeColumn, cand_is_live, cand_make_live, cmp_cand, sort_cands,
};
use scan::AtomicBitset;
use verify::VerifyFlags;

/// Heavy dependency, build, cache, and VCS directories skipped by default in `zfd` / `zf tree` / `zf find`.
macro_rules! all_ignored_dirs {
    ($($name:literal)+) => {
        pub const IGNORED_DIR_NAMES: &[&[u8]] = &[$($name),+];

        #[inline]
        pub fn is_ignored_dir_name(name: &[u8]) -> bool {
            matches!(name, $($name)|+)
        }
    };
}

all_ignored_dirs! {
    b".git" b"node_modules" b"target" b".venv" b"venv" b"__pycache__" b".next" b".nuxt"
    b".svelte-kit" b".turbo" b".cache" b".pytest_cache" b".mypy_cache" b".ruff_cache" b".tox"
    b".gradle" b".idea" b".cargo" b".terraform" b"Pods"
    b"CMakeFiles" b"cmake-build-debug" b"cmake-build-release" b"cmake-build-relwithdebinfo"
    b"cmake-build-minsizerel" b".ccache" b".sccache" b"kache" b"bazel-bin" b"bazel-out"
    b"bazel-testlogs" b".zig-cache" b"zig-out"
}

#[inline]
pub(crate) fn matcher_ascii_sig(m: &NameMatcher) -> u64 {
    match m {
        NameMatcher::Substring { raw, .. } => compute_ascii_query_sig(raw.as_bytes()),
        NameMatcher::Prefix { lower, .. } | NameMatcher::Suffix { lower, .. } => {
            compute_ascii_query_sig(lower)
        }
        NameMatcher::Wildcard {
            literal_runs,
            choices,
            ..
        } => {
            let lit_sig = literal_runs.iter().fold(0u64, |acc, lit| {
                acc | compute_ascii_query_sig(lit.as_bytes())
            });
            let choice_sig = choices
                .as_ref()
                .filter(|cs| !cs.is_empty())
                .map_or(0u64, |cs| {
                    cs.iter().fold(!0u64, |acc, gm| acc & gm.ascii_sig())
                });
            lit_sig | choice_sig
        }
        NameMatcher::Regex {
            required_literals: literal_runs,
            ..
        } => literal_runs.iter().fold(0u64, |acc, lit| {
            acc | compute_ascii_query_sig(lit.as_bytes())
        }),
    }
}

pub(crate) fn empty_delta() -> &'static DeltaOverlay {
    static EMPTY: std::sync::OnceLock<DeltaOverlay> = std::sync::OnceLock::new();
    EMPTY.get_or_init(DeltaOverlay::default)
}

/// Work out what an unfiltered `dupe:` lists before anyone asks.
pub(crate) fn warm_name_dupes(base: &MmapIndex) {
    dupes::name_dupe_top(base, SortBy::NameAsc, false);
}

pub fn execute_live_search(
    live: &LiveIndex,
    query: &ParsedQuery,
    opts: &SearchOptions,
) -> SearchResponse {
    let (base, delta) = live.snapshot_state();
    execute_search_with_delta(&base, &delta, query, opts)
}

pub fn execute_mmap_search(
    base: &MmapIndex,
    query: &ParsedQuery,
    opts: &SearchOptions,
) -> SearchResponse {
    execute_search_with_delta(base, empty_delta(), query, opts)
}

pub fn execute_live_paths(
    live: &LiveIndex,
    query: &ParsedQuery,
    opts: &SearchOptions,
) -> PathsResponse {
    let (base, delta) = live.snapshot_state();
    let raw = execute_paths_raw_with_delta(&base, &delta, query, opts);
    PathsResponse {
        total_matches: raw.total_matches,
        elapsed_us: raw.elapsed_us,
        indexed_total: raw.indexed_total,
        paths: raw
            .iter_bytes()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .collect(),
    }
}

pub fn execute_mmap_paths_raw(
    base: &MmapIndex,
    query: &ParsedQuery,
    opts: &SearchOptions,
) -> RawPathsBuf {
    execute_paths_raw_with_delta(base, empty_delta(), query, opts)
}

/// Merge pure-extension OR branches (`pic: | doc:`, `*.rs | *.toml`) into a single branch
/// so they execute in ONE posting decode pass instead of N separate scans + sort + dedup!
fn try_merge_ext_or_branches(branches: &[QueryBranch]) -> Option<QueryBranch> {
    if branches.len() < 2 {
        return None;
    }
    let first = &branches[0];
    let is_pure_ext = |b: &QueryBranch| {
        !b.unsatisfiable
            && !b.exts_include.is_empty()
            && b.name_must.is_empty()
            && b.name_must_not.is_empty()
            && b.path_must.is_empty()
            && b.path_must_not.is_empty()
            && b.kind_must_not.is_empty()
            && b.kind_branch_must_not.is_empty()
            && b.exts_exclude.is_empty()
            && b.in_dir == first.in_dir
            && b.in_dir_not == first.in_dir_not
            && b.skip_dirs == first.skip_dirs
            && b.parent_dir == first.parent_dir
            && b.parent_dir_not.is_empty()
            && b.kind == first.kind
            && b.kind != KindFilter::DirsOnly
            && b.empty_filter.is_none()
            && b.symlink_filter == first.symlink_filter
            && b.regular_filter == first.regular_filter
            && b.hidden_filter == first.hidden_filter
            && b.root_filter.is_none()
            && b.size_range.is_none()
            && b.mtime_range.is_none()
            && b.len_range.is_none()
            && b.depth_range.is_none()
            && b.child_must.is_empty()
            && b.child_must_not.is_empty()
            && b.child_count_range.is_none()
            && b.child_file_count_range.is_none()
            && b.child_folder_count_range.is_none()
            && b.negated_ranges.is_empty()
    };
    if !branches.iter().all(is_pure_ext) {
        return None;
    }
    let mut merged = first.clone();
    for b in &branches[1..] {
        for ext in &b.exts_include {
            if !merged.exts_include.contains(ext) {
                merged.exts_include.push(ext.clone());
            }
        }
    }
    Some(merged)
}

pub(super) struct SelectedCands {
    pub(super) exact_total: u64,
    pub(super) total_indexed: u64,
    pub(super) cands: Vec<u32>,
    pub(super) take_end: usize,
}

pub(super) fn select_candidates(
    base: &MmapIndex,
    delta: &DeltaOverlay,
    query: &ParsedQuery,
    opts: &SearchOptions,
) -> SelectedCands {
    let live_added = &delta.added;
    let total_indexed = (base.entry_count() as u64)
        .saturating_add(delta.alive_count)
        .saturating_sub(delta.deleted_approx_count());

    let primary = &query.branches[0];
    let need_all = query.dupe_mode != DupeMode::None;
    let effective_sort = match query.dupe_mode {
        // What is left after leaving out duplicates is an ordinary result list.
        _ if query.dupe_negated => opts.sort,
        DupeMode::Name if opts.sort == SortBy::Relevance => SortBy::NameAsc,
        DupeMode::Size if opts.sort == SortBy::Relevance => SortBy::SizeDesc,
        DupeMode::Modified if opts.sort == SortBy::Relevance => SortBy::ModifiedDesc,
        _ => opts.sort,
    };
    let flags = VerifyFlags {
        include_hidden: opts.include_hidden,
        skip_ignored: opts.skip_ignored,
        ..VerifyFlags::unrestricted()
    };

    let bound_cap = opts.offset.saturating_add(opts.limit);
    let single_cap = if need_all { usize::MAX } else { bound_cap };
    let merged_branch = (query.branches.len() > 1)
        .then(|| try_merge_ext_or_branches(&query.branches))
        .flatten();

    // Unfiltered `dupe:`, `sizedupe:`, and `dmdupe:` keep their own incremental live account.
    let unfiltered_dupes =
        try_eval_unfiltered_name_dupe(base, query, delta, flags, effective_sort, bound_cap)
            .or_else(|| {
                try_eval_unfiltered_col_dupe(base, query, delta, flags, effective_sort, bound_cap)
            });

    let branch_name_sig = |b: &QueryBranch| -> u64 {
        b.name_must
            .iter()
            .fold(0u64, |acc, m| acc | matcher_ascii_sig(m))
    };

    let mut live_hits: Vec<u32> = Vec::new();
    let mut branch_preps: Vec<verify::BranchLivePrep> = Vec::new();
    if unfiltered_dupes.is_none() && !live_added.is_empty() && delta.alive_count > 0 {
        let norm_opt =
            |p: Option<&str>| p.map(|s| MmapIndex::normalize_dir_path(s).unwrap_or_default());
        let pre_scopes: Vec<(Option<String>, Option<String>, u64)> = query
            .branches
            .iter()
            .map(|b| {
                (
                    norm_opt(b.in_dir.as_deref()),
                    norm_opt(b.parent_dir.as_deref()),
                    branch_name_sig(b),
                )
            })
            .collect();
        let all_have_sig = pre_scopes.iter().all(|&(_, _, s)| s != 0);
        let total_entries = base.entry_count() as u32;
        branch_preps = if (delta.alive_count > 16 || !base.nested_roots().is_empty())
            && query
                .branches
                .iter()
                .any(|b| !b.child_must.is_empty() || !b.child_must_not.is_empty())
        {
            let parents = |matchers: &[NameMatcher], diac: bool| -> Vec<Option<Vec<u32>>> {
                matchers
                    .iter()
                    .map(|cm| plan::inverse_child_lookup(base, delta, cm, diac, 0, total_entries))
                    .collect()
            };
            query
                .branches
                .iter()
                .map(|b| verify::BranchLivePrep {
                    child_must_sets: parents(&b.child_must, b.match_diacritics),
                    child_must_not_sets: parents(&b.child_must_not, b.match_diacritics),
                })
                .collect()
        } else {
            Vec::new()
        };

        let clone_re = query.branches.iter().any(plan::branch_has_regex);
        let matches_idx = |idx: usize, branches: &[QueryBranch]| -> bool {
            let le = &live_added[idx];
            if !le.alive {
                return false;
            }
            let lsig = le.name_sig;
            branches
                .iter()
                .enumerate()
                .zip(&pre_scopes)
                .any(|((bi, b), (sc, pd, rsig))| {
                    (*rsig == 0 || (lsig & *rsig) == *rsig)
                        && (!opts.skip_ignored || {
                            let fp = le.full_path.as_ref();
                            let check_path = if le.is_dir { fp } else { le.parent_path() };
                            let above = base
                                .roots
                                .iter()
                                .map(|r| r.path.as_str())
                                .chain(sc.as_deref())
                                .chain(pd.as_deref())
                                .filter(|&r| r == "/" || crate::paths::str_is_under_dir(fp, r))
                                .max_by_key(|r| r.len());
                            !path_has_ignored_component(check_path, above)
                        })
                        && verify::matches_live_prepared(
                            base,
                            delta,
                            le,
                            b,
                            branch_preps.get(bi),
                            sc.as_deref(),
                            pd.as_deref(),
                            opts.include_hidden,
                            opts.skip_ignored,
                        )
                })
        };
        let mut collect_live = |indices: &mut dyn Iterator<Item = usize>| {
            for idx in indices {
                if matches_idx(idx, &query.branches) {
                    live_hits.push(cand_make_live(idx));
                }
            }
        };
        let eval_slice_live = |slice: &[u32]| -> Vec<u32> {
            if slice.len() >= 1_024 {
                let chunk_sz = (slice.len() / plan::par_splits()).clamp(256, 4_096);
                slice
                    .par_chunks(chunk_sz)
                    .flat_map_iter(|ch| {
                        let owned = clone_re.then(|| query.branches.clone());
                        let branches = owned.as_deref().unwrap_or(&query.branches);
                        let mut local = Vec::new();
                        for &i in ch {
                            let idx = i as usize;
                            if matches_idx(idx, branches) {
                                local.push(cand_make_live(idx));
                            }
                        }
                        local
                    })
                    .collect()
            } else {
                slice
                    .iter()
                    .filter_map(|&i| {
                        let idx = i as usize;
                        matches_idx(idx, &query.branches).then_some(cand_make_live(idx))
                    })
                    .collect()
            }
        };

        let all_dirs_only = query
            .branches
            .iter()
            .all(|b| b.kind == crate::query::KindFilter::DirsOnly);
        let par_threshold = if all_have_sig { 65_536 } else { 4_096 };
        if pre_scopes.len() == 1
            && let Some(ref pd) = pre_scopes[0].1
        {
            live_hits = eval_slice_live(delta.live_children_indices(pd));
        } else if pre_scopes.len() == 1
            && let Some(ref sc) = pre_scopes[0].0
        {
            let scoped_idx: Vec<u32> = if all_dirs_only {
                delta.live_dirs_in_subtree(sc).collect()
            } else {
                delta.live_in_subtree(sc).collect()
            };
            live_hits = eval_slice_live(&scoped_idx);
        } else if pre_scopes.iter().all(|(sc, _, _)| sc.is_some()) {
            let mut union_idx: Vec<u32> = pre_scopes
                .iter()
                .filter_map(|(sc, _, _)| sc.as_deref())
                .flat_map(|s| delta.live_in_subtree(s))
                .collect();
            union_idx.sort_unstable();
            union_idx.dedup();
            live_hits = eval_slice_live(&union_idx);
        } else if all_dirs_only {
            let dir_idx: Vec<u32> = delta.live_dirs.values().copied().collect();
            live_hits = eval_slice_live(&dir_idx);
        } else if live_added.len() >= par_threshold {
            let chunk_sz = (live_added.len() / plan::par_splits()).clamp(1_024, 8_192);
            let num_chunks = live_added.len().div_ceil(chunk_sz);
            live_hits = (0..num_chunks)
                .into_par_iter()
                .flat_map_iter(|ci| {
                    let lo = ci * chunk_sz;
                    let hi = (lo + chunk_sz).min(live_added.len());
                    let owned = clone_re.then(|| query.branches.clone());
                    let branches = owned.as_deref().unwrap_or(&query.branches);
                    let mut local = Vec::new();
                    for idx in lo..hi {
                        if matches_idx(idx, branches) {
                            local.push(cand_make_live(idx));
                        }
                    }
                    local
                })
                .collect();
        } else {
            collect_live(&mut (0..live_added.len()));
        }
    }

    let single_branch = if query.branches.len() == 1 {
        Some(primary)
    } else {
        merged_branch.as_ref()
    };
    let (exact_total, mut cands, live_count): (u64, Vec<u32>, u64) =
        if let Some((total, cands)) = unfiltered_dupes {
            let has_live = u64::from(cands.iter().any(|&c| cand_is_live(c)));
            (total, cands, has_live)
        } else if let Some(sb) = single_branch
            && let Some((dup_total, dup_cands)) = try_eval_streaming_dupe(
                base,
                sb,
                delta,
                &live_hits,
                query.dupe_mode,
                query.dupe_negated,
                query.modes.match_case,
                flags,
                effective_sort,
                bound_cap,
            )
        {
            let has_live = u64::from(dup_cands.iter().any(|&c| cand_is_live(c)));
            (dup_total, dup_cands, has_live)
        } else {
            let (base_total, mut cands): (u64, Vec<u32>) = if let Some(sb) = single_branch {
                let prep = branch_preps.first().filter(|_| query.branches.len() == 1);
                eval_branch_base(base, sb, delta, prep, flags, effective_sort, single_cap)
            } else if base.entry_count() == 0 {
                (0, Vec::new())
            } else {
                // Multi-branch `OR` bitmap evaluation (~6 MB for 48M entries): zero per-branch
                // unbounded `Vec<u32>` allocations, zero `par_sort_unstable` + `dedup`!
                let bitmap = AtomicBitset::new(base.entry_count());
                for (bi, branch) in query.branches.iter().enumerate() {
                    eval_branch_base_into_bitmap(
                        base,
                        branch,
                        delta,
                        branch_preps.get(bi),
                        flags,
                        &bitmap,
                    );
                }
                let total = bitmap.total_count();
                let ids = if single_cap == 0 {
                    Vec::new()
                } else if !need_all && single_cap <= CHUNK_BOUND_MAX {
                    bitmap.rank_into_top_k(base, &query.branches, effective_sort, single_cap)
                } else {
                    bitmap.collect_all_sorted()
                };
                (total, ids)
            };

            let lc = live_hits.len() as u64;
            cands.extend_from_slice(&live_hits);
            if query.dupe_mode == DupeMode::None {
                (base_total + lc, cands, lc)
            } else if query.dupe_mode == DupeMode::Name {
                let (dup_total, dup_cands) = filter_and_bound_dupes_by_name(
                    base,
                    live_added,
                    &query.branches,
                    cands,
                    query.modes.match_case,
                    query.dupe_negated,
                    effective_sort,
                    bound_cap,
                );
                (dup_total, dup_cands, lc)
            } else if query.dupe_mode == DupeMode::Size {
                let (dup_total, dup_cands) = dupes::filter_and_bound_dupes_by_column(
                    base,
                    live_added,
                    &query.branches,
                    cands,
                    SizeColumn,
                    query.dupe_negated,
                    effective_sort,
                    bound_cap,
                );
                (dup_total, dup_cands, lc)
            } else {
                let (dup_total, dup_cands) = dupes::filter_and_bound_dupes_by_column(
                    base,
                    live_added,
                    &query.branches,
                    cands,
                    MtimeColumn,
                    query.dupe_negated,
                    effective_sort,
                    bound_cap,
                );
                (dup_total, dup_cands, lc)
            }
        };

    let take_end = (opts.offset.saturating_add(opts.limit)).min(cands.len());
    if opts.limit == 0 || opts.offset >= cands.len() || take_end == 0 {
        return SelectedCands {
            exact_total,
            total_indexed,
            cands: Vec::new(),
            take_end: 0,
        };
    }

    let mixed_live = live_count > 0;
    let rank_branches = query.branches.as_slice();
    let cmp = |a: &u32, b: &u32| cmp_cand(base, live_added, *a, *b, effective_sort, rank_branches);
    if take_end < cands.len() {
        if cands.len() >= 16_384 && take_end <= CHUNK_BOUND_MAX {
            let chunk_sz = (cands.len() / plan::par_splits()).clamp(4_096, 65_536);
            let mut reduced: Vec<u32> = cands
                .par_chunks(chunk_sz)
                .fold(Vec::new, |mut acc, slice| {
                    acc.extend_from_slice(slice);
                    if acc.len() >= take_end * 4 {
                        acc.select_nth_unstable_by(take_end - 1, cmp);
                        acc.truncate(take_end);
                    }
                    acc
                })
                .reduce(Vec::new, |mut a, b| {
                    a.extend(b);
                    if a.len() > take_end {
                        a.select_nth_unstable_by(take_end - 1, cmp);
                        a.truncate(take_end);
                    }
                    a
                });
            if reduced.len() > take_end {
                reduced.select_nth_unstable_by(take_end - 1, cmp);
                reduced.truncate(take_end);
            }
            cands = reduced;
        } else {
            cands.select_nth_unstable_by(take_end - 1, cmp);
            cands.truncate(take_end);
        }
    }
    sort_cands(
        base,
        live_added,
        &mut cands,
        effective_sort,
        rank_branches,
        mixed_live,
    );

    SelectedCands {
        exact_total,
        total_indexed,
        cands,
        take_end,
    }
}

fn execute_search_with_delta(
    base: &MmapIndex,
    delta: &DeltaOverlay,
    query: &ParsedQuery,
    opts: &SearchOptions,
) -> SearchResponse {
    let t0 = Instant::now();
    let sel = select_candidates(base, delta, query, opts);
    if sel.take_end == 0 {
        return SearchResponse {
            total_matches: sel.exact_total,
            elapsed_us: t0.elapsed().as_micros() as u64,
            indexed_total: sel.total_indexed,
            hits: Vec::new(),
        };
    }

    let mut paths = PathCache::new();
    let hits = sel.cands[opts.offset..sel.take_end]
        .iter()
        .map(|&c| paths.hit(base, &delta.added, query, c).into())
        .collect();

    SearchResponse {
        total_matches: sel.exact_total,
        elapsed_us: t0.elapsed().as_micros() as u64,
        indexed_total: sel.total_indexed,
        hits,
    }
}

pub(crate) fn execute_paths_raw_with_delta(
    base: &MmapIndex,
    delta: &DeltaOverlay,
    query: &ParsedQuery,
    opts: &SearchOptions,
) -> RawPathsBuf {
    let t0 = Instant::now();
    let encoding = Encoding::Paths { dir_slash: false };
    let mut listing = Listing::new(base, delta, query, opts, encoding);
    let mut data = listing.next().unwrap_or_default();
    for part in &mut listing {
        data.extend_from_slice(&part);
    }
    RawPathsBuf {
        total_matches: listing.total_matches,
        elapsed_us: t0.elapsed().as_micros() as u64,
        indexed_total: listing.indexed_total,
        count: listing.count,
        data,
    }
}
