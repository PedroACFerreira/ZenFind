//! Branch query planner, trigram/extension posting expansion, and candidate verification.

use rayon::prelude::*;

use crate::format::{
    NAME_BLOCK_SHIFT, NAME_BLOCK_SIZE, TRIGRAM_FLAG_ELIDED, TrigramSlot, decode_postings_range,
};
use crate::index::{DeltaOverlay, LiveEntry, MmapIndex};
use crate::query::{KindFilter, NameMatcher, QueryBranch, SortBy};
use crate::search::rank::{CHUNK_BOUND_MAX, ChunkRanker};
use crate::search::verify::{
    BranchLivePrep, ExtFilter, ParentSkipCache, VerifyFlags, enclosing_skip_end,
    extract_wildcard_trailing_basename_suffix, matchers_pass, verify_entry,
};

use super::path_plan::{path_suffixes_match, try_path_dir_intervals};
use super::scan::{
    AtomicBitset, col_pre_ok, col_pre_ok_exact, mtime_u32_precheck, scan_intervals_parallel,
    scan_range_parallel, size_u32_precheck,
};

/// Tasks to split a parallel scan into: enough for idle threads to steal, on a laptop or a server.
#[inline]
pub(crate) fn par_splits() -> usize {
    (rayon::current_num_threads() * 4).max(4)
}

#[inline]
fn maybe_par_sort(v: &mut [u32]) {
    if v.len() >= 16_384 {
        v.par_sort_unstable();
    } else {
        v.sort_unstable();
    }
}

/// Decode & intersect block-32 unique-name trigram slots, verify `pred(&name_bytes)` ONCE per unique
/// filename inside candidate blocks, and expand matching `name_id`s into sorted DFS `entry_id`s
/// within `[range_start, range_end)`. `extra_names` (ascending `name_id`s) are tested wherever they sit:
/// see [`unicode_sk_names`].
pub(super) fn expand_trigram_entries<F>(
    base: &MmapIndex,
    slots: &[TrigramSlot],
    extra_names: &[u32],
    max_extra: usize,
    range_start: u32,
    range_end: u32,
    pred: F,
) -> Vec<u32>
where
    F: Fn(&[u8]) -> bool + Sync,
{
    if (slots.is_empty() && extra_names.is_empty()) || range_start >= range_end {
        return Vec::new();
    }
    let unc = base.unique_name_count() as usize;
    let num_blocks = unc.div_ceil(NAME_BLOCK_SIZE) as u32;
    if num_blocks == 0 {
        return Vec::new();
    }

    let blocks = base.decode_and_intersect_trigrams(slots, max_extra, 256, 8);

    let name_meta = base.name_entry_meta();
    let full_index = range_start == 0 && range_end >= base.entry_count() as u32;
    let try_name = |nid: usize, meta: u32, out: &mut Vec<u32>, matched: &mut usize| {
        if meta == u32::MAX
            || (!full_index
                && (meta & crate::format::NAME_META_MULTI_BIT) == 0
                && (meta < range_start || meta >= range_end))
        {
            return;
        }
        if pred(base.name_bytes_by_id(nid as u32)) {
            *matched += 1;
            base.expand_name_id_range(nid as u32, range_start, range_end, out);
        }
    };
    let scan = |blocks: &[u32]| {
        let (mut out, mut matched) = (Vec::new(), 0usize);
        for &b in blocks {
            let n_start = (b as usize) << NAME_BLOCK_SHIFT;
            let n_end = (n_start + NAME_BLOCK_SIZE).min(unc);
            for (off, &meta) in name_meta[n_start..n_end].iter().enumerate() {
                try_name(n_start + off, meta, &mut out, &mut matched);
            }
        }
        (out, matched)
    };
    let (mut cands, mut matched_names) = if blocks.len() >= 512 {
        let parts: Vec<(Vec<u32>, usize)> = blocks.par_chunks(256).map(scan).collect();
        let n = parts.iter().map(|p| p.1).sum();
        (parts.into_iter().flat_map(|p| p.0).collect(), n)
    } else {
        scan(&blocks)
    };
    for &nid in extra_names {
        if blocks.binary_search(&(nid >> NAME_BLOCK_SHIFT)).is_err()
            && let Some(&meta) = name_meta.get(nid as usize)
        {
            try_name(nid as usize, meta, &mut cands, &mut matched_names);
        }
    }
    if matched_names > 1 && cands.len() > 1 {
        maybe_par_sort(&mut cands);
    }
    cands
}

/// Names a case-insensitive regex among `matchers` may accept without holding its required literals:
/// it equates `s` / `k` with `ſ` / `K`, while names are indexed by ASCII case only.
pub(super) fn unicode_sk_names<'a>(base: &'a MmapIndex, matchers: &[NameMatcher]) -> &'a [u32] {
    if matchers
        .iter()
        .any(NameMatcher::regex_literals_miss_unicode_sk)
    {
        base.unicode_sk_name_ids()
    } else {
        &[]
    }
}

/// Evaluate one `QueryBranch` over `MmapIndex`, supporting multi-root scopes (`in:/`),
/// on-disk 128-entry bit-packed column zone maps, deletion-aware fast paths, and balanced parallel path intervals.
/// `prep` holds the `child:` lookups already made for `branch`, if any.
pub(crate) fn eval_branch_base(
    base: &MmapIndex,
    branch: &QueryBranch,
    delta: &DeltaOverlay,
    prep: Option<&BranchLivePrep>,
    flags: VerifyFlags,
    sort: SortBy,
    take_cap: usize,
) -> (u64, Vec<u32>) {
    eval_branch_base_impl(base, branch, delta, prep, flags, sort, take_cap, None)
}

/// Evaluate one `QueryBranch` over `MmapIndex` directly into `bitmap` (zero per-branch `Vec<u32>` union).
pub(crate) fn eval_branch_base_into_bitmap(
    base: &MmapIndex,
    branch: &QueryBranch,
    delta: &DeltaOverlay,
    prep: Option<&BranchLivePrep>,
    flags: VerifyFlags,
    bitmap: &AtomicBitset,
) {
    let _ = eval_branch_base_impl(
        base,
        branch,
        delta,
        prep,
        flags,
        SortBy::PathAsc,
        usize::MAX,
        Some(bitmap),
    );
}

#[allow(clippy::too_many_arguments)]
fn eval_branch_base_impl(
    base: &MmapIndex,
    branch: &QueryBranch,
    delta: &DeltaOverlay,
    prep: Option<&BranchLivePrep>,
    flags: VerifyFlags,
    sort: SortBy,
    take_cap: usize,
    bitmap: Option<&AtomicBitset>,
) -> (u64, Vec<u32>) {
    if branch.unsatisfiable {
        return (0, Vec::new());
    }
    let entries = base.entries();
    let total = entries.len() as u32;
    if total == 0 {
        return (0, Vec::new());
    }

    // Files and folders are disjoint, and each half has its own column / folder-table path.
    if branch.empty_filter == Some(true)
        && branch.kind == KindFilter::Any
        && branch.exts_include.is_empty()
        && branch.size_range.is_none()
        && branch.mtime_range.is_none()
        && branch.parent_dir.is_none()
        && !has_extra_filters(branch, false, false)
    {
        let mut half = branch.clone();
        half.kind = KindFilter::FilesOnly;
        let (nf, mut out) =
            eval_branch_base_impl(base, &half, delta, None, flags, sort, take_cap, bitmap);
        half.kind = KindFilter::DirsOnly;
        let (nd, dirs) =
            eval_branch_base_impl(base, &half, delta, None, flags, sort, take_cap, bitmap);
        out.extend_from_slice(&dirs);
        return (nf + nd, out);
    }

    let Some(extf) = ExtFilter::build_with_flags(base, branch, flags.include_hidden) else {
        return (0, Vec::new());
    };

    // 1. Fast-path: `parent:<dir>` (direct non-recursive children via `subtree_end` jumps + child roots).
    if let Some(ref pdir) = branch.parent_dir {
        let norm_p = MmapIndex::normalize_dir_path(pdir);
        let dir_id_opt = norm_p
            .as_deref()
            .and_then(|n| base.resolve_dir_id_bytes(n.as_bytes()))
            .filter(|&id| !delta.is_subtree_deleted(id));
        let mut out = Vec::new();
        let mut path_buf = String::new();
        if let Some(dir_id) = dir_id_opt {
            let mut pflags = flags;
            pflags.scope_dir_id = dir_id;
            let full_end = base.subtree_end_of(dir_id).min(total);
            let first_sub = base.first_subdir_child(dir_id, full_end);
            let mut child = if branch.kind == KindFilter::DirsOnly {
                first_sub
            } else {
                dir_id + 1
            };
            let end = if branch.kind == KindFilter::FilesOnly {
                first_sub
            } else {
                full_end
            };
            while child < end {
                if verify_entry(base, child, branch, delta, pflags, &extf, &mut path_buf) {
                    out.push(child);
                }
                let next = base.subtree_end_of(child).min(total);
                if next <= child {
                    break;
                }
                child = next;
            }
        }
        // Also include separately indexed mount roots whose direct parent is `norm_p` (e.g. `parent:/` -> `/home`).
        if let Some(ref norm) = norm_p {
            for r in &base.roots {
                if r.path == "/" || r.path == *norm {
                    continue;
                }
                let rparent = match r.path.rfind('/') {
                    Some(0) => "/",
                    Some(idx) => &r.path[..idx],
                    None => continue,
                };
                if rparent == norm
                    && !delta.is_subtree_deleted(r.entry_id)
                    && !out.contains(&r.entry_id)
                    && verify_entry(base, r.entry_id, branch, delta, flags, &extf, &mut path_buf)
                {
                    out.push(r.entry_id);
                }
            }
        }
        if let Some(ref scope) = branch.in_dir {
            let ranges = base.resolve_scope_ranges(scope);
            out.retain(|id| ranges.iter().any(|&(_, lo, hi)| (lo..hi).contains(id)));
        }
        if let Some(bm) = bitmap {
            bm.insert_slice(&out);
            return (0, Vec::new());
        }
        return (out.len() as u64, out);
    }

    // 2. Resolve `in:<dir>` across ALL indexed roots mounted beneath it (so `in:/` covers all drives!).
    let scope_ranges: Vec<(u32, u32, u32)> = if let Some(ref dir_str) = branch.in_dir {
        let rs = base.resolve_scope_ranges(dir_str);
        if rs.is_empty() {
            return (0, Vec::new());
        }
        rs
    } else {
        vec![(u32::MAX, 0u32, total)]
    };

    if scope_ranges.len() == 1 {
        let (scope_dir_id, lo, hi) = scope_ranges[0];
        let mut sflags = flags;
        sflags.scope_dir_id = scope_dir_id;
        return eval_branch_in_range(
            base, branch, delta, prep, sflags, &extf, lo, hi, sort, take_cap, bitmap,
        );
    }

    let mut total_found = 0u64;
    let mut out = Vec::new();
    for (scope_dir_id, lo, hi) in scope_ranges {
        let mut sflags = flags;
        sflags.scope_dir_id = scope_dir_id;
        let (c, ids) = eval_branch_in_range(
            base, branch, delta, prep, sflags, &extf, lo, hi, sort, take_cap, bitmap,
        );
        total_found += c;
        out.extend(ids);
    }
    (total_found, out)
}

#[allow(clippy::too_many_arguments)]
fn eval_branch_in_range(
    base: &MmapIndex,
    branch: &QueryBranch,
    delta: &DeltaOverlay,
    prep: Option<&BranchLivePrep>,
    mut flags: VerifyFlags,
    extf: &ExtFilter<'_>,
    range_start: u32,
    range_end: u32,
    sort: SortBy,
    take_cap: usize,
    bitmap: Option<&AtomicBitset>,
) -> (u64, Vec<u32>) {
    if range_start >= range_end {
        return (0, Vec::new());
    }

    // 3. Fast-path: `child:<pattern>` via inverse trigram lookup -> parent directory IDs (+ live children!).
    let child_range = range_start..range_end;
    if let Some((mi, child_m)) = branch
        .child_must
        .iter()
        .enumerate()
        .max_by_key(|(_, m)| m.trigrams().len())
        && let Some(parent_dirs) = parents_with_child(
            base,
            delta,
            branch,
            child_m,
            prep.map(|p| &p.child_must_sets[mi]),
            child_range.clone(),
        )
    {
        let child_flags = VerifyFlags {
            skip_child_must: branch.child_must.len() == 1 && branch.child_must_not.is_empty(),
            ..flags
        };
        return verify_or_bound_cands(
            base,
            parent_dirs,
            branch,
            delta,
            child_flags,
            extf,
            sort,
            take_cap,
            false,
            bitmap,
        );
    }

    // 3b. Inverse `!child:` exclusion fast path: resolve the small set of matching parents via
    //     trigrams + live overlay once, then verify surviving directories with `skip_child_must: true`
    //     so folders never walk their children (`!child:Cargo.toml folder:` -> ~4 ms instead of 198 ms).
    if branch.child_must.is_empty() && !branch.child_must_not.is_empty() {
        let mut excluded: Vec<u32> = Vec::new();
        let mut all_resolved = true;
        for (mi, cm) in branch.child_must_not.iter().enumerate() {
            let known = prep.map(|p| &p.child_must_not_sets[mi]);
            let Some(pdirs) =
                parents_with_child(base, delta, branch, cm, known, child_range.clone())
            else {
                all_resolved = false;
                break;
            };
            excluded.extend_from_slice(&pdirs);
        }
        if all_resolved {
            excluded.sort_unstable();
            excluded.dedup();
            let dirs = base.dirs();
            let d_lo = dirs.partition_point(|d| d.entry_id < range_start);
            let d_hi = dirs.partition_point(|d| d.entry_id < range_end);
            let entries = base.entries();
            let skip_hidden = !flags.include_hidden && branch.hidden_filter.is_none();
            let do_dfs_jump = flags.skip_ignored || skip_hidden;
            let ignored_ids = if flags.skip_ignored {
                base.ignored_dir_name_ids()
            } else {
                &[]
            };
            let slice = dirs.get(d_lo..d_hi).unwrap_or_default();
            let cand_dirs: Vec<u32> = slice
                .par_chunks(16_384)
                .flat_map_iter(|chunk| {
                    let mut out = Vec::new();
                    let Some(first) = chunk.first() else {
                        return out;
                    };
                    let c_lo = first.entry_id;
                    let c_hi = chunk.last().map_or(c_lo, |d| d.entry_id + 1);
                    let mut skip_until = if do_dfs_jump {
                        enclosing_skip_end(
                            base,
                            c_lo,
                            flags.scope_dir_id,
                            flags.skip_ignored,
                            skip_hidden,
                        )
                        .unwrap_or(c_lo)
                    } else {
                        c_lo
                    };
                    let mut del_cur = delta.cursor_for_range(c_lo, c_hi);
                    let has_del = del_cur.has_any();
                    let mut ex_idx = excluded.partition_point(|&e| e < c_lo);
                    for d in chunk {
                        let id = d.entry_id;
                        if id < skip_until {
                            continue;
                        }
                        let rec = &entries[id as usize];
                        if do_dfs_jump
                            && ((skip_hidden && rec.is_hidden())
                                || (flags.skip_ignored && ignored_ids.contains(&rec.name_id)))
                        {
                            skip_until = d.subtree_end;
                            continue;
                        }
                        if has_del && del_cur.is_deleted_asc(id) {
                            continue;
                        }
                        while ex_idx < excluded.len() && excluded[ex_idx] < id {
                            ex_idx += 1;
                        }
                        if ex_idx < excluded.len() && excluded[ex_idx] == id {
                            continue;
                        }
                        out.push(id);
                    }
                    out
                })
                .collect();
            let neg_child_flags = VerifyFlags {
                include_hidden: flags.include_hidden || skip_hidden,
                skip_ignored: false,
                skip_deletion_check: true,
                skip_child_must: true,
                ..flags
            };
            return verify_or_bound_cands(
                base,
                cand_dirs,
                branch,
                delta,
                neg_child_flags,
                extf,
                sort,
                take_cap,
                false,
                bitmap,
            );
        }
    }

    // 4. Gather selective trigram slots from `name_must` + trailing basename literals of `path_must`
    //    wildcards (`src/*.rs`) + single multi-dot extension fallback (`ext:tar.gz` -> `".tar.gz"`).
    let path_basename_suffixes: Vec<(&str, bool)> = branch
        .path_must
        .iter()
        .filter_map(|pm| match pm {
            NameMatcher::Wildcard {
                raw,
                case_sensitive,
                ..
            } => extract_wildcard_trailing_basename_suffix(raw).map(|s| (s, *case_sensitive)),
            _ => None,
        })
        .collect();
    let multi_dot_ext_suf: Option<String> = (extf.inc_ids.is_empty()
        && extf.inc_fallback.len() == 1
        && extf.inc_fallback[0].contains('.')
        && extf.inc_fallback[0].is_ascii())
    .then(|| format!(".{}", extf.inc_fallback[0]));
    let extra_suf_trigrams: Vec<u32> = path_basename_suffixes
        .iter()
        .filter(|&&(s, _)| s.len() >= 3 && (branch.match_diacritics || s.is_ascii()))
        .flat_map(|&(s, _)| crate::simd::extract_ranked_trigrams(s.as_bytes()))
        .chain(
            multi_dot_ext_suf
                .iter()
                .filter(|s| s.len() >= 3)
                .flat_map(|s| crate::simd::extract_ranked_trigrams(s.as_bytes())),
        )
        .collect();
    let sk_names = unicode_sk_names(base, &branch.name_must);
    let tri_slots = collect_trigram_slots(
        base,
        branch
            .name_must
            .iter()
            .flat_map(NameMatcher::trigrams)
            .chain(extra_suf_trigrams),
    );
    // No indexed name holds every trigram: only the names the trigrams cannot vouch for are left.
    let only_sk_names = tri_slots.is_none();
    if only_sk_names && sk_names.is_empty() {
        return (0, Vec::new());
    }
    let tri_slots = tri_slots.unwrap_or_default();

    // 5. Gather extension inverted-index slots when `exts_include` is specified (and no fallback needed).
    let ext_df_sum: Option<usize> = if !extf.inc_ids.is_empty() && extf.inc_fallback.is_empty() {
        let mut sum = 0usize;
        let mut ok = true;
        for &eid in &extf.inc_ids {
            match base.lookup_ext_slot(eid) {
                Some(s) if s.posting_len > 0 || s.doc_freq == 0 => sum += s.doc_freq as usize,
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        ok.then_some(sum)
    } else {
        None
    };

    // 6. Resolve selective `path:<term>` (including slash paths like `src/main.rs`!) into merged DFS intervals BEFORE posting decode.
    // Reading every folder name only pays off when no other term leaves fewer entries to check.
    let by_name = tri_slots.first().map(|s| s.doc_freq as usize * 32);
    let elsewhere = by_name.into_iter().chain(ext_df_sum).min();
    let (path_intervals, exact_single_path) = match try_path_dir_intervals(
        base,
        branch,
        flags.scope_dir_id,
        range_start,
        range_end,
        elsewhere.is_none_or(|n| n > base.dirs().len()),
    ) {
        Some((ivs, exact)) => (Some(ivs), exact),
        None => (None, false),
    };
    if let Some(ref ivs) = path_intervals {
        if ivs.is_empty() {
            return (0, Vec::new());
        }
        if exact_single_path && branch.path_must.len() == 1 {
            flags.skip_path_must = true;
        }
    }
    let (decode_lo, decode_hi) = match &path_intervals {
        Some(ivs) => (ivs[0].0, ivs[ivs.len() - 1].1),
        None => (range_start, range_end),
    };
    let effective_range_len = match &path_intervals {
        Some(ivs) => ivs
            .iter()
            .map(|&(lo, hi)| (hi - lo) as usize)
            .sum::<usize>()
            .max(1),
        None => (range_end - range_start) as usize,
    };

    let best_tri_blocks = tri_slots
        .first()
        .map(|s| s.doc_freq as usize)
        .unwrap_or(usize::MAX);
    // Estimate unique-name verification work for block-32 trigram postings (blocks * 32; intersections shrink sharply).
    let est_tri_work = if best_tri_blocks == usize::MAX {
        usize::MAX
    } else if tri_slots.len() >= 2 {
        best_tri_blocks.saturating_mul(8)
    } else {
        best_tri_blocks.saturating_mul(32)
    };
    let best_ext_df = ext_df_sum.unwrap_or(usize::MAX);

    // 7. Pick the smallest candidate source.
    let scoped = range_start > 0 || path_intervals.is_some();
    let num_name_blocks = (base.unique_name_count() as usize)
        .div_ceil(NAME_BLOCK_SIZE)
        .max(1);
    let max_tri_blocks = if tri_slots.len() >= 2 {
        (num_name_blocks / 2).max(4_096)
    } else {
        (num_name_blocks / 3).max(4_096)
    };
    let tri_scope_mult = if flags.skip_ignored { 4 } else { 1 };
    let use_trigrams = only_sk_names
        || (best_tri_blocks != usize::MAX
            && best_tri_blocks < max_tri_blocks
            && est_tri_work <= best_ext_df.saturating_mul(2)
            && est_tri_work < (effective_range_len / 2).max(65_536)
            && (!scoped || est_tri_work.saturating_mul(tri_scope_mult) < effective_range_len));
    let ext_scope_mult = if flags.skip_ignored { 12 } else { 4 };
    let use_ext_postings = !use_trigrams
        && best_ext_df < (effective_range_len / 4).max(65_536)
        && (!scoped || best_ext_df.saturating_mul(ext_scope_mult) < effective_range_len);

    if use_trigrams || use_ext_postings {
        let mut cands = if use_trigrams {
            let match_diacritics = branch.match_diacritics;
            let check_multi_dot = multi_dot_ext_suf.is_some();
            flags.skip_name_must = true;
            expand_trigram_entries(base, &tri_slots, sk_names, 6, decode_lo, decode_hi, |nb| {
                matchers_pass(
                    nb,
                    &branch.name_must,
                    &branch.name_must_not,
                    match_diacritics,
                ) && path_suffixes_match(nb, &path_basename_suffixes, match_diacritics)
                    && (!check_multi_dot
                        || crate::search::verify::ext_matches_fallback(nb, &extf.inc_fallback))
            })
        } else {
            let ep = base.ext_postings();
            let span = (decode_hi - decode_lo) as usize;
            if extf.inc_ids.len() > 1
                && best_ext_df >= 32_768
                && span <= 64_000_000
                && span / 8 <= best_ext_df.saturating_mul(2)
            {
                // Bitset union: O(N) sorted dedup with ~4.5 MB max scratch instead of sorting millions of u32s!
                let nwords = span.div_ceil(64);
                let mut bits = vec![0u64; nwords];
                let mut scratch = Vec::with_capacity(65_536);
                let mut est = 0usize;
                for &eid in &extf.inc_ids {
                    if let Some(slot) = base.lookup_ext_slot(eid)
                        && slot.posting_len > 0
                    {
                        scratch.clear();
                        let slice =
                            MmapIndex::slice_postings(ep, slot.posting_off, slot.posting_len);
                        decode_postings_range(slice, decode_lo, decode_hi, &mut scratch);
                        est += scratch.len();
                        for &id in &scratch {
                            let rel = (id - decode_lo) as usize;
                            bits[rel >> 6] |= 1u64 << (rel & 63);
                        }
                    }
                }
                drop(scratch);
                let mut out = Vec::with_capacity(est.min(span));
                for (wi, &w) in bits.iter().enumerate() {
                    let mut word = w;
                    let base_id = decode_lo + (wi * 64) as u32;
                    while word != 0 {
                        let tz = word.trailing_zeros();
                        out.push(base_id + tz);
                        word &= word - 1;
                    }
                }
                out
            } else {
                let mut v = Vec::with_capacity(best_ext_df.min(effective_range_len));
                let use_per_iv = path_intervals.as_ref().is_some_and(|ivs| {
                    ivs.len() > 1
                        && ivs.len() <= 64
                        && effective_range_len.saturating_mul(4) < (decode_hi - decode_lo) as usize
                });
                for &eid in &extf.inc_ids {
                    if let Some(slot) = base.lookup_ext_slot(eid)
                        && slot.posting_len > 0
                    {
                        let slice =
                            MmapIndex::slice_postings(ep, slot.posting_off, slot.posting_len);
                        if let Some(ref ivs) = path_intervals
                            && use_per_iv
                        {
                            for &(iv_lo, iv_hi) in ivs {
                                decode_postings_range(slice, iv_lo, iv_hi, &mut v);
                            }
                        } else {
                            decode_postings_range(slice, decode_lo, decode_hi, &mut v);
                        }
                    }
                }
                if extf.inc_ids.len() > 1 {
                    maybe_par_sort(&mut v);
                    v.dedup();
                }
                v
            }
        };

        if let Some(ref ivs) = path_intervals
            && ivs.len() > 1
            && !(use_ext_postings
                && ivs.len() <= 64
                && effective_range_len.saturating_mul(4) < (decode_hi - decode_lo) as usize)
        {
            let mut iv_idx = 0usize;
            cands.retain(|&id| {
                while iv_idx < ivs.len() && ivs[iv_idx].1 <= id {
                    iv_idx += 1;
                }
                iv_idx < ivs.len() && id >= ivs[iv_idx].0
            });
        }
        if cands.is_empty() {
            return (0, Vec::new());
        }

        // Preverified extension fast path stays active with `!include_hidden`, `skip_ignored`,
        // `size:`, `dm:`, AND live deletions (via `ParentSkipCache`, `col_pre_ok`, and `DeletionCursor`)!
        let preverified_ext = use_ext_postings
            && branch.exts_exclude.is_empty()
            && branch.kind != KindFilter::DirsOnly
            && is_trivially_ext_only(branch, flags.skip_path_must, flags.skip_path_must_not);

        return verify_or_bound_cands(
            base,
            cands,
            branch,
            delta,
            flags,
            extf,
            sort,
            take_cap,
            preverified_ext,
            bitmap,
        );
    }

    // 8. `path:<term>` Parallel Balanced Interval Scanner!
    if let Some(intervals) = path_intervals {
        return scan_intervals_parallel(
            base, &intervals, branch, delta, flags, extf, sort, take_cap, bitmap,
        );
    }

    // 9. Parallel full-range SIMD / Zone-Map scan with O(1) DFS subtree jumping.
    scan_range_parallel(
        base,
        range_start,
        range_end,
        branch,
        delta,
        flags,
        extf,
        sort,
        take_cap,
        bitmap,
    )
}

/// Sorted base folders within `range` that hold a base or live child accepted by `child_m`, or `None`
/// when no trigram narrows the search. `known` is a whole-index [`inverse_child_lookup`] made earlier.
fn parents_with_child(
    base: &MmapIndex,
    delta: &DeltaOverlay,
    branch: &QueryBranch,
    child_m: &NameMatcher,
    known: Option<&Option<Vec<u32>>>,
    range: std::ops::Range<u32>,
) -> Option<Vec<u32>> {
    let diac = branch.match_diacritics;
    let mut parents = match known {
        // A folder's children lie in its own subtree, so those of a folder in `range` do too.
        Some(all) => {
            let all = all.as_deref()?;
            let lo = all.partition_point(|&p| p < range.start);
            let hi = all.partition_point(|&p| p < range.end);
            all[lo..hi].to_vec()
        }
        None => inverse_child_lookup(base, delta, child_m, diac, range.start, range.end)?,
    };
    if delta.alive_count == 0 {
        return Some(parents);
    }
    let child_sig = if diac {
        0
    } else {
        super::matcher_ascii_sig(child_m)
    };
    let live_parent = |le: &LiveEntry| -> Option<u32> {
        if !le.alive
            || (le.name_sig & child_sig) != child_sig
            || !child_m.matches_mode(le.name().as_bytes(), diac)
        {
            return None;
        }
        let pdir = le.parent_path();
        let pid = (!pdir.is_empty())
            .then(|| base.resolve_dir_id(pdir))
            .flatten()?;
        (range.contains(&pid) && !delta.is_subtree_deleted(pid)).then_some(pid)
    };
    const PAR_MIN: usize = 4_096;
    let scope = branch
        .in_dir
        .as_deref()
        .and_then(MmapIndex::normalize_dir_path);
    if let Some(sc) = scope {
        let idx: Vec<u32> = delta.live_in_subtree(&sc).collect();
        let at = |i: &u32| live_parent(&delta.added[*i as usize]);
        if idx.len() >= PAR_MIN {
            parents.par_extend(idx.par_iter().filter_map(at));
        } else {
            parents.extend(idx.iter().filter_map(at));
        }
    } else if delta.added.len() >= PAR_MIN {
        parents.par_extend(delta.added.par_iter().filter_map(live_parent));
    } else {
        parents.extend(delta.added.iter().filter_map(live_parent));
    }
    parents.sort_unstable();
    parents.dedup();
    Some(parents)
}

/// Look up non-elided `TrigramSlot`s sorted ascending by `doc_freq`; returns `None` if any trigram is absent.
pub(super) fn collect_trigram_slots(
    base: &MmapIndex,
    tris: impl IntoIterator<Item = u32>,
) -> Option<Vec<TrigramSlot>> {
    let mut slots = Vec::new();
    for tri in tris {
        match base.lookup_trigram(tri) {
            None => return None,
            Some(s) if (s.key_and_flags & TRIGRAM_FLAG_ELIDED) == 0 => slots.push(s),
            Some(_) => {}
        }
    }
    slots.sort_unstable_by_key(|s| s.doc_freq);
    Some(slots)
}

/// Resolve `child:<pattern>` by searching matching child names via block-32 unique-name trigrams and mapping to `parent_id`.
pub(crate) fn inverse_child_lookup(
    base: &MmapIndex,
    delta: &DeltaOverlay,
    child_m: &NameMatcher,
    match_diacritics: bool,
    range_start: u32,
    range_end: u32,
) -> Option<Vec<u32>> {
    // `None` (an absent trigram) rules every indexed name out, but not the nested roots below.
    let slots = match collect_trigram_slots(base, child_m.trigrams()) {
        Some(slots) if slots.is_empty() => return None,
        slots => slots.unwrap_or_default(),
    };
    let extra_sk = unicode_sk_names(base, std::slice::from_ref(child_m));
    let cands = expand_trigram_entries(base, &slots, extra_sk, 6, range_start, range_end, |nb| {
        child_m.matches_mode(nb, match_diacritics)
    });
    let mut del_cur = delta.cursor_for_range(range_start, range_end);
    let mut parents = Vec::with_capacity(cands.len());
    for id in cands {
        if del_cur.is_deleted_asc(id) {
            continue;
        }
        let pid = base.parent_id_of(id);
        if pid != u32::MAX && pid >= range_start && pid < range_end {
            parents.push(pid);
        }
    }
    // A root is stored under its full path and has no parent entry, yet sits in a folder of another root.
    for &(pid, root_id) in base.nested_roots() {
        if (range_start..range_end).contains(&pid)
            && !delta.is_base_deleted(root_id)
            && child_m.matches_mode(base.root_leaf_name(root_id), match_diacritics)
        {
            parents.push(pid);
        }
    }
    parents.sort_unstable();
    parents.dedup();
    Some(parents)
}

#[inline]
pub(super) fn has_extra_filters(
    branch: &QueryBranch,
    skip_path_must: bool,
    skip_path_must_not: bool,
) -> bool {
    !branch.name_must.is_empty()
        || !branch.name_must_not.is_empty()
        || (!skip_path_must && !branch.path_must.is_empty())
        || (!skip_path_must_not && !branch.path_must_not.is_empty())
        || !branch.kind_must_not.is_empty()
        || !branch.kind_branch_must_not.is_empty()
        || !branch.in_dir_not.is_empty()
        || !branch.skip_dirs.is_empty()
        || !branch.parent_dir_not.is_empty()
        || !branch.exts_exclude.is_empty()
        || branch.symlink_filter.is_some()
        || branch.regular_filter.is_some()
        || branch.hidden_filter.is_some()
        || branch.root_filter.is_some()
        || branch.len_range.is_some()
        || branch.depth_range.is_some()
        || !branch.child_must.is_empty()
        || !branch.child_must_not.is_empty()
        || branch.child_count_range.is_some()
        || branch.child_file_count_range.is_some()
        || branch.child_folder_count_range.is_some()
        || !branch.negated_ranges.is_empty()
}

/// True when any matcher in `branch` uses `regex::bytes::Regex` (cloning per Rayon chunk eliminates internal `Pool` contention!).
#[inline]
pub(crate) fn branch_has_regex(branch: &QueryBranch) -> bool {
    let is_re = |m: &NameMatcher| matches!(m, NameMatcher::Regex { .. });
    branch.name_must.iter().any(is_re)
        || branch.name_must_not.iter().any(is_re)
        || branch.path_must.iter().any(is_re)
        || branch.path_must_not.iter().any(is_re)
        || branch.child_must.iter().any(is_re)
        || branch.child_must_not.iter().any(is_re)
        || branch.kind_must_not.iter().any(|x| is_re(&x.matcher))
        || branch.kind_branch_must_not.iter().any(branch_has_regex)
}

#[inline]
fn is_trivially_ext_only(
    branch: &QueryBranch,
    skip_path_must: bool,
    skip_path_must_not: bool,
) -> bool {
    !has_extra_filters(branch, skip_path_must, skip_path_must_not) && branch.empty_filter.is_none()
}

#[allow(clippy::too_many_arguments)]
fn verify_or_bound_cands(
    base: &MmapIndex,
    mut cands: Vec<u32>,
    branch: &QueryBranch,
    delta: &DeltaOverlay,
    flags: VerifyFlags,
    extf: &ExtFilter<'_>,
    sort: SortBy,
    take_cap: usize,
    preverified: bool,
    bitmap: Option<&AtomicBitset>,
) -> (u64, Vec<u32>) {
    let size_pre = branch.size_range.as_ref().map(size_u32_precheck);
    let mtime_pre = match branch.mtime_range {
        Some(ref mr) => match mtime_u32_precheck(mr) {
            Some(p) => Some(p),
            None => return (0, Vec::new()),
        },
        None => None,
    };
    let skip_hidden = !flags.include_hidden && branch.hidden_filter.is_none();
    let do_skip_watermark = flags.skip_ignored || skip_hidden;
    if preverified
        && bitmap.is_none()
        && !do_skip_watermark
        && extf.excluded_ranges.is_empty()
        && size_pre.is_none()
        && mtime_pre.is_none()
        && !delta.has_deletions()
    {
        let total = cands.len() as u64;
        if take_cap == 0 {
            return (total, Vec::new());
        }
        if take_cap >= cands.len() {
            return (total, cands);
        }
        if matches!(sort, SortBy::PathAsc) {
            cands.truncate(take_cap);
            return (total, cands);
        }
        if matches!(sort, SortBy::PathDesc) {
            let out = cands.iter().rev().take(take_cap).copied().collect();
            return (total, out);
        }
    }
    let inner_flags = VerifyFlags {
        include_hidden: flags.include_hidden || skip_hidden,
        skip_ignored: false,
        skip_deletion_check: true,
        ..flags
    };
    struct SliceRunner<'a> {
        base: &'a MmapIndex,
        delta: &'a DeltaOverlay,
        flags: VerifyFlags,
        inner_flags: VerifyFlags,
        extf: &'a ExtFilter<'a>,
        size_pre: Option<(u32, u32, bool)>,
        mtime_pre: Option<(u32, u32)>,
        do_skip_watermark: bool,
        skip_hidden: bool,
        preverified: bool,
    }
    impl SliceRunner<'_> {
        #[inline(always)]
        fn run(&self, slice: &[u32], b: &QueryBranch, mut on_hit: impl FnMut(u32)) {
            let mut path_buf = String::new();
            let mut skip_cache = ParentSkipCache::new();
            let mut skip_until = 0u32;
            let lo_c = slice.first().copied().unwrap_or(0);
            let hi_c = slice.last().map_or(0, |&x| x.saturating_add(1));
            let mut del_cur = self.delta.cursor_for_range(lo_c, hi_c);
            for &id in slice {
                if id < skip_until {
                    continue;
                }
                if let Some(end) = self.extf.excluded_end(id) {
                    skip_until = end;
                    continue;
                }
                let col_ok = if self.preverified {
                    col_pre_ok_exact(
                        self.base,
                        id,
                        self.size_pre,
                        b.size_range.as_ref(),
                        self.mtime_pre,
                    )
                } else {
                    col_pre_ok(self.base, id, self.size_pre, self.mtime_pre)
                };
                if !col_ok {
                    continue;
                }
                if self.do_skip_watermark
                    && let Some(end) = skip_cache.check(
                        self.base,
                        id,
                        self.flags.scope_dir_id,
                        self.flags.skip_ignored,
                        self.skip_hidden,
                    )
                {
                    skip_until = end;
                    continue;
                }
                if del_cur.is_deleted_asc(id) {
                    continue;
                }
                if self.preverified
                    || verify_entry(
                        self.base,
                        id,
                        b,
                        self.delta,
                        self.inner_flags,
                        self.extf,
                        &mut path_buf,
                    )
                {
                    on_hit(id);
                }
            }
        }
    }
    let runner = SliceRunner {
        base,
        delta,
        flags,
        inner_flags,
        extf,
        size_pre,
        mtime_pre,
        do_skip_watermark,
        skip_hidden,
        preverified,
    };

    if let Some(bm) = bitmap {
        if cands.len() < 2_048 {
            let mut added = 0u64;
            let mut lo_w = usize::MAX;
            let mut hi_w = 0usize;
            runner.run(&cands, branch, |id| {
                if bm.set_local(id, &mut lo_w, &mut hi_w) {
                    added += 1;
                }
            });
            bm.finish_batch(added, lo_w, hi_w);
            return (0, Vec::new());
        }
        let chunk_size = (cands.len() / par_splits()).clamp(1_024, 65_536);
        let clone_re = branch_has_regex(branch);
        cands.par_chunks(chunk_size).for_each(|slice| {
            let owned_branch = clone_re.then(|| branch.clone());
            let b = owned_branch.as_ref().unwrap_or(branch);
            let mut added = 0u64;
            let mut lo_w = usize::MAX;
            let mut hi_w = 0usize;
            runner.run(slice, b, |id| {
                if bm.set_local(id, &mut lo_w, &mut hi_w) {
                    added += 1;
                }
            });
            bm.finish_batch(added, lo_w, hi_w);
        });
        return (0, Vec::new());
    }

    if cands.len() < 2_048 {
        let mut kept = Vec::with_capacity(cands.len());
        runner.run(&cands, branch, |id| kept.push(id));
        cands.clear();
        return (kept.len() as u64, kept);
    }

    let bound_k = (take_cap > 0 && take_cap <= CHUNK_BOUND_MAX).then_some(take_cap);
    let chunk_size = (cands.len() / par_splits()).clamp(1_024, 65_536);
    let clone_re = branch_has_regex(branch);

    if matches!(sort, SortBy::PathAsc | SortBy::PathDesc)
        && let Some(k) = bound_k
    {
        let chunks: Vec<(u64, Vec<u32>)> = cands
            .par_chunks(chunk_size)
            .map(|slice| {
                let owned_branch = clone_re.then(|| branch.clone());
                let b = owned_branch.as_ref().unwrap_or(branch);
                if matches!(sort, SortBy::PathAsc) {
                    let mut count = 0u64;
                    let mut local = Vec::with_capacity(k.min(slice.len()));
                    runner.run(slice, b, |id| {
                        count += 1;
                        if local.len() < k {
                            local.push(id);
                        }
                    });
                    (count, local)
                } else {
                    let mut count = 0u64;
                    let mut ring = std::collections::VecDeque::with_capacity(k.min(slice.len()));
                    runner.run(slice, b, |id| {
                        count += 1;
                        if ring.len() == k {
                            ring.pop_front();
                        }
                        ring.push_back(id);
                    });
                    (count, ring.into_iter().rev().collect())
                }
            })
            .collect();
        let total: u64 = chunks.iter().map(|(c, _)| *c).sum();
        let mut out = Vec::with_capacity(k);
        if matches!(sort, SortBy::PathAsc) {
            for (_, v) in chunks {
                let need = k - out.len();
                out.extend(v.into_iter().take(need));
                if out.len() >= k {
                    break;
                }
            }
        } else {
            for (_, v) in chunks.into_iter().rev() {
                let need = k - out.len();
                out.extend(v.into_iter().take(need));
                if out.len() >= k {
                    break;
                }
            }
        }
        return (total, out);
    }

    cands
        .par_chunks(chunk_size)
        .fold(
            || ChunkRanker::new(base, branch, sort, take_cap),
            |mut ranker, slice| {
                let owned_branch = clone_re.then(|| branch.clone());
                let b = owned_branch.as_ref().unwrap_or(branch);
                runner.run(slice, b, |id| ranker.push(id));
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
