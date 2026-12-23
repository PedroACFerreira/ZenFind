//! Branch query planner, bit-packed column fast paths, path-interval engine, and parallel DFS scanner.

use rayon::prelude::*;

use crate::format::{
    COL_BLOCK_SHIFT, COL_BLOCK_SIZE, NAME_BLOCK_SHIFT, NAME_BLOCK_SIZE, TRIGRAM_FLAG_ELIDED,
    TrigramSlot, decode_postings_range, intersect_postings,
};
use crate::index::{DeltaOverlay, MmapIndex};
use crate::query::{KindFilter, NameMatcher, QueryBranch, SortBy};
use crate::search::rank::ChunkRanker;
use crate::search::verify::{
    ExtFilter, ParentSkipCache, VerifyFlags, enclosing_skip_end,
    extract_wildcard_trailing_basename_suffix, is_ignored_dir_name, verify_entry,
};

/// Decode & intersect block-32 unique-name trigram slots, verify `pred(&name_bytes)` ONCE per unique
/// filename inside candidate blocks, and expand matching `name_id`s into sorted DFS `entry_id`s
/// within `[range_start, range_end)`.
fn expand_trigram_entries<F>(
    base: &MmapIndex,
    slots: &[TrigramSlot],
    max_extra: usize,
    range_start: u32,
    range_end: u32,
    mut pred: F,
) -> Vec<u32>
where
    F: FnMut(&[u8]) -> bool,
{
    if slots.is_empty() || range_start >= range_end {
        return Vec::new();
    }
    let postings = base.trigram_postings();
    let unc = base.unique_name_count() as usize;
    let num_blocks = unc.div_ceil(NAME_BLOCK_SIZE) as u32;
    if num_blocks == 0 {
        return Vec::new();
    }

    let s0 = slots[0];
    let mut blocks = Vec::with_capacity((s0.doc_freq as usize).min(num_blocks as usize));
    let p0 = MmapIndex::slice_postings(postings, s0.posting_off, s0.posting_len);
    decode_postings_range(p0, 0, num_blocks, &mut blocks);
    for slot in slots.iter().skip(1).take(max_extra) {
        if blocks.is_empty() {
            return Vec::new();
        }
        if blocks.len() <= 256 || (slot.doc_freq as usize) > blocks.len().saturating_mul(8) {
            break;
        }
        let p = MmapIndex::slice_postings(postings, slot.posting_off, slot.posting_len);
        intersect_postings(&mut blocks, p);
    }
    if blocks.is_empty() {
        return Vec::new();
    }

    let mut cands = Vec::new();
    let mut matched_names = 0usize;
    let name_meta = base.name_entry_meta();
    let full_index = range_start == 0 && range_end >= base.entry_count() as u32;
    for b in blocks {
        let n_start = (b as usize) << NAME_BLOCK_SHIFT;
        let n_end = (n_start + NAME_BLOCK_SIZE).min(unc);
        for (off, &meta) in name_meta[n_start..n_end].iter().enumerate() {
            let nid = n_start + off;
            if meta == u32::MAX
                || (!full_index
                    && (meta & crate::format::NAME_META_MULTI_BIT) == 0
                    && (meta < range_start || meta >= range_end))
            {
                continue;
            }
            let nb = base.name_bytes_by_id(nid as u32);
            if pred(nb) {
                matched_names += 1;
                base.expand_name_id_range(nid as u32, range_start, range_end, &mut cands);
            }
        }
    }
    if matched_names > 1 && cands.len() > 1 {
        if cands.len() >= 16_384 {
            cands.par_sort_unstable();
        } else {
            cands.sort_unstable();
        }
    }
    cands
}

/// Evaluate one `QueryBranch` over `MmapIndex`, supporting multi-root scopes (`in:/`),
/// on-disk 128-entry bit-packed column zone maps, deletion-aware fast paths, and balanced parallel path intervals.
pub(crate) fn eval_branch_base(
    base: &MmapIndex,
    branch: &QueryBranch,
    delta: &DeltaOverlay,
    flags: VerifyFlags,
    sort: SortBy,
    take_cap: usize,
) -> (u64, Vec<u32>) {
    if branch.unsatisfiable {
        return (0, Vec::new());
    }
    let entries = base.entries();
    let total = entries.len() as u32;
    if total == 0 {
        return (0, Vec::new());
    }

    let Some(extf) = ExtFilter::build_with_flags(base, branch, flags.include_hidden) else {
        return (0, Vec::new());
    };

    // 1. Fast-path: `parent:<dir>` (direct non-recursive children via `subtree_end` jumps + child roots).
    if let Some(ref pdir) = branch.parent_dir {
        let norm_p = MmapIndex::normalize_dir_path(pdir);
        let dir_id_opt = norm_p
            .as_deref()
            .and_then(|n| base.resolve_dir_id(n))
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
        return eval_branch_in_range(base, branch, delta, sflags, &extf, lo, hi, sort, take_cap);
    }

    let mut total_found = 0u64;
    let mut out = Vec::new();
    for (scope_dir_id, lo, hi) in scope_ranges {
        let mut sflags = flags;
        sflags.scope_dir_id = scope_dir_id;
        let (c, ids) =
            eval_branch_in_range(base, branch, delta, sflags, &extf, lo, hi, sort, take_cap);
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
    mut flags: VerifyFlags,
    extf: &ExtFilter<'_>,
    range_start: u32,
    range_end: u32,
    sort: SortBy,
    take_cap: usize,
) -> (u64, Vec<u32>) {
    if range_start >= range_end {
        return (0, Vec::new());
    }

    // 3. Fast-path: `child:<pattern>` via inverse trigram lookup -> parent directory IDs (+ live children!).
    if let Some(child_m) = branch.child_must.iter().max_by_key(|m| m.trigrams().len())
        && let Some(mut parent_dirs) = inverse_child_lookup(
            base,
            child_m,
            branch.match_diacritics,
            range_start,
            range_end,
        )
    {
        if delta.alive_count > 0 {
            let scoped = branch
                .in_dir
                .as_deref()
                .and_then(MmapIndex::normalize_dir_path);
            let check_le = |le: &crate::index::LiveEntry, out: &mut Vec<u32>| {
                if le.alive
                    && child_m.matches_mode(le.name().as_bytes(), branch.match_diacritics)
                    && let Some(pid) = base.resolve_dir_id(le.parent_path())
                    && pid >= range_start
                    && pid < range_end
                {
                    out.push(pid);
                }
            };
            if let Some(ref sc) = scoped {
                for idx in delta.live_in_subtree(sc) {
                    check_le(&delta.added[idx as usize], &mut parent_dirs);
                }
            } else {
                for le in &delta.added {
                    check_le(le, &mut parent_dirs);
                }
            }
            parent_dirs.sort_unstable();
            parent_dirs.dedup();
        }
        let mut path_buf = String::new();
        let filtered: Vec<u32> = parent_dirs
            .into_iter()
            .filter(|&id| verify_entry(base, id, branch, delta, flags, extf, &mut path_buf))
            .collect();
        return (filtered.len() as u64, filtered);
    }

    // 4. Gather selective trigram slots from `name_must` + trailing basename literals of `path_must` wildcards (`src/*.rs`).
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
    let extra_suf_trigrams: Vec<u32> = path_basename_suffixes
        .iter()
        .filter(|&&(s, _)| s.len() >= 3 && (branch.match_diacritics || s.is_ascii()))
        .flat_map(|&(s, _)| crate::simd::extract_ranked_trigrams(s.as_bytes()))
        .collect();
    let Some(tri_slots) = collect_trigram_slots(
        base,
        branch
            .name_must
            .iter()
            .flat_map(NameMatcher::trigrams)
            .chain(extra_suf_trigrams),
    ) else {
        return (0, Vec::new());
    };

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
        if exact_single_path && branch.path_must.len() == 1 && branch.path_must_not.is_empty() {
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
    let tri_scope_mult = if flags.skip_ignored { 4 } else { 1 };
    let use_trigrams = best_tri_blocks != usize::MAX
        && best_tri_blocks < (num_name_blocks / 3).max(4_096)
        && est_tri_work <= best_ext_df.saturating_mul(2)
        && est_tri_work < (effective_range_len / 2).max(65_536)
        && (!scoped || est_tri_work.saturating_mul(tri_scope_mult) < effective_range_len);
    let ext_scope_mult = if flags.skip_ignored { 12 } else { 4 };
    let use_ext_postings = !use_trigrams
        && best_ext_df < (effective_range_len / 4).max(65_536)
        && (!scoped || best_ext_df.saturating_mul(ext_scope_mult) < effective_range_len);

    if use_trigrams || use_ext_postings {
        let mut cands = if use_trigrams {
            let match_diacritics = branch.match_diacritics;
            flags.skip_name_must = true;
            expand_trigram_entries(base, &tri_slots, 6, decode_lo, decode_hi, |nb| {
                name_filters_match(branch, nb, match_diacritics)
                    && path_suffixes_match(nb, &path_basename_suffixes, match_diacritics)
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
                for &eid in &extf.inc_ids {
                    if let Some(slot) = base.lookup_ext_slot(eid)
                        && slot.posting_len > 0
                    {
                        let slice =
                            MmapIndex::slice_postings(ep, slot.posting_off, slot.posting_len);
                        decode_postings_range(slice, decode_lo, decode_hi, &mut v);
                    }
                }
                if extf.inc_ids.len() > 1 {
                    if v.len() >= 16_384 {
                        v.par_sort_unstable();
                    } else {
                        v.sort_unstable();
                    }
                    v.dedup();
                }
                v
            }
        };

        if let Some(ref ivs) = path_intervals
            && ivs.len() > 1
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

        // Preverified extension fast path stays active EVEN WITH live deletions (1-bit O(1) bitmap check)!
        let preverified_ext = use_ext_postings
            && flags.include_hidden
            && !flags.skip_ignored
            && branch.exts_exclude.is_empty()
            && branch.kind != KindFilter::DirsOnly
            && is_trivially_ext_only(branch, flags.skip_path_must);

        // Parallelize candidate verification starting at 2,048 items (was 16,384!).
        if cands.len() >= 2_048 {
            return filter_and_bound_slice(
                base,
                &cands,
                branch,
                delta,
                flags,
                extf,
                sort,
                take_cap,
                preverified_ext,
            );
        }
        if preverified_ext {
            if delta.has_deletions() {
                cands.retain(|&id| !delta.is_base_deleted(id));
            }
            return (cands.len() as u64, cands);
        }
        let mut path_buf = String::new();
        let skip_hidden = !flags.include_hidden && branch.hidden_filter.is_none();
        let inner_flags = VerifyFlags {
            include_hidden: flags.include_hidden || skip_hidden,
            skip_ignored: false,
            scope_dir_id: flags.scope_dir_id,
            skip_path_must: flags.skip_path_must,
            skip_name_must: flags.skip_name_must,
        };
        let mut skip_cache = ParentSkipCache::new();
        let mut skip_until = 0u32;
        cands.retain(|&id| {
            if id < skip_until {
                return false;
            }
            if (flags.skip_ignored || skip_hidden)
                && let Some(end) = skip_cache.check(
                    base,
                    id,
                    flags.scope_dir_id,
                    flags.skip_ignored,
                    skip_hidden,
                )
            {
                skip_until = end;
                return false;
            }
            verify_entry(base, id, branch, delta, inner_flags, extf, &mut path_buf)
        });
        return (cands.len() as u64, cands);
    }

    // 8. `path:<term>` Parallel Balanced Interval Scanner!
    if let Some(intervals) = path_intervals {
        return scan_intervals_parallel(
            base, &intervals, branch, delta, flags, extf, sort, take_cap,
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
    )
}

/// Look up non-elided `TrigramSlot`s sorted ascending by `doc_freq`; returns `None` if any trigram is absent.
fn collect_trigram_slots(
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
fn inverse_child_lookup(
    base: &MmapIndex,
    child_m: &NameMatcher,
    match_diacritics: bool,
    range_start: u32,
    range_end: u32,
) -> Option<Vec<u32>> {
    let Some(slots) = collect_trigram_slots(base, child_m.trigrams()) else {
        return Some(Vec::new());
    };
    if slots.is_empty() {
        return None;
    }
    let cands = expand_trigram_entries(base, &slots, 6, range_start, range_end, |nb| {
        child_m.matches_mode(nb, match_diacritics)
    });
    let mut parents = Vec::with_capacity(cands.len());
    for id in cands {
        let pid = base.parent_id_of(id);
        if pid != u32::MAX && pid >= range_start && pid < range_end {
            parents.push(pid);
        }
    }
    parents.sort_unstable();
    parents.dedup();
    Some(parents)
}

#[inline]
fn suffix_matches_bytes(nb: &[u8], suf: &[u8], case_sensitive: bool) -> bool {
    nb.len() >= suf.len()
        && if case_sensitive {
            &nb[nb.len() - suf.len()..] == suf
        } else {
            crate::simd::eq_ascii_casefold(&nb[nb.len() - suf.len()..], suf)
        }
}

#[inline]
fn path_suffixes_match(nb: &[u8], suffixes: &[(&str, bool)], match_diacritics: bool) -> bool {
    suffixes.iter().all(|&(suf, cs)| {
        let sb = suf.as_bytes();
        suffix_matches_bytes(nb, sb, cs)
            || (!match_diacritics
                && crate::query::with_folded_diacritics(nb, |f| suffix_matches_bytes(f, sb, cs))
                    .unwrap_or(false))
    })
}

#[inline]
fn prefix_contains_ci(haystack: &str, needle: &crate::simd::CaseFoldNeedle, diac: bool) -> bool {
    let hb = haystack.as_bytes();
    needle.find(hb).is_some()
        || (!diac
            && crate::query::with_folded_diacritics(hb, |f| needle.find(f).is_some())
                .unwrap_or(false))
}

#[allow(clippy::too_many_arguments)]
fn narrow_literal_path_run(
    base: &MmapIndex,
    raw: &str,
    branch: &QueryBranch,
    scope_path: Option<&str>,
    scope_dir_id: u32,
    range_start: u32,
    range_end: u32,
    may_read_all_dirs: bool,
    allow_exact_single: bool,
) -> Option<(Vec<(u32, u32)>, bool)> {
    if raw.len() < 3 {
        return None;
    }
    let prefix_has = |seg: &str, with_trailing_slash: bool| -> bool {
        let needle = crate::simd::CaseFoldNeedle::new(seg);
        let check = |p: &str| {
            if with_trailing_slash {
                let mut s = String::with_capacity(p.len() + 1);
                s.push_str(p);
                if !s.ends_with('/') {
                    s.push('/');
                }
                prefix_contains_ci(&s, &needle, branch.match_diacritics)
            } else {
                prefix_contains_ci(p, &needle, branch.match_diacritics)
            }
        };
        scope_path.is_some_and(&check) || base.roots.iter().any(|r| check(&r.path))
    };

    if !raw.contains('/') {
        if !branch.match_diacritics && !raw.is_ascii() {
            return None;
        }
        if prefix_has(raw, false) {
            return allow_exact_single.then(|| (vec![(range_start, range_end)], false));
        }
        let Some(slots) =
            collect_trigram_slots(base, crate::simd::extract_ranked_trigrams(raw.as_bytes()))
        else {
            return Some((Vec::new(), allow_exact_single));
        };
        if slots.is_empty() || slots[0].doc_freq > 100_000 {
            return None;
        }
        let needle = crate::simd::CaseFoldNeedle::new(raw);
        let diac = branch.match_diacritics;
        let cands = expand_trigram_entries(base, &slots, 4, range_start, range_end, |nb| {
            needle.find(nb).is_some()
                || (!diac
                    && crate::query::with_folded_diacritics(nb, |f| needle.find(f).is_some())
                        .unwrap_or(false))
        });
        return Some((merge_subtrees(base, cands, range_end), false));
    }

    // Check for any exact `/<folder>/`-delimited directory segment (`A6`: `/src/` in `src/*.rs` or `glob:src/**/*.rs`).
    if raw.starts_with('/') || raw.contains('/') {
        let parts: Vec<&str> = raw.split('/').collect();
        if parts.len() >= 3 {
            // `parts[1..parts.len()-1]` are bounded on BOTH sides by `/`!
            for &exact_dir in &parts[1..parts.len() - 1] {
                if exact_dir.is_empty() || (!branch.match_diacritics && !exact_dir.is_ascii()) {
                    continue;
                }
                let slashed = format!("/{exact_dir}/");
                if prefix_has(&slashed, true) {
                    continue;
                }
                // Try O(1) unique-name trigram lookup for exact directory basename first!
                if exact_dir.len() >= 3 {
                    let Some(slots) = collect_trigram_slots(
                        base,
                        crate::simd::extract_ranked_trigrams(exact_dir.as_bytes()),
                    ) else {
                        return Some((Vec::new(), false));
                    };
                    if !slots.is_empty() && slots[0].doc_freq <= 100_000 {
                        let eb = exact_dir.as_bytes();
                        let diac = branch.match_diacritics;
                        let dir_ids =
                            expand_trigram_entries(base, &slots, 4, range_start, range_end, |nb| {
                                crate::simd::eq_ascii_casefold(nb, eb)
                                    || (!diac
                                        && crate::query::with_folded_diacritics(nb, |f| {
                                            crate::simd::eq_ascii_casefold(f, eb)
                                        })
                                        .unwrap_or(false))
                            });
                        let mut inside: Vec<(u32, u32)> = Vec::new();
                        for id in dir_ids {
                            if !base.entries()[id as usize].is_dir()
                                || base.roots.iter().any(|r| r.entry_id == id)
                            {
                                continue;
                            }
                            let span = (id + 1, base.subtree_end_of(id).min(range_end));
                            if span.0 < span.1 && inside.last().is_none_or(|l| l.1 <= id) {
                                inside.push(span);
                            }
                        }
                        return Some((inside, false));
                    }
                }
                if may_read_all_dirs
                    && let Some(inside) = below_exact_dir_str(
                        base,
                        exact_dir,
                        branch.match_diacritics,
                        scope_path,
                        range_start,
                        range_end,
                    )
                {
                    return Some((inside, false));
                }
            }
        }
    }

    let raw_ends_slash = raw.ends_with('/');
    let non_empty: Vec<&str> = raw.split('/').filter(|s| !s.is_empty()).collect();
    let last_idx = non_empty.len().saturating_sub(1);
    let mut best: Option<(u64, bool, &str, Vec<TrigramSlot>)> = None;

    for (i, &seg) in non_empty.iter().enumerate() {
        if seg.len() < 3 || (!branch.match_diacritics && !seg.is_ascii()) {
            continue;
        }
        if prefix_has(seg, false) {
            continue;
        }
        let Some(slots) =
            collect_trigram_slots(base, crate::simd::extract_ranked_trigrams(seg.as_bytes()))
        else {
            return Some((Vec::new(), false));
        };
        if slots.is_empty() || slots[0].doc_freq > 100_000 {
            continue;
        }
        let dir_only = raw_ends_slash || i < last_idx;
        let mult = if dir_only { 32u64 } else { 1u64 };
        let score = (slots[0].doc_freq as u64).saturating_mul(mult) / (slots.len().min(4) as u64);
        if best.as_ref().is_none_or(|b| score < b.0) {
            best = Some((score, dir_only, seg, slots));
        }
    }

    let above = scope_path;
    let from = scope_dir_id.min(range_start);
    if may_read_all_dirs
        && best.as_ref().is_none_or(|b| b.0 > ANCHOR_SCAN_ABOVE)
        && let Some(ids) = slash_path_anchors(base, raw, above, from, range_start, range_end)
    {
        return Some((merge_subtrees(base, ids, range_end), false));
    }
    if let Some((_, dir_only, seg, slots)) = best {
        let seg_needle = crate::simd::CaseFoldNeedle::new(seg);
        let match_diacritics = branch.match_diacritics;
        let cands = expand_trigram_entries(base, &slots, 4, range_start, range_end, |nb| {
            seg_needle.find(nb).is_some()
                || (!match_diacritics
                    && !nb.is_ascii()
                    && seg_needle
                        .find(&crate::query::fold_diacritics_ascii(nb))
                        .is_some())
        });
        let ids = cands
            .into_iter()
            .filter(|&id| !dir_only || base.entries()[id as usize].is_dir());
        return Some((merge_subtrees(base, ids, range_end), false));
    }
    None
}

/// Convert a selective `path_must` (`Substring`, `Wildcard` like `src/*.rs`, or `Regex` with required literals)
/// into merged DFS intervals.
fn try_path_dir_intervals(
    base: &MmapIndex,
    branch: &QueryBranch,
    scope_dir_id: u32,
    range_start: u32,
    range_end: u32,
    may_read_all_dirs: bool,
) -> Option<(Vec<(u32, u32)>, bool)> {
    let n = base.entries().len() as u32;

    let scope_path: Option<String> = (scope_dir_id != u32::MAX && scope_dir_id < n).then(|| {
        let mut s = String::new();
        base.reconstruct_path(scope_dir_id, &mut s);
        s
    });

    for pm in &branch.path_must {
        match pm {
            NameMatcher::Substring { raw, .. } => {
                if raw.len() < 3 {
                    continue;
                }
                if !raw.contains('/') {
                    let prefix_matches = scope_path
                        .as_deref()
                        .is_some_and(|sp| pm.matches_mode(sp.as_bytes(), branch.match_diacritics))
                        || base
                            .roots
                            .iter()
                            .any(|r| pm.matches_mode(r.path.as_bytes(), branch.match_diacritics));
                    if prefix_matches {
                        continue;
                    }
                    let Some(slots) = collect_trigram_slots(base, pm.trigrams()) else {
                        return Some((Vec::new(), true));
                    };
                    if slots.is_empty() || slots[0].doc_freq > 100_000 {
                        continue;
                    }
                    let cands =
                        expand_trigram_entries(base, &slots, 4, range_start, range_end, |nb| {
                            pm.matches_mode(nb, branch.match_diacritics)
                        });
                    return Some((merge_subtrees(base, cands, range_end), true));
                }

                if may_read_all_dirs
                    && let Some(inside) = below_named_folders(
                        base,
                        pm,
                        branch,
                        scope_path.as_deref(),
                        range_start,
                        range_end,
                    )
                {
                    return Some((inside, true));
                }

                if let Some(res) = narrow_literal_path_run(
                    base,
                    raw,
                    branch,
                    scope_path.as_deref(),
                    scope_dir_id,
                    range_start,
                    range_end,
                    may_read_all_dirs,
                    false,
                ) {
                    return Some(res);
                }
            }
            NameMatcher::Wildcard { literal_runs, .. } => {
                let mut best_ivs: Option<Vec<(u32, u32)>> = None;
                let mut best_span = usize::MAX;
                for lit in literal_runs {
                    if let Some((ivs, _)) = narrow_literal_path_run(
                        base,
                        lit,
                        branch,
                        scope_path.as_deref(),
                        scope_dir_id,
                        range_start,
                        range_end,
                        may_read_all_dirs,
                        false,
                    ) {
                        let span: usize = ivs.iter().map(|&(lo, hi)| (hi - lo) as usize).sum();
                        if span == 0 {
                            return Some((Vec::new(), false));
                        }
                        if span < best_span {
                            best_span = span;
                            best_ivs = Some(ivs);
                        }
                    }
                }
                if let Some(ivs) = best_ivs {
                    return Some((ivs, false));
                }
            }
            NameMatcher::Regex {
                required_literals, ..
            } => {
                let mut best_ivs: Option<Vec<(u32, u32)>> = None;
                let mut best_span = usize::MAX;
                for lit in required_literals {
                    if let Some((ivs, _)) = narrow_literal_path_run(
                        base,
                        lit,
                        branch,
                        scope_path.as_deref(),
                        scope_dir_id,
                        range_start,
                        range_end,
                        may_read_all_dirs,
                        false,
                    ) {
                        let span: usize = ivs.iter().map(|&(lo, hi)| (hi - lo) as usize).sum();
                        if span == 0 {
                            return Some((Vec::new(), false));
                        }
                        if span < best_span {
                            best_span = span;
                            best_ivs = Some(ivs);
                        }
                    }
                }
                if let Some(ivs) = best_ivs {
                    return Some((ivs, false));
                }
            }
            _ => {}
        }
    }
    None
}

fn below_exact_dir_str(
    base: &MmapIndex,
    dir_name: &str,
    match_diacritics: bool,
    above: Option<&str>,
    range_start: u32,
    range_end: u32,
) -> Option<Vec<(u32, u32)>> {
    if dir_name.is_empty() || dir_name.contains('/') {
        return None;
    }
    let db = dir_name.as_bytes();
    let slashed = format!("/{dir_name}/");
    let needle = crate::simd::CaseFoldNeedle::new(&slashed);
    let roots = base.roots.iter().map(|r| r.path.as_str());
    if roots.chain(above).any(|p| {
        let mut s = String::with_capacity(p.len() + 1);
        s.push_str(p);
        if !s.ends_with('/') {
            s.push('/');
        }
        prefix_contains_ci(&s, &needle, match_diacritics)
    }) {
        return None;
    }
    let dirs = base.dirs();
    let lo = dirs.partition_point(|d| d.entry_id < range_start);
    let hi = dirs.partition_point(|d| d.entry_id < range_end);
    let found: Vec<u32> = dirs[lo..hi]
        .par_iter()
        .with_min_len(4_096)
        .filter_map(|d| {
            let id = d.entry_id;
            if base.roots.iter().any(|r| r.entry_id == id) {
                return None;
            }
            let nb = base.name_bytes(id);
            let ok = crate::simd::eq_ascii_casefold(nb, db)
                || (!match_diacritics
                    && crate::query::with_folded_diacritics(nb, |f| {
                        crate::simd::eq_ascii_casefold(f, db)
                    })
                    .unwrap_or(false));
            ok.then_some(id)
        })
        .collect();
    let mut inside: Vec<(u32, u32)> = Vec::new();
    for id in found {
        let span = (id + 1, base.subtree_end_of(id).min(range_end));
        if span.0 < span.1 && inside.last().is_none_or(|l| l.1 <= id) {
            inside.push(span);
        }
    }
    Some(inside)
}

/// Estimated name lookups beyond which `slash_path_anchors` is the cheaper way in.
const ANCHOR_SCAN_ABOVE: u64 = 3_000;

/// Entries at which a path first contains `raw` (`src/lib`): children starting with `lib` of folders
/// ending in `src`. Everything matching is one of them or below one. May include extras (accented names
/// are not compared), never misses. `above` is the path of the folder the search is limited to.
fn slash_path_anchors(
    base: &MmapIndex,
    raw: &str,
    above: Option<&str>,
    from: u32,
    range_start: u32,
    range_end: u32,
) -> Option<Vec<u32>> {
    let raw = raw.as_bytes();
    let cut = memchr::memrchr(b'/', raw)?;
    let (head, last) = (&raw[..cut], &raw[cut + 1..]);
    let parent = head.rsplit(|&b| b == b'/').next()?;
    if parent.is_empty() || last.is_empty() || !raw.is_ascii() {
        return None;
    }
    let whole = parent.len() < head.len();
    // The part of the path no entry name shows: the search folder and the index roots.
    let inside = |p: &str| {
        p.as_bytes()
            .windows(raw.len())
            .any(|w| w.eq_ignore_ascii_case(raw))
    };
    if above.is_some_and(|p| !p.is_ascii() || inside(p))
        || base
            .roots
            .iter()
            .any(|r| !r.path.is_ascii() || inside(&r.path))
    {
        return None;
    }
    let is_parent = |id: u32| {
        let name = base.name_bytes(id);
        !name.is_ascii()
            || name.len() >= parent.len()
                && (!whole || name.len() == parent.len())
                && name[name.len() - parent.len()..].eq_ignore_ascii_case(parent)
    };
    let is_anchor = |id: u32| {
        let name = base.name_bytes(id);
        !name.is_ascii()
            || name.len() >= last.len() && name[..last.len()].eq_ignore_ascii_case(last)
    };
    let is_top = |id: u32| id == from || base.roots.iter().any(|r| r.entry_id == id);
    let dirs = base.dirs();
    let lo = dirs.partition_point(|d| d.entry_id < from);
    let hi = dirs.partition_point(|d| d.entry_id < range_end);
    let mut ids: Vec<u32> = dirs[lo..hi]
        .par_iter()
        .with_min_len(4_096)
        .filter(|d| is_parent(d.entry_id) || is_top(d.entry_id))
        .flat_map_iter(|d| {
            let end = base.subtree_end_of(d.entry_id).min(range_end);
            // Children: the folder's files are listed one by one, its subfolders by skipping their content.
            let step = move |id: u32| Some(id).filter(|&id| id < end);
            let next = move |&id: &u32| {
                let is_dir = base.entries()[id as usize].is_dir();
                step(if is_dir {
                    base.subtree_end_of(id).max(id + 1)
                } else {
                    id + 1
                })
            };
            std::iter::successors(step(d.entry_id + 1), next)
                .filter(move |&id| id >= range_start && is_anchor(id))
        })
        .collect();
    ids.par_sort_unstable();
    Some(ids)
}

/// `path:/src/` or `path:src/`: exactly what lies below the folders of that name, so no path has to be
/// put together. `above` is the path of the folder the search is limited to.
fn below_named_folders(
    base: &MmapIndex,
    pm: &NameMatcher,
    branch: &QueryBranch,
    above: Option<&str>,
    range_start: u32,
    range_end: u32,
) -> Option<Vec<(u32, u32)>> {
    let NameMatcher::Substring {
        raw,
        whole_word: false,
        ..
    } = pm
    else {
        return None;
    };
    let name = raw.strip_suffix('/')?;
    let name = name.strip_prefix('/').unwrap_or(name);
    if name.is_empty() || name.contains('/') {
        return None;
    }
    let is_named = |buf: &mut Vec<u8>, parts: [&[u8]; 3]| {
        buf.clear();
        parts.iter().for_each(|p| buf.extend_from_slice(p));
        pm.matches_mode(buf, branch.match_diacritics)
    };
    // No entry name shows the search folder's own path or an index root's.
    let roots = base.roots.iter().map(|r| r.path.as_str());
    if roots
        .chain(above)
        .any(|p| is_named(&mut Vec::new(), [p.as_bytes(), b"/", b""]))
    {
        return None;
    }
    let dirs = base.dirs();
    let lo = dirs.partition_point(|d| d.entry_id < range_start);
    let hi = dirs.partition_point(|d| d.entry_id < range_end);
    let found: Vec<u32> = dirs[lo..hi]
        .par_iter()
        .with_min_len(4_096)
        .map_init(Vec::new, |buf, d| {
            let id = d.entry_id;
            (is_named(buf, [b"/", base.name_bytes(id), b"/"])
                && base.roots.iter().all(|r| r.entry_id != id))
            .then_some(id)
        })
        .flatten_iter()
        .collect();
    let mut inside: Vec<(u32, u32)> = Vec::new();
    for id in found {
        let span = (id + 1, base.subtree_end_of(id).min(range_end));
        if span.0 < span.1 && inside.last().is_none_or(|l| l.1 <= id) {
            inside.push(span);
        }
    }
    Some(inside)
}

/// Merge the subtrees of `ids` (ascending, so in DFS order) into disjoint intervals.
fn merge_subtrees(
    base: &MmapIndex,
    ids: impl IntoIterator<Item = u32>,
    range_end: u32,
) -> Vec<(u32, u32)> {
    let mut merged: Vec<(u32, u32)> = Vec::new();
    let mut covered_until = 0u32;
    for id in ids {
        if id < covered_until {
            continue;
        }
        let hi = if base.entries()[id as usize].is_dir() {
            base.subtree_end_of(id).min(range_end)
        } else {
            (id + 1).min(range_end)
        };
        match merged.last_mut() {
            Some(last) if id <= last.1 => last.1 = last.1.max(hi),
            _ => merged.push((id, hi)),
        }
        covered_until = covered_until.max(hi);
    }
    merged
}

#[inline]
fn has_extra_filters(branch: &QueryBranch, skip_path_must: bool) -> bool {
    !branch.name_must.is_empty()
        || !branch.name_must_not.is_empty()
        || (!skip_path_must && !branch.path_must.is_empty())
        || !branch.path_must_not.is_empty()
        || !branch.in_dir_not.is_empty()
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
fn branch_has_regex(branch: &QueryBranch) -> bool {
    let is_re = |m: &NameMatcher| matches!(m, NameMatcher::Regex { .. });
    branch.name_must.iter().any(is_re)
        || branch.name_must_not.iter().any(is_re)
        || branch.path_must.iter().any(is_re)
        || branch.path_must_not.iter().any(is_re)
        || branch.child_must.iter().any(is_re)
        || branch.child_must_not.iter().any(is_re)
}

#[inline]
fn is_trivially_ext_only(branch: &QueryBranch, skip_path_must: bool) -> bool {
    !has_extra_filters(branch, skip_path_must)
        && branch.empty_filter.is_none()
        && branch.size_range.is_none()
        && branch.mtime_range.is_none()
}

#[inline]
fn size_u32_precheck(sr: &crate::query::RangeFilter<u64>) -> (u32, u32, bool) {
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
fn mtime_u32_precheck(mr: &crate::query::RangeFilter<i64>) -> Option<(u32, u32)> {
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
fn col_pre_ok(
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

#[allow(clippy::too_many_arguments)]
fn filter_and_bound_slice(
    base: &MmapIndex,
    cands: &[u32],
    branch: &QueryBranch,
    delta: &DeltaOverlay,
    flags: VerifyFlags,
    extf: &ExtFilter<'_>,
    sort: SortBy,
    take_cap: usize,
    preverified: bool,
) -> (u64, Vec<u32>) {
    let bound_k = (take_cap > 0 && take_cap <= 8_192).then_some(take_cap);
    let size_pre = branch.size_range.as_ref().map(size_u32_precheck);
    let mtime_pre = if let Some(ref mr) = branch.mtime_range {
        match mtime_u32_precheck(mr) {
            Some(p) => Some(p),
            None => return (0, Vec::new()),
        }
    } else {
        None
    };
    let has_del = delta.has_deletions();
    let skip_hidden = !flags.include_hidden && branch.hidden_filter.is_none();
    let do_skip_watermark = !preverified && (flags.skip_ignored || skip_hidden);
    let inner_flags = VerifyFlags {
        include_hidden: flags.include_hidden || skip_hidden,
        skip_ignored: false,
        scope_dir_id: flags.scope_dir_id,
        skip_path_must: flags.skip_path_must,
        skip_name_must: flags.skip_name_must,
    };
    let chunk_size = (cands.len() / 32).clamp(1_024, 65_536);
    let clone_re = branch_has_regex(branch);

    let chunks: Vec<(u64, Vec<u32>)> = cands
        .par_chunks(chunk_size)
        .map(|slice| {
            let owned_branch = clone_re.then(|| branch.clone());
            let branch = owned_branch.as_ref().unwrap_or(branch);
            let mut path_buf = String::new();
            let mut skip_cache = ParentSkipCache::new();
            let mut skip_until = 0u32;
            let mut accept = |id: u32, skip_until: &mut u32| -> bool {
                if id < *skip_until {
                    return false;
                }
                if let Some(end) = extf.excluded_end(id) {
                    *skip_until = end;
                    return false;
                }
                if has_del && delta.is_base_deleted(id) {
                    return false;
                }
                if !col_pre_ok(base, id, size_pre, mtime_pre) {
                    return false;
                }
                if preverified {
                    return true;
                }
                if do_skip_watermark
                    && let Some(end) = skip_cache.check(
                        base,
                        id,
                        flags.scope_dir_id,
                        flags.skip_ignored,
                        skip_hidden,
                    )
                {
                    *skip_until = end;
                    return false;
                }
                verify_entry(base, id, branch, delta, inner_flags, extf, &mut path_buf)
            };

            if matches!(sort, SortBy::PathAsc | SortBy::PathDesc)
                && let Some(k) = bound_k
            {
                let mut count = 0u64;
                let mut local = Vec::with_capacity(k.min(slice.len()));
                if matches!(sort, SortBy::PathAsc) {
                    for &id in slice {
                        if accept(id, &mut skip_until) {
                            count += 1;
                            if local.len() < k {
                                local.push(id);
                            }
                        }
                    }
                } else {
                    for &id in slice.iter().rev() {
                        if !(has_del && delta.is_base_deleted(id))
                            && col_pre_ok(base, id, size_pre, mtime_pre)
                            && (preverified
                                || verify_entry(
                                    base,
                                    id,
                                    branch,
                                    delta,
                                    flags,
                                    extf,
                                    &mut path_buf,
                                ))
                        {
                            count += 1;
                            if local.len() < k {
                                local.push(id);
                            }
                        }
                    }
                }
                return (count, local);
            }
            let mut ranker = ChunkRanker::new(base, branch, sort, take_cap);
            for &id in slice {
                if accept(id, &mut skip_until) {
                    ranker.push(id);
                }
            }
            ranker.finish()
        })
        .collect();

    collect_chunks(chunks, take_cap == 0)
}

/// Flatten arbitrary `path:` DFS intervals into balanced work slices (~64k entries each) for parallel execution.
#[allow(clippy::too_many_arguments)]
fn scan_intervals_parallel(
    base: &MmapIndex,
    intervals: &[(u32, u32)],
    branch: &QueryBranch,
    delta: &DeltaOverlay,
    flags: VerifyFlags,
    extf: &ExtFilter<'_>,
    sort: SortBy,
    take_cap: usize,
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
        );
    }
    let total_span: usize = intervals.iter().map(|&(a, b)| (b - a) as usize).sum();
    let target_chunk = (total_span / 64).clamp(4_096, 262_144) as u32;
    let mut sub_ranges: Vec<(u32, u32)> = Vec::with_capacity(intervals.len().max(64));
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

    let clone_re = branch_has_regex(branch);
    let chunks: Vec<(u64, Vec<u32>)> = batches
        .into_par_iter()
        .map(|batch| {
            let owned_branch = clone_re.then(|| branch.clone());
            let b = owned_branch.as_ref().unwrap_or(branch);
            let mut total_c = 0u64;
            let mut out = Vec::new();
            for (lo, hi) in batch {
                let (c, ids) =
                    scan_single_chunk(base, lo, hi, b, delta, flags, extf, sort, take_cap, None);
                total_c += c;
                out.extend(ids);
            }
            (total_c, out)
        })
        .collect();

    collect_chunks(chunks, take_cap == 0)
}

/// Every `name_must` matches and no `name_must_not` does (what `skip_name_must` stands for).
#[inline]
fn name_filters_match(branch: &QueryBranch, name: &[u8], match_diacritics: bool) -> bool {
    branch
        .name_must
        .iter()
        .all(|m| m.matches_mode(name, match_diacritics))
        && !branch
            .name_must_not
            .iter()
            .any(|m| m.matches_mode(name, match_diacritics))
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
    if (branch.name_must.is_empty() && branch.name_must_not.is_empty())
        || range_len < names
        || branch.size_range.is_some()
        || branch.mtime_range.is_some()
        || !branch.exts_include.is_empty()
        || !branch.path_must.is_empty()
        || branch.kind == KindFilter::DirsOnly
        || flags.skip_ignored
        || !flags.include_hidden
    {
        return None;
    }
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
                for nid in first..(first + 64).min(names) {
                    let name = base.name_bytes_by_id(nid as u32);
                    *word |= (name_filters_match(b, name, b.match_diacritics) as u64) << (nid & 63);
                }
            }
        });
    Some(bits)
}

#[allow(clippy::too_many_arguments)]
fn scan_range_parallel(
    base: &MmapIndex,
    range_start: u32,
    range_end: u32,
    branch: &QueryBranch,
    delta: &DeltaOverlay,
    flags: VerifyFlags,
    extf: &ExtFilter<'_>,
    sort: SortBy,
    take_cap: usize,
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

    let name_bits = matching_name_bits(base, branch, flags, range_len);
    let mut flags = flags;
    flags.skip_name_must |= name_bits.is_some();
    let chunk_size = (range_len / 64).clamp(16_384, 524_288);
    let num_chunks = range_len.div_ceil(chunk_size);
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
        );
    }
    let clone_re = branch_has_regex(branch);
    let chunks: Vec<(u64, Vec<u32>)> = (0..num_chunks)
        .into_par_iter()
        .map(|ci| {
            let owned_branch = clone_re.then(|| branch.clone());
            let b = owned_branch.as_ref().unwrap_or(branch);
            let lo = range_start + (ci * chunk_size) as u32;
            let hi = (lo + chunk_size as u32).min(range_end);
            scan_single_chunk(
                base,
                lo,
                hi,
                b,
                delta,
                flags,
                extf,
                sort,
                take_cap,
                name_bits.as_deref(),
            )
        })
        .collect();

    collect_chunks(chunks, take_cap == 0)
}

#[allow(clippy::too_many_arguments)]
fn scan_single_chunk(
    base: &MmapIndex,
    lo: u32,
    hi: u32,
    branch: &QueryBranch,
    delta: &DeltaOverlay,
    flags: VerifyFlags,
    extf: &ExtFilter<'_>,
    sort: SortBy,
    take_cap: usize,
    name_bits: Option<&[u64]>,
) -> (u64, Vec<u32>) {
    let bound_k = (take_cap > 0 && take_cap <= 8_192).then_some(take_cap);
    let entries = base.entries();
    let has_del = delta.has_deletions();

    let size_pre = branch.size_range.as_ref().map(size_u32_precheck);
    let mtime_pre = match branch.mtime_range {
        Some(ref mr) => match mtime_u32_precheck(mr) {
            Some(p) => Some(p),
            None => return (0, Vec::new()),
        },
        None => None,
    };

    // Fast paths STAY ACTIVE even when `has_del == true` (1-bit O(1) deletion bitmap check on hits)!
    let simple_env = flags.include_hidden && !flags.skip_ignored;
    let pure_mtime = simple_env
        && mtime_pre.is_some()
        && size_pre.is_none()
        && branch.exts_include.is_empty()
        && branch.kind == KindFilter::Any
        && branch.empty_filter.is_none()
        && !has_extra_filters(branch, flags.skip_path_must);
    let pure_size = simple_env
        && size_pre.is_some()
        && mtime_pre.is_none()
        && branch.exts_include.is_empty()
        && branch.kind != KindFilter::DirsOnly
        && branch.empty_filter.is_none()
        && !has_extra_filters(branch, flags.skip_path_must);
    let pure_empty_dirs = simple_env
        && branch.empty_filter == Some(true)
        && branch.kind == KindFilter::DirsOnly
        && size_pre.is_none()
        && mtime_pre.is_none()
        && branch.exts_include.is_empty()
        && !has_extra_filters(branch, flags.skip_path_must);

    // On-disk 128-entry bit-packed `ColBlock` accelerated `pure_mtime` scan (zero heap zone maps!).
    if pure_mtime && let Some((mlo, mhi)) = mtime_pre {
        let blocks = base.mtime_blocks();
        let b_start = (lo as usize) >> COL_BLOCK_SHIFT;
        let b_end = ((hi as usize) - 1) >> COL_BLOCK_SHIFT;
        let mut buf = [0u32; COL_BLOCK_SIZE];
        let mut ranker = ChunkRanker::new(base, branch, sort, take_cap);
        for (boff, blk) in blocks[b_start..=b_end].iter().enumerate() {
            if blk.max_val < mlo || blk.min_val > mhi {
                continue;
            }
            let bi = b_start + boff;
            let base_id = (bi << COL_BLOCK_SHIFT) as u32;
            let blo = lo.max(base_id);
            let bhi = hi.min(base_id + COL_BLOCK_SIZE as u32);
            if take_cap == 0 && blk.min_val >= mlo && blk.max_val <= mhi && !has_del {
                ranker.add_count((bhi - blo) as u64);
                continue;
            }
            base.unpack_mtime_block(bi, &mut buf);
            for id in blo..bhi {
                let mt = buf[(id - base_id) as usize];
                if mt >= mlo && mt <= mhi && !(has_del && delta.is_base_deleted(id)) {
                    ranker.push(id);
                }
            }
        }
        return ranker.finish();
    }

    // On-disk 128-entry bit-packed `ColBlock` accelerated `pure_size` scan (never touches `entries` when `slo > 0`!).
    if pure_size
        && let Some(ref sr) = branch.size_range
        && let Some((slo, shi, al)) = size_pre
    {
        let blocks = base.size_blocks();
        let b_start = (lo as usize) >> COL_BLOCK_SHIFT;
        let b_end = ((hi as usize) - 1) >> COL_BLOCK_SHIFT;
        let mut buf = [0u32; COL_BLOCK_SIZE];
        let mut ranker = ChunkRanker::new(base, branch, sort, take_cap);
        for (boff, blk) in blocks[b_start..=b_end].iter().enumerate() {
            let has_sentinel = blk.max_val == u32::MAX;
            if !has_sentinel && (blk.max_val < slo || blk.min_val > shi) {
                continue;
            }
            if has_sentinel && !al && blk.min_val > shi {
                continue;
            }
            let bi = b_start + boff;
            let base_id = (bi << COL_BLOCK_SHIFT) as u32;
            let blo = lo.max(base_id);
            let bhi = hi.min(base_id + COL_BLOCK_SIZE as u32);
            if take_cap == 0
                && slo > 0
                && !al
                && !has_sentinel
                && blk.min_val >= slo
                && blk.max_val <= shi
                && !has_del
            {
                ranker.add_count((bhi - blo) as u64);
                continue;
            }
            base.unpack_size_block(bi, &mut buf);
            if slo > 0 {
                for id in blo..bhi {
                    let sz = buf[(id - base_id) as usize];
                    let ok = if sz != u32::MAX {
                        sz >= slo && sz <= shi
                    } else {
                        al && sr.matches(base.size_of(id))
                    };
                    if ok && !(has_del && delta.is_base_deleted(id)) {
                        ranker.push(id);
                    }
                }
            } else {
                for id in blo..bhi {
                    let sz = buf[(id - base_id) as usize];
                    if size_pre_ok(sz, slo, shi, al)
                        && (sz != 0 || !entries[id as usize].is_dir())
                        && (sz != u32::MAX || sr.matches(base.size_of(id)))
                        && !(has_del && delta.is_base_deleted(id))
                    {
                        ranker.push(id);
                    }
                }
            }
        }
        return ranker.finish();
    }

    if pure_empty_dirs {
        // Scan compact `dirs: &[DirRec]` directly (~9x fewer entries touched) EVEN WITH live watcher events!
        let dirs = base.dirs();
        let d_lo = dirs.partition_point(|d| d.entry_id < lo);
        let d_hi = dirs.partition_point(|d| d.entry_id < hi);
        let live_nonempty = delta.live_nonempty(base);
        let is_dir_empty_now = |d: &crate::format::DirRec| -> bool {
            let id = d.entry_id;
            if has_del && delta.is_base_deleted(id) {
                return false;
            }
            if !live_nonempty.is_empty() && live_nonempty.contains(&id) {
                return false;
            }
            if d.subtree_end == id + 1 {
                return true;
            }
            if !has_del || !delta.has_deletions_in_range(id + 1, d.subtree_end) {
                return false;
            }
            // Rare case: base dir had children AND some deletion overlaps its subtree — check direct children!
            let end = d.subtree_end.min(entries.len() as u32);
            let mut child = id + 1;
            while child < end {
                if !delta.is_base_deleted(child) {
                    return false;
                }
                let next = base.subtree_end_of(child).min(end);
                if next <= child {
                    break;
                }
                child = next;
            }
            true
        };
        if take_cap == 0 {
            let mut cnt = 0u64;
            for d in &dirs[d_lo..d_hi] {
                if is_dir_empty_now(d) {
                    cnt += 1;
                }
            }
            return (cnt, Vec::new());
        }
        let mut ranker = ChunkRanker::new(base, branch, sort, take_cap);
        for d in &dirs[d_lo..d_hi] {
            if is_dir_empty_now(d) {
                ranker.push(d.entry_id);
            }
        }
        return ranker.finish();
    }

    let skip_hidden = !flags.include_hidden && branch.hidden_filter.is_none();
    let do_dfs_jump = flags.skip_ignored || skip_hidden;
    let jump_flags = VerifyFlags {
        include_hidden: flags.include_hidden || skip_hidden,
        skip_ignored: false,
        scope_dir_id: flags.scope_dir_id,
        skip_path_must: flags.skip_path_must,
        skip_name_must: flags.skip_name_must,
    };

    let mut path_buf = String::new();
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

    // Fast DFS watermark for single non-slash `path:<term>` (e.g. `path:rs`, `path:src`):
    // eliminates 100% of per-entry `reconstruct_path` allocations!
    let fast_path_sub: Option<&NameMatcher> = if !flags.skip_path_must
        && branch.path_must.len() == 1
        && branch.path_must_not.is_empty()
    {
        match &branch.path_must[0] {
            m @ NameMatcher::Substring { raw, .. } if !raw.contains('/') => Some(m),
            _ => None,
        }
    } else {
        None
    };
    let mut path_match_until: u32 = 0;
    if let Some(pm) = fast_path_sub
        && start_id < hi
    {
        // Check ancestors of `start_id` ONCE at chunk start to seed `path_match_until`!
        let mut anc = base.parent_id_of(start_id);
        let n_entries = entries.len() as u32;
        while anc != u32::MAX && anc < n_entries {
            if pm.matches_mode(base.name_bytes(anc), branch.match_diacritics) {
                path_match_until = path_match_until.max(base.subtree_end_of(anc).min(hi));
            }
            let next_anc = base.parent_id_of(anc);
            if next_anc >= anc {
                break;
            }
            anc = next_anc;
        }
    }
    let fast_path_flags = VerifyFlags {
        skip_path_must: true,
        ..jump_flags
    };
    // One bit test (names) plus the column pre-checks, all before `verify_entry`.
    let pre_ok = |id: u32| {
        name_bits.is_none_or(|bits| {
            let nid = entries[id as usize].name_id;
            (bits[(nid >> 6) as usize] >> (nid & 63)) & 1 != 0
        }) && col_pre_ok(base, id, size_pre, mtime_pre)
    };
    let check_entry = |id: u32, path_match_until: &mut u32, path_buf: &mut String| -> bool {
        if let Some(pm) = fast_path_sub {
            if id < *path_match_until {
                return pre_ok(id)
                    && verify_entry(base, id, branch, delta, fast_path_flags, extf, path_buf);
            }
            let matched_self = pm.matches_mode(base.name_bytes(id), branch.match_diacritics);
            if !matched_self {
                return false;
            }
            let rec = &entries[id as usize];
            if rec.is_dir() {
                *path_match_until = base.subtree_end_of(id).min(hi);
            }
            return pre_ok(id)
                && verify_entry(base, id, branch, delta, fast_path_flags, extf, path_buf);
        }
        pre_ok(id) && verify_entry(base, id, branch, delta, jump_flags, extf, path_buf)
    };

    let has_excl = !extf.excluded_ranges.is_empty();
    let mut scan_hits = |on_hit: &mut dyn FnMut(u32)| {
        let mut id = start_id;
        while id < hi {
            if has_excl && let Some(excl_end) = extf.excluded_end(id) {
                id = excl_end.max(id + 1);
                continue;
            }
            if do_dfs_jump {
                let rec = &entries[id as usize];
                if (skip_hidden && rec.is_hidden())
                    || (flags.skip_ignored
                        && rec.is_dir()
                        && is_ignored_dir_name(base.name_bytes(id)))
                {
                    id = base.subtree_end_of(id).max(id + 1);
                    continue;
                }
            }
            if check_entry(id, &mut path_match_until, &mut path_buf) {
                on_hit(id);
            }
            id += 1;
        }
    };

    if matches!(sort, SortBy::PathAsc)
        && let Some(k) = bound_k
    {
        let mut count = 0u64;
        let mut local = Vec::with_capacity(k);
        scan_hits(&mut |id| {
            count += 1;
            if local.len() < k {
                local.push(id);
            }
        });
        return (count, local);
    }

    if matches!(sort, SortBy::PathDesc)
        && let Some(k) = bound_k
    {
        let mut count = 0u64;
        let mut ring = std::collections::VecDeque::with_capacity(k);
        scan_hits(&mut |id| {
            count += 1;
            if ring.len() == k {
                ring.pop_front();
            }
            ring.push_back(id);
        });
        return (count, ring.into_iter().rev().collect());
    }

    let mut ranker = ChunkRanker::new(base, branch, sort, take_cap);
    scan_hits(&mut |id| ranker.push(id));
    ranker.finish()
}

fn collect_chunks(chunks: Vec<(u64, Vec<u32>)>, count_only: bool) -> (u64, Vec<u32>) {
    let total: u64 = chunks.iter().map(|(c, _)| *c).sum();
    if count_only {
        return (total, Vec::new());
    }
    let kept: usize = chunks.iter().map(|(_, v)| v.len()).sum();
    let mut out = Vec::with_capacity(kept);
    for (_, v) in chunks {
        out.extend_from_slice(&v);
    }
    (total, out)
}
