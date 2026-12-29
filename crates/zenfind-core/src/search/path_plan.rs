//! Path-interval narrowing (`try_path_dir_intervals`, `slash_path_anchors`) and DFS `PathWatermarks`.

use rayon::prelude::*;

use crate::format::{NAME_BLOCK_SHIFT, NAME_BLOCK_SIZE, TrigramSlot};
use crate::index::MmapIndex;
use crate::query::{NameMatcher, QueryBranch};
use crate::search::verify::VerifyFlags;

use super::plan::{collect_trigram_slots, expand_trigram_entries, unicode_sk_names};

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
pub(super) fn path_suffixes_match(
    nb: &[u8],
    suffixes: &[(&str, bool)],
    match_diacritics: bool,
) -> bool {
    suffixes.iter().all(|&(suf, cs)| {
        let sb = suf.as_bytes();
        suffix_matches_bytes(nb, sb, cs)
            || (!match_diacritics
                && crate::query::with_folded_diacritics(nb, |f| suffix_matches_bytes(f, sb, cs))
                    .unwrap_or(false))
    })
}

#[inline]
fn bytes_contains_fold(hb: &[u8], needle: &crate::simd::CaseFoldNeedle, diac: bool) -> bool {
    needle.find(hb).is_some()
        || (!diac
            && crate::query::with_folded_diacritics(hb, |f| needle.find(f).is_some())
                .unwrap_or(false))
}

#[inline]
fn prefix_contains_ci(haystack: &str, needle: &crate::simd::CaseFoldNeedle, diac: bool) -> bool {
    bytes_contains_fold(haystack.as_bytes(), needle, diac)
}

#[inline]
fn eq_ci_fold(nb: &[u8], target: &[u8], match_diacritics: bool) -> bool {
    crate::simd::eq_ascii_casefold(nb, target)
        || (!match_diacritics
            && crate::query::with_folded_diacritics(nb, |f| {
                crate::simd::eq_ascii_casefold(f, target)
            })
            .unwrap_or(false))
}

fn child_subtrees_of_dirs(
    base: &MmapIndex,
    ids: impl IntoIterator<Item = u32>,
    range_end: u32,
    check_non_root_dir: bool,
) -> Vec<(u32, u32)> {
    let mut inside: Vec<(u32, u32)> = Vec::new();
    for id in ids {
        if check_non_root_dir
            && (!base.entries()[id as usize].is_dir()
                || base.roots.iter().any(|r| r.entry_id == id))
        {
            continue;
        }
        let span = (id + 1, base.subtree_end_of(id).min(range_end));
        if span.0 < span.1 && inside.last().is_none_or(|l| l.1 <= id) {
            inside.push(span);
        }
    }
    inside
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
) -> Option<Vec<(u32, u32)>> {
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
        scope_path.is_some_and(check) || base.roots.iter().any(|r| check(&r.path))
    };

    if !raw.contains('/') {
        if !branch.match_diacritics && !raw.is_ascii() || prefix_has(raw, false) {
            return None;
        }
        let Some(slots) =
            collect_trigram_slots(base, crate::simd::extract_ranked_trigrams(raw.as_bytes()))
        else {
            return Some(Vec::new());
        };
        if slots.is_empty() || slots[0].doc_freq > 100_000 {
            return None;
        }
        let needle = crate::simd::CaseFoldNeedle::new(raw);
        let diac = branch.match_diacritics;
        let cands = expand_trigram_entries(base, &slots, &[], 4, range_start, range_end, |nb| {
            bytes_contains_fold(nb, &needle, diac)
        });
        return Some(merge_subtrees(base, cands, range_end));
    }

    // Check for any exact `/<folder>/`-delimited directory segment (`A6`: `/src/` in `src/*.rs` or `glob:src/**/*.rs`),
    // picking the rarest directory segment rather than stopping at an outer umbrella folder like `/home/alice/`.
    let parts: Vec<&str> = raw.split('/').collect();
    let mut exact_dir_ivs: Option<Vec<(u32, u32)>> = None;
    if parts.len() >= 3 {
        let mut best_exact: Option<(u32, &str, Vec<TrigramSlot>)> = None;
        let mut fallback_exact: Option<&str> = None;
        for &exact_dir in &parts[1..parts.len() - 1] {
            if exact_dir.is_empty() || (!branch.match_diacritics && !exact_dir.is_ascii()) {
                continue;
            }
            let slashed = format!("/{exact_dir}/");
            if prefix_has(&slashed, true) {
                continue;
            }
            if exact_dir.len() >= 3 {
                let Some(slots) = collect_trigram_slots(
                    base,
                    crate::simd::extract_ranked_trigrams(exact_dir.as_bytes()),
                ) else {
                    return Some(Vec::new());
                };
                if !slots.is_empty() && slots[0].doc_freq <= 100_000 {
                    let df = slots[0].doc_freq;
                    if best_exact.as_ref().is_none_or(|b| df < b.0) {
                        best_exact = Some((df, exact_dir, slots));
                    }
                    continue;
                }
            }
            fallback_exact = Some(exact_dir);
        }
        if let Some((_, exact_dir, slots)) = best_exact {
            let eb = exact_dir.as_bytes();
            let diac = branch.match_diacritics;
            let dir_ids =
                expand_trigram_entries(base, &slots, &[], 4, range_start, range_end, |nb| {
                    eq_ci_fold(nb, eb, diac)
                });
            let ivs = child_subtrees_of_dirs(base, dir_ids, range_end, true);
            if ivs.is_empty() {
                return Some(Vec::new());
            }
            exact_dir_ivs = Some(ivs);
        } else if may_read_all_dirs
            && let Some(exact_dir) = fallback_exact
            && let Some(inside) = below_exact_dir_str(
                base,
                exact_dir,
                branch.match_diacritics,
                scope_path,
                range_start,
                range_end,
            )
        {
            if inside.is_empty() {
                return Some(Vec::new());
            }
            exact_dir_ivs = Some(inside);
        }
    }

    let combine_exact = |ivs: Vec<(u32, u32)>| match &exact_dir_ivs {
        Some(ex) => intersect_intervals(ex, &ivs),
        None => ivs,
    };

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
            return Some(Vec::new());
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
        && exact_dir_ivs.is_none()
        && best.as_ref().is_none_or(|b| b.0 > ANCHOR_SCAN_ABOVE)
        && let Some(ids) = slash_path_anchors(base, raw, above, from, range_start, range_end)
    {
        return Some(merge_subtrees(base, ids, range_end));
    }
    if let Some((_, dir_only, seg, slots)) = best {
        let exact_span = exact_dir_ivs
            .as_ref()
            .map(|ex| ex.iter().map(|&(lo, hi)| (hi - lo) as usize).sum::<usize>())
            .unwrap_or(usize::MAX);
        if (slots[0].doc_freq as usize) * 16 < exact_span {
            let seg_needle = crate::simd::CaseFoldNeedle::new(seg);
            let match_diacritics = branch.match_diacritics;
            let cands =
                expand_trigram_entries(base, &slots, &[], 4, range_start, range_end, |nb| {
                    bytes_contains_fold(nb, &seg_needle, match_diacritics)
                });
            let ids = cands
                .into_iter()
                .filter(|&id| !dir_only || base.entries()[id as usize].is_dir());
            return Some(combine_exact(merge_subtrees(base, ids, range_end)));
        }
    }
    exact_dir_ivs
}

fn intersect_intervals(a: &[(u32, u32)], b: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let mut out = Vec::with_capacity(a.len().min(b.len()));
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        let lo = a[i].0.max(b[j].0);
        let hi = a[i].1.min(b[j].1);
        if lo < hi {
            out.push((lo, hi));
        }
        if a[i].1 <= b[j].1 {
            i += 1;
        } else {
            j += 1;
        }
    }
    out
}

fn exact_anchored_prefix_intervals(
    base: &MmapIndex,
    pm: &NameMatcher,
    raw: &str,
    case_sensitive: bool,
    match_diacritics: bool,
    range_start: u32,
    range_end: u32,
) -> Option<Vec<(u32, u32)>> {
    let rest = raw.strip_prefix('/')?;
    if rest.is_empty() {
        return None;
    }
    let segs: Vec<&str> = rest.split('/').collect();
    let ancestors = &segs[..segs.len() - 1];
    if ancestors.iter().any(|s| s.is_empty()) {
        return None;
    }
    let leaf_prefix = segs[segs.len() - 1];
    let leaf_matcher = NameMatcher::Prefix {
        raw: leaf_prefix.to_string(),
        lower: leaf_prefix.as_bytes().to_ascii_lowercase(),
        case_sensitive,
    };
    let eq_seg = |nb: &[u8], seg: &str| -> bool {
        let sb = seg.as_bytes();
        let raw_eq = |t: &[u8]| {
            if case_sensitive {
                t == sb
            } else {
                t.eq_ignore_ascii_case(sb)
            }
        };
        let check = |t: &[u8]| {
            raw_eq(t)
                || (!match_diacritics
                    && !t.is_ascii()
                    && crate::query::with_folded_diacritics(t, raw_eq).unwrap_or(false))
        };
        if std::str::from_utf8(nb).is_ok() {
            check(nb)
        } else {
            check(String::from_utf8_lossy(nb).as_bytes())
        }
    };
    let leaf_ok = |nb: &[u8]| -> bool {
        if std::str::from_utf8(nb).is_ok() {
            leaf_matcher.matches_mode(nb, match_diacritics)
        } else {
            leaf_matcher.matches_mode(String::from_utf8_lossy(nb).as_bytes(), match_diacritics)
        }
    };

    let n = base.entries().len() as u32;
    let mut raw_ivs: Vec<(u32, u32)> = Vec::new();
    for (ri, r) in base.roots.iter().enumerate() {
        let r_start = r.entry_id;
        let r_end = base.roots.get(ri + 1).map_or(n, |nr| nr.entry_id);
        if r_end <= range_start || r_start >= range_end {
            continue;
        }
        let r_segs: Vec<&str> = if r.path == "/" {
            Vec::new()
        } else {
            r.path.trim_start_matches('/').split('/').collect()
        };
        if r_segs.len() > ancestors.len() {
            if pm.matches_mode(r.path.as_bytes(), match_diacritics) {
                let lo = r_start.max(range_start);
                let hi = r_end.min(range_end);
                if lo < hi {
                    raw_ivs.push((lo, hi));
                }
            }
            continue;
        }
        if !r_segs
            .iter()
            .zip(ancestors.iter())
            .all(|(rs, as_)| eq_seg(rs.as_bytes(), as_))
        {
            continue;
        }
        let mut curr = vec![r_start];
        for &anc in &ancestors[r_segs.len()..] {
            let mut next_dirs = Vec::new();
            for d in curr {
                let d_end = base.subtree_end_of(d).min(r_end);
                let mut id = d + 1;
                while id < d_end {
                    let is_dir = base.entries()[id as usize].is_dir();
                    let next_id = if is_dir {
                        base.subtree_end_of(id).max(id + 1).min(d_end)
                    } else {
                        id + 1
                    };
                    if is_dir && eq_seg(base.name_bytes(id), anc) {
                        next_dirs.push(id);
                    }
                    id = next_id;
                }
            }
            curr = next_dirs;
            if curr.is_empty() {
                break;
            }
        }
        for d in curr {
            let d_end = base.subtree_end_of(d).min(r_end);
            if leaf_prefix.is_empty() {
                let lo = (d + 1).max(range_start);
                let hi = d_end.min(range_end);
                if lo < hi {
                    raw_ivs.push((lo, hi));
                }
            } else {
                let mut id = d + 1;
                while id < d_end {
                    let is_dir = base.entries()[id as usize].is_dir();
                    let sub_end = if is_dir {
                        base.subtree_end_of(id).max(id + 1).min(d_end)
                    } else {
                        id + 1
                    };
                    if leaf_ok(base.name_bytes(id)) {
                        let lo = id.max(range_start);
                        let hi = sub_end.min(range_end);
                        if lo < hi {
                            raw_ivs.push((lo, hi));
                        }
                    }
                    id = sub_end;
                }
            }
        }
    }
    raw_ivs.sort_unstable_by_key(|&(lo, _)| lo);
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(raw_ivs.len());
    for (lo, hi) in raw_ivs {
        match merged.last_mut() {
            Some(last) if lo <= last.1 => last.1 = last.1.max(hi),
            _ => merged.push((lo, hi)),
        }
    }
    Some(merged)
}

/// Convert a selective `path_must` (`Substring`, `Wildcard` like `src/*.rs`, or `Regex` with required literals)
/// into merged DFS intervals.
pub(super) fn try_path_dir_intervals(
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
                    let cands = expand_trigram_entries(
                        base,
                        &slots,
                        &[],
                        4,
                        range_start,
                        range_end,
                        |nb| pm.matches_mode(nb, branch.match_diacritics),
                    );
                    return Some((merge_subtrees(base, cands, range_end), true));
                }

                if let Some(inside) = below_named_folders(
                    base,
                    pm,
                    branch,
                    scope_path.as_deref(),
                    range_start,
                    range_end,
                    may_read_all_dirs,
                ) {
                    return Some((inside, true));
                }

                if let Some(ivs) = narrow_literal_path_run(
                    base,
                    raw,
                    branch,
                    scope_path.as_deref(),
                    scope_dir_id,
                    range_start,
                    range_end,
                    may_read_all_dirs,
                ) {
                    return Some((ivs, false));
                }
            }
            NameMatcher::Wildcard {
                literal_runs: runs, ..
            }
            | NameMatcher::Regex {
                required_literals: runs,
                ..
            } => {
                let mut best_ivs: Option<Vec<(u32, u32)>> = None;
                let mut best_span = usize::MAX;
                let sk_names_exist = !unicode_sk_names(base, std::slice::from_ref(pm)).is_empty();
                for lit in runs {
                    // Some folder may spell this literal with a `ſ` or `K` and still match.
                    if sk_names_exist && lit.contains(['s', 'S', 'k', 'K']) {
                        continue;
                    }
                    if let Some(ivs) = narrow_literal_path_run(
                        base,
                        lit,
                        branch,
                        scope_path.as_deref(),
                        scope_dir_id,
                        range_start,
                        range_end,
                        may_read_all_dirs,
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
            NameMatcher::Prefix {
                raw,
                case_sensitive,
                ..
            } => {
                if let Some(ivs) = exact_anchored_prefix_intervals(
                    base,
                    pm,
                    raw,
                    *case_sensitive,
                    branch.match_diacritics,
                    range_start,
                    range_end,
                ) {
                    return Some((ivs, true));
                }
                if raw.len() >= 3
                    && let Some(ivs) = narrow_literal_path_run(
                        base,
                        raw,
                        branch,
                        scope_path.as_deref(),
                        scope_dir_id,
                        range_start,
                        range_end,
                        may_read_all_dirs,
                    )
                {
                    return Some((ivs, false));
                }
            }
            NameMatcher::Suffix { raw, .. } => {
                if raw.len() >= 3
                    && let Some(ivs) = narrow_literal_path_run(
                        base,
                        raw,
                        branch,
                        scope_path.as_deref(),
                        scope_dir_id,
                        range_start,
                        range_end,
                        may_read_all_dirs,
                    )
                {
                    return Some((ivs, false));
                }
            }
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
            eq_ci_fold(nb, db, match_diacritics).then_some(id)
        })
        .collect();
    Some(child_subtrees_of_dirs(base, found, range_end, false))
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
    may_read_all_dirs: bool,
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

    let trigram_found: Option<Vec<u32>> =
        if name.len() >= 3 && (branch.match_diacritics || name.is_ascii()) {
            let Some(slots) =
                collect_trigram_slots(base, crate::simd::extract_ranked_trigrams(name.as_bytes()))
            else {
                return Some(Vec::new());
            };
            (!slots.is_empty() && slots[0].doc_freq <= 100_000).then(|| {
                expand_trigram_entries(base, &slots, &[], 4, range_start, range_end, |nb| {
                    is_named(&mut Vec::with_capacity(nb.len() + 2), [b"/", nb, b"/"])
                })
            })
        } else {
            None
        };
    let (found, check_dir) = if let Some(ids) = trigram_found {
        (ids, true)
    } else if may_read_all_dirs {
        let dirs = base.dirs();
        let lo = dirs.partition_point(|d| d.entry_id < range_start);
        let hi = dirs.partition_point(|d| d.entry_id < range_end);
        let ids = dirs[lo..hi]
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
        (ids, false)
    } else {
        return None;
    };

    Some(child_subtrees_of_dirs(base, found, range_end, check_dir))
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

#[inline(always)]
pub(super) fn bit_is_set(words: &[u64], idx: u32) -> bool {
    // Ids come from the index file, so a corrupt one may be out of range.
    words
        .get((idx >> 6) as usize)
        .is_some_and(|w| ((w >> (idx & 63)) & 1) != 0)
}

/// Replace `chain` with folder `from` and every folder above it, innermost first, at any depth.
fn collect_ancestors(base: &MmapIndex, from: u32, chain: &mut Vec<u32>) {
    chain.clear();
    let n_entries = base.entry_count() as u32;
    let mut anc = from;
    while anc < n_entries {
        chain.push(anc);
        let next = base.parent_id_of(anc);
        // Parents precede their children: anything else is a corrupt index or the end (`u32::MAX`).
        if next >= anc {
            break;
        }
        anc = next;
    }
}

pub(super) struct PathTermWm<'a> {
    matcher: &'a NameMatcher,
    name_bits: Vec<u64>,
    root_self: Vec<u32>,
    root_below: Vec<u32>,
    non_slash: bool,
    below_only: bool,
}

#[derive(Default)]
pub(super) struct PathWatermarks<'a> {
    pub(super) pos: Vec<PathTermWm<'a>>,
    pub(super) neg: Vec<PathTermWm<'a>>,
    pub(super) covers_all_must: bool,
    pub(super) covers_all_must_not: bool,
}

fn build_name_id_bits_for_seg(
    base: &MmapIndex,
    seg: &str,
    case_sensitive: bool,
    match_diacritics: bool,
) -> Vec<u64> {
    let unc = base.unique_name_count() as usize;
    let words = unc.div_ceil(64);
    let mut bits = vec![0u64; words];
    if unc == 0 || seg.is_empty() {
        return bits;
    }
    let seg_m = crate::query::NameMatcher::Substring {
        needle: crate::simd::CaseFoldNeedle::new(seg),
        raw: seg.to_string(),
        case_sensitive,
        whole_word: false,
    };
    let matches_nb = |nb: &[u8]| -> bool {
        if std::str::from_utf8(nb).is_ok() {
            seg_m.matches_mode(nb, match_diacritics)
        } else {
            let lossy = String::from_utf8_lossy(nb);
            seg_m.matches_mode(lossy.as_bytes(), match_diacritics)
        }
    };

    if seg.len() >= 3 && (match_diacritics || seg.is_ascii()) {
        let Some(slots) =
            collect_trigram_slots(base, crate::simd::extract_ranked_trigrams(seg.as_bytes()))
        else {
            return bits;
        };
        let num_blocks = unc.div_ceil(NAME_BLOCK_SIZE) as u32;
        let max_seg_df = if slots.len() >= 2 {
            (num_blocks / 2).max(120_000)
        } else {
            120_000
        };
        if !slots.is_empty() && slots[0].doc_freq <= max_seg_df && num_blocks > 0 {
            let blocks = base.decode_and_intersect_trigrams(&slots, 6, 128, 0);
            if blocks.len() >= 256 {
                let matched_nids: Vec<u32> = blocks
                    .par_chunks(512)
                    .flat_map_iter(|chunk| {
                        let mut out = Vec::new();
                        for &b in chunk {
                            let n_start = (b as usize) << NAME_BLOCK_SHIFT;
                            let n_end = (n_start + NAME_BLOCK_SIZE).min(unc);
                            for nid in n_start..n_end {
                                if matches_nb(base.name_bytes_by_id(nid as u32)) {
                                    out.push(nid as u32);
                                }
                            }
                        }
                        out
                    })
                    .collect();
                for nid in matched_nids {
                    let n = nid as usize;
                    bits[n >> 6] |= 1u64 << (n & 63);
                }
            } else {
                for b in blocks {
                    let n_start = (b as usize) << NAME_BLOCK_SHIFT;
                    let n_end = (n_start + NAME_BLOCK_SIZE).min(unc);
                    for nid in n_start..n_end {
                        if matches_nb(base.name_bytes_by_id(nid as u32)) {
                            bits[nid >> 6] |= 1u64 << (nid & 63);
                        }
                    }
                }
            }
            return bits;
        }
    }

    let arena = base.name_arena();
    const WORDS_PER_TASK: usize = 1_024;
    bits.par_chunks_mut(WORDS_PER_TASK)
        .enumerate()
        .for_each(|(ci, chunk)| {
            for (wi, word) in chunk.iter_mut().enumerate() {
                let first = (ci * WORDS_PER_TASK + wi) * 64;
                let end = (first + 64).min(unc);
                if first >= end {
                    break;
                }
                let s0 = base.name_start_off(first);
                let s1 = base.name_end_off(end - 1);
                if let Some(span) = arena.get(s0..s1)
                    && !seg_m.matches_mode(span, match_diacritics)
                {
                    continue;
                }
                let mut sub = first;
                while sub < end {
                    let sub_end = (sub + 8).min(end);
                    let b0 = base.name_start_off(sub);
                    let b1 = base.name_end_off(sub_end - 1);
                    if let Some(sub_span) = arena.get(b0..b1)
                        && !seg_m.matches_mode(sub_span, match_diacritics)
                    {
                        sub = sub_end;
                        continue;
                    }
                    for nid in sub..sub_end {
                        if matches_nb(base.name_bytes_by_id(nid as u32)) {
                            *word |= 1u64 << (nid & 63);
                        }
                    }
                    sub = sub_end;
                }
            }
        });
    bits
}

impl<'a> PathTermWm<'a> {
    fn try_build(base: &MmapIndex, pm: &'a NameMatcher, match_diacritics: bool) -> Option<Self> {
        let NameMatcher::Substring {
            raw,
            case_sensitive,
            whole_word: false,
            ..
        } = pm
        else {
            return None;
        };
        if raw.is_empty() || raw == "/" || raw.contains("//") || raw.contains('\u{fffd}') {
            return None;
        }
        let non_slash = !raw.contains('/');
        let below_only = !non_slash && raw.ends_with('/');
        let core = raw.strip_suffix('/').unwrap_or(raw);
        let last_seg = if non_slash {
            raw.as_str()
        } else {
            core.rsplit('/').next()?
        };
        if last_seg.is_empty() {
            return None;
        }
        let mut root_self = Vec::new();
        let mut root_below = Vec::new();
        for r in &base.roots {
            if pm.matches_mode(r.path.as_bytes(), match_diacritics) {
                root_self.push(r.entry_id);
            }
            let mut rp = r.path.clone();
            if !rp.ends_with('/') {
                rp.push('/');
            }
            if pm.matches_mode(rp.as_bytes(), match_diacritics) {
                root_below.push(r.entry_id);
            }
        }
        let name_bits =
            build_name_id_bits_for_seg(base, last_seg, *case_sensitive, match_diacritics);
        Some(Self {
            matcher: pm,
            name_bits,
            root_self,
            root_below,
            non_slash,
            below_only,
        })
    }

    #[inline]
    fn is_root_entry(base: &MmapIndex, id: u32) -> bool {
        base.roots.iter().any(|r| r.entry_id == id)
    }

    #[inline]
    pub(super) fn dir_covers_descendants(
        &self,
        base: &MmapIndex,
        dir_id: u32,
        diac: bool,
        path_buf: &mut String,
    ) -> bool {
        if Self::is_root_entry(base, dir_id) {
            return self.root_below.contains(&dir_id);
        }
        let nid = base.entries()[dir_id as usize].name_id;
        if !bit_is_set(&self.name_bits, nid) {
            return false;
        }
        if self.non_slash {
            return true;
        }
        base.reconstruct_path(dir_id, path_buf);
        if self.below_only {
            path_buf.push('/');
        }
        self.matcher.matches_mode(path_buf.as_bytes(), diac)
    }

    #[inline]
    pub(super) fn entry_matches_uncovered(
        &self,
        base: &MmapIndex,
        id: u32,
        rec: &crate::format::EntryRec,
        diac: bool,
        path_buf: &mut String,
    ) -> (bool, bool) {
        if rec.is_dir() && Self::is_root_entry(base, id) {
            return (self.root_self.contains(&id), self.root_below.contains(&id));
        }
        if self.below_only {
            let desc = rec.is_dir() && self.dir_covers_descendants(base, id, diac, path_buf);
            return (false, desc);
        }
        if !bit_is_set(&self.name_bits, rec.name_id) {
            return (false, false);
        }
        let hit = if self.non_slash {
            true
        } else {
            base.reconstruct_path(id, path_buf);
            self.matcher.matches_mode(path_buf.as_bytes(), diac)
        };
        (hit, hit && rec.is_dir())
    }
}

impl<'a> PathWatermarks<'a> {
    pub(super) fn build(base: &MmapIndex, branch: &'a QueryBranch, flags: VerifyFlags) -> Self {
        let build_vec = |matchers: &'a [NameMatcher], skip: bool| -> (Vec<PathTermWm<'a>>, bool) {
            if skip || matchers.is_empty() {
                return (Vec::new(), true);
            }
            let mut out = Vec::with_capacity(matchers.len());
            let mut all_ok = true;
            for pm in matchers {
                match PathTermWm::try_build(base, pm, branch.match_diacritics) {
                    Some(w) => out.push(w),
                    None => all_ok = false,
                }
            }
            (out, all_ok)
        };
        let ((pos, all_must), (neg, all_must_not)) = if !flags.skip_path_must
            && !flags.skip_path_must_not
            && !branch.path_must.is_empty()
            && !branch.path_must_not.is_empty()
        {
            rayon::join(
                || build_vec(&branch.path_must, false),
                || build_vec(&branch.path_must_not, false),
            )
        } else {
            (
                build_vec(&branch.path_must, flags.skip_path_must),
                build_vec(&branch.path_must_not, flags.skip_path_must_not),
            )
        };
        Self {
            pos,
            neg,
            covers_all_must: all_must,
            covers_all_must_not: all_must_not,
        }
    }

    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.pos.is_empty() && self.neg.is_empty()
    }

    pub(super) fn seed_for_chunk(
        &self,
        base: &MmapIndex,
        mut start_id: u32,
        hi: u32,
        diac: bool,
        path_buf: &mut String,
    ) -> (u32, Vec<u32>) {
        let mut pos_until = vec![0u32; self.pos.len()];
        let mut chain = Vec::new();
        while start_id < hi {
            collect_ancestors(base, base.parent_id_of(start_id), &mut chain);
            let mut jumped = false;
            for &a in chain.iter().rev() {
                let sub_end = base.subtree_end_of(a).min(hi);
                for nw in &self.neg {
                    if nw.dir_covers_descendants(base, a, diac, path_buf) && sub_end > start_id {
                        start_id = sub_end;
                        jumped = true;
                        break;
                    }
                }
                if jumped {
                    pos_until.fill(0);
                    break;
                }
                for (pi, pw) in self.pos.iter().enumerate() {
                    if pw.dir_covers_descendants(base, a, diac, path_buf) {
                        pos_until[pi] = pos_until[pi].max(sub_end);
                    }
                }
            }
            if !jumped {
                break;
            }
        }
        (start_id, pos_until)
    }

    pub(super) fn check_neg_sparse(
        &self,
        base: &MmapIndex,
        id: u32,
        diac: bool,
        last_ok_parent: &mut u32,
        chain: &mut Vec<u32>,
        path_buf: &mut String,
    ) -> Option<u32> {
        if self.neg.is_empty() {
            return None;
        }
        let parent = base.parent_id_of(id);
        if parent != u32::MAX && parent != *last_ok_parent {
            collect_ancestors(base, parent, chain);
            for &a in chain.iter().rev() {
                for nw in &self.neg {
                    if nw.dir_covers_descendants(base, a, diac, path_buf) {
                        return Some(base.subtree_end_of(a).max(id + 1));
                    }
                }
            }
            *last_ok_parent = parent;
        }
        let rec = &base.entries()[id as usize];
        for nw in &self.neg {
            let (self_hit, desc_hit) = nw.entry_matches_uncovered(base, id, rec, diac, path_buf);
            if self_hit {
                return Some(if desc_hit {
                    base.subtree_end_of(id).max(id + 1)
                } else {
                    id + 1
                });
            }
        }
        None
    }
}
