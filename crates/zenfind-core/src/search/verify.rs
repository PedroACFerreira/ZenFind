//! Entry verification, extension bitset filter, and parent-cached enclosing skip checks.

use std::borrow::Cow;
use std::ffi::OsStr;
use std::path::Path;

use crate::index::{DeltaOverlay, LiveEntry, MmapIndex, is_indexable_ext};
use crate::query::{KindFilter, NameMatcher, NegatedRange, QueryBranch};
use crate::simd::eq_ascii_casefold;

use super::is_ignored_dir_name;

/// Indexed path bytes as the OS wants them: exact on Unix, where a name need not be UTF-8.
#[cfg(unix)]
pub(crate) fn os_str(bytes: &[u8]) -> Cow<'_, OsStr> {
    Cow::Borrowed(std::os::unix::ffi::OsStrExt::from_bytes(bytes))
}

#[cfg(not(unix))]
pub(crate) fn os_str(bytes: &[u8]) -> Cow<'_, OsStr> {
    match String::from_utf8_lossy(bytes) {
        Cow::Borrowed(s) => Cow::Borrowed(OsStr::new(s)),
        Cow::Owned(s) => Cow::Owned(s.into()),
    }
}

#[derive(Clone, Copy)]
pub(crate) struct VerifyFlags {
    pub include_hidden: bool,
    pub skip_ignored: bool,
    pub scope_dir_id: u32,
    pub skip_path_must: bool,
    pub skip_path_must_not: bool,
    /// Names were already tested against `name_must` AND `name_must_not`.
    pub skip_name_must: bool,
    /// All `child_must` / `child_must_not` filters were already proven by inverse child lookup.
    pub skip_child_must: bool,
    /// Base deletion was already verified by caller (`DeletionCursor`).
    pub skip_deletion_check: bool,
}

impl VerifyFlags {
    /// Everything counts, hidden or not, and nothing has been checked yet.
    pub fn unrestricted() -> Self {
        Self {
            include_hidden: true,
            skip_ignored: false,
            scope_dir_id: u32::MAX,
            skip_path_must: false,
            skip_path_must_not: false,
            skip_name_must: false,
            skip_child_must: false,
            skip_deletion_check: false,
        }
    }
}

pub(crate) struct ExtFilter<'a> {
    pub inc_ids: Vec<u16>,
    pub inc_bits: [u64; 128],
    pub inc_fallback: Vec<&'a str>,
    pub exc_bits: [u64; 128],
    pub exc_fallback: Vec<&'a str>,
    pub has_exc: bool,
    pub suffix_ext_hint: Option<u16>,
    /// Some name has an accented spelling of the hinted extension and thus no extension id, so entries
    /// without one still need the name check.
    pub suffix_ext_allow_zero: bool,
    pub excluded_ranges: Vec<(u32, u32)>,
    pub excluded_parent_ids: Vec<u32>,
    pub kind_sub_extfs: Vec<Option<ExtFilter<'a>>>,
}

#[inline(always)]
fn set_ext_bit(bits: &mut [u64; 128], id: u16) -> bool {
    let idx = id as usize;
    if idx < 8192 {
        bits[idx >> 6] |= 1u64 << (idx & 63);
        true
    } else {
        false
    }
}

#[inline(always)]
pub(crate) fn kind_matches(kind: KindFilter, is_dir: bool) -> bool {
    match kind {
        KindFilter::Any => true,
        KindFilter::FilesOnly => !is_dir,
        KindFilter::DirsOnly => is_dir,
    }
}

impl<'a> ExtFilter<'a> {
    pub fn build_with_flags(
        base: &MmapIndex,
        branch: &'a QueryBranch,
        include_hidden: bool,
    ) -> Option<Self> {
        let mut extf = Self {
            inc_ids: Vec::new(),
            inc_bits: [0u64; 128],
            inc_fallback: Vec::new(),
            exc_bits: [0u64; 128],
            exc_fallback: Vec::new(),
            has_exc: false,
            suffix_ext_hint: None,
            suffix_ext_allow_zero: false,
            excluded_ranges: Vec::new(),
            excluded_parent_ids: Vec::new(),
            kind_sub_extfs: branch
                .kind_branch_must_not
                .iter()
                .map(|sub| Self::build_with_flags(base, sub, true))
                .collect(),
        };
        let saturated = base.ext_names.len() >= crate::format::ENTRY_EXT_MAX as usize;
        for ext in &branch.exts_include {
            if let Some(id) = base.lookup_ext_id(ext) {
                extf.inc_ids.push(id);
                set_ext_bit(&mut extf.inc_bits, id);
            } else if saturated || !is_indexable_ext(ext.as_bytes()) {
                extf.inc_fallback.push(ext.as_str());
            }
        }
        if !branch.exts_include.is_empty()
            && extf.inc_ids.is_empty()
            && extf.inc_fallback.is_empty()
        {
            return None;
        }
        if !saturated
            && extf.inc_ids.is_empty()
            && !extf.inc_fallback.is_empty()
            && extf.suffix_ext_hint.is_none()
        {
            // Multi-dot `ext:tar.gz` -> hint final `.gz` `ext_id` for O(1) non-hidden rejection!
            let mut tail_ext: Option<&str> = None;
            let mut all_same_tail = true;
            for &fb in &extf.inc_fallback {
                if let Some(dot) = fb.rfind('.')
                    && is_indexable_ext(&fb.as_bytes()[dot + 1..])
                {
                    let t = &fb[dot + 1..];
                    if tail_ext.is_some_and(|prev| prev != t) {
                        all_same_tail = false;
                        break;
                    }
                    tail_ext = Some(t);
                } else {
                    all_same_tail = false;
                    break;
                }
            }
            if all_same_tail
                && let Some(t) = tail_ext
                && let Some(id) = base.lookup_ext_id(t)
            {
                let diac_safe = branch.match_diacritics || !base.has_folded_ascii_ext(t);
                extf.suffix_ext_hint = Some(id);
                extf.suffix_ext_allow_zero = !diac_safe;
            }
        }
        // Extract an O(1) `EntryRec::ext_id` hint from `Suffix(".<alnum 1..=16>")` (`glob:"*.py"`, `-name "*.py"`)
        // OR from a trailing `.<alnum 1..=16>` suffix on a `path_must` wildcard (`src/*.rs`, `glob:src/**/*.rs`):
        // non-hidden regular files cannot end in `.<ext>` unless `rec.ext_id() == id` — or, with accents
        // folded, unless their extension has an accent (`naïve.rš`) and so no id at all.
        if !saturated && extf.inc_ids.is_empty() && extf.inc_fallback.is_empty() {
            let mut ext_cand: Option<String> = None;
            for m in &branch.name_must {
                if let crate::query::NameMatcher::Suffix { lower, .. } = m
                    && let Some(ext_b) = lower.strip_prefix(b".")
                    && is_indexable_ext(ext_b)
                    && let Ok(ext_s) = std::str::from_utf8(ext_b)
                {
                    ext_cand = Some(ext_s.to_string());
                    break;
                }
            }
            if ext_cand.is_none() {
                for pm in &branch.path_must {
                    if let crate::query::NameMatcher::Wildcard { raw, .. } = pm
                        && let Some(suf) = extract_wildcard_trailing_basename_suffix(raw)
                        && let Some(dot_pos) = suf.rfind('.')
                        && is_indexable_ext(&suf.as_bytes()[dot_pos + 1..])
                    {
                        ext_cand = Some(suf[dot_pos + 1..].to_ascii_lowercase());
                        break;
                    }
                }
            }
            if let Some(ref ext_s) = ext_cand {
                let diac_safe = branch.match_diacritics || !base.has_folded_ascii_ext(ext_s);
                let ids_decide = diac_safe
                    && branch.kind == KindFilter::FilesOnly
                    && !include_hidden
                    && branch.hidden_filter != Some(true);
                if let Some(id) = base.lookup_ext_id(ext_s) {
                    extf.suffix_ext_hint = Some(id);
                    extf.suffix_ext_allow_zero = !diac_safe;
                    if ids_decide {
                        extf.inc_ids.push(id);
                        set_ext_bit(&mut extf.inc_bits, id);
                    }
                } else if ids_decide {
                    return None;
                }
            }
        }
        let n = base.entry_count() as u32;
        for d in &branch.in_dir_not {
            let inside = base.resolve_scope_ranges(d);
            extf.excluded_ranges
                .extend(inside.iter().map(|&(_, lo, hi)| (lo, hi)));
        }
        for d in &branch.skip_dirs {
            if let Some(did) = base.resolve_dir_id(d) {
                extf.excluded_ranges
                    .push((did, base.subtree_end_of(did).min(n)));
            }
            for r in &base.roots {
                let below = r.path.strip_prefix(d.trim_end_matches('/'));
                if below.is_some_and(|s| s.starts_with('/')) && r.entry_id < n {
                    extf.excluded_ranges
                        .push((r.entry_id, base.subtree_end_of(r.entry_id).min(n)));
                }
            }
        }
        if extf.excluded_ranges.len() > 1 {
            extf.excluded_ranges.sort_unstable_by_key(|r| r.0);
            let mut merged: Vec<(u32, u32)> = Vec::with_capacity(extf.excluded_ranges.len());
            for (lo, hi) in extf.excluded_ranges.drain(..) {
                if let Some(last) = merged.last_mut()
                    && lo <= last.1
                {
                    last.1 = last.1.max(hi);
                } else {
                    merged.push((lo, hi));
                }
            }
            extf.excluded_ranges = merged;
        }
        for p in &branch.parent_dir_not {
            if let Some(did) = base.resolve_dir_id(p) {
                extf.excluded_parent_ids.push(did);
            }
        }
        for ext in &branch.exts_exclude {
            if let Some(id) = base.lookup_ext_id(ext) {
                if set_ext_bit(&mut extf.exc_bits, id) {
                    extf.has_exc = true;
                }
            } else if saturated || !is_indexable_ext(ext.as_bytes()) {
                extf.exc_fallback.push(ext.as_str());
            }
        }
        Some(extf)
    }

    #[inline(always)]
    pub fn has_inc(&self, id: u16) -> bool {
        let idx = id as usize;
        idx < 8192 && ((self.inc_bits[idx >> 6] >> (idx & 63)) & 1) != 0
    }

    #[inline(always)]
    pub fn has_exc(&self, id: u16) -> bool {
        let idx = id as usize;
        self.has_exc && idx < 8192 && ((self.exc_bits[idx >> 6] >> (idx & 63)) & 1) != 0
    }

    #[inline(always)]
    pub fn excluded_end(&self, id: u32) -> Option<u32> {
        if self.excluded_ranges.is_empty() {
            return None;
        }
        let idx = self.excluded_ranges.partition_point(|&(lo, _)| lo <= id);
        (idx > 0 && id < self.excluded_ranges[idx - 1].1).then(|| self.excluded_ranges[idx - 1].1)
    }
}

/// If `id` (or any ancestor strictly below `stop_id`) is an ignored or hidden directory,
/// return the highest matching ancestor's `subtree_end` so DFS scans skip the entire subtree in O(1).
#[inline]
pub(crate) fn enclosing_skip_end(
    base: &MmapIndex,
    mut id: u32,
    stop_id: u32,
    skip_ignored: bool,
    skip_hidden: bool,
) -> Option<u32> {
    if !skip_ignored && !skip_hidden {
        return None;
    }
    let entries = base.entries();
    let n = entries.len() as u32;
    let ignored_ids = if skip_ignored {
        base.ignored_dir_name_ids()
    } else {
        &[]
    };
    let mut best_end: Option<u32> = None;
    loop {
        if id == stop_id || id >= n {
            return best_end;
        }
        let rec = &entries[id as usize];
        let matched = (skip_hidden && rec.is_hidden())
            || (skip_ignored && rec.is_dir() && ignored_ids.contains(&rec.name_id));
        if matched {
            let end = base.subtree_end_of(id).min(n);
            best_end = Some(best_end.map_or(end, |b| b.max(end)));
        }
        let pid = base.parent_id_of(id);
        if pid == u32::MAX || pid >= id || pid == stop_id {
            return best_end;
        }
        id = pid;
    }
}

/// 1-entry parent cache avoiding repeated ancestor walks for sibling postings in the same folder.
pub(crate) struct ParentSkipCache {
    last_parent: u32,
    last_end: Option<u32>,
}

impl ParentSkipCache {
    #[inline]
    pub fn new() -> Self {
        Self {
            last_parent: u32::MAX - 1,
            last_end: None,
        }
    }

    #[inline]
    pub fn check(
        &mut self,
        base: &MmapIndex,
        id: u32,
        stop_id: u32,
        skip_ignored: bool,
        skip_hidden: bool,
    ) -> Option<u32> {
        let entries = base.entries();
        let rec = &entries[id as usize];
        if (skip_hidden && rec.is_hidden())
            || (skip_ignored && rec.is_dir() && base.is_ignored_dir_name_id(rec.name_id))
        {
            return Some(base.subtree_end_of(id));
        }
        let pid = base.parent_id_of(id);
        if pid == u32::MAX || pid == stop_id {
            return None;
        }
        if pid != self.last_parent {
            self.last_parent = pid;
            self.last_end = enclosing_skip_end(base, pid, stop_id, skip_ignored, skip_hidden);
        }
        self.last_end
    }
}

#[inline]
fn rel_after_scope<'a>(path: &'a str, scope: Option<&str>) -> &'a str {
    match scope {
        Some(sc) => path.strip_prefix(sc.trim_end_matches('/')).unwrap_or(path),
        None => path,
    }
}

#[inline]
pub fn path_has_ignored_component(path: &str, scope: Option<&str>) -> bool {
    rel_after_scope(path, scope)
        .split('/')
        .any(|seg| is_ignored_dir_name(seg.as_bytes()))
}

#[inline]
pub fn path_has_hidden_component(path: &str, scope: Option<&str>) -> bool {
    rel_after_scope(path, scope)
        .split('/')
        .any(|seg| seg.starts_with('.') && seg.len() > 1)
}

#[inline]
pub(crate) fn ext_matches_one(nb: &[u8], ext: &str) -> bool {
    if ext.as_bytes().contains(&b'.') {
        // Multi-dot extension (`ext:tar.gz`): match `.tar.gz` suffix with non-empty stem before `.`.
        nb.len() > ext.len() + 1
            && nb[nb.len() - ext.len() - 1] == b'.'
            && eq_ascii_casefold(&nb[nb.len() - ext.len()..], ext.as_bytes())
    } else {
        nb.iter()
            .rposition(|&b| b == b'.')
            .filter(|&dot| dot > 0 && dot + 1 < nb.len())
            .is_some_and(|dot| eq_ascii_casefold(&nb[dot + 1..], ext.as_bytes()))
    }
}

#[inline]
pub(crate) fn ext_matches_fallback(nb: &[u8], list: &[&str]) -> bool {
    list.iter().any(|&fb| ext_matches_one(nb, fb))
}

#[inline]
pub(crate) fn matchers_pass(
    bytes: &[u8],
    must: &[crate::query::NameMatcher],
    must_not: &[crate::query::NameMatcher],
    diac: bool,
) -> bool {
    must.iter().all(|m| m.matches_mode(bytes, diac))
        && !must_not.iter().any(|m| m.matches_mode(bytes, diac))
}

#[inline]
fn check_regular_filter(
    want_regular: Option<bool>,
    is_dir: bool,
    is_symlink: bool,
    size_nonzero: bool,
    stat_is_file: impl FnOnce() -> bool,
) -> bool {
    want_regular.is_none_or(|want| {
        let is_regular = if is_dir || is_symlink {
            false
        } else if size_nonzero {
            true
        } else {
            stat_is_file()
        };
        is_regular == want
    })
}

#[inline]
pub(crate) fn verify_entry(
    base: &MmapIndex,
    id: u32,
    branch: &QueryBranch,
    delta: &DeltaOverlay,
    flags: VerifyFlags,
    extf: &ExtFilter<'_>,
    path_buf: &mut String,
) -> bool {
    if extf.excluded_end(id).is_some() {
        return false;
    }
    if !flags.skip_deletion_check && delta.has_deletions() && delta.is_base_deleted(id) {
        return false;
    }
    let rec = &base.entries()[id as usize];
    let skip_hidden = match branch.hidden_filter {
        Some(want_hidden) => {
            if rec.is_hidden() != want_hidden {
                return false;
            }
            false
        }
        None => !flags.include_hidden,
    };
    if (flags.skip_ignored || skip_hidden)
        && enclosing_skip_end(
            base,
            id,
            flags.scope_dir_id,
            flags.skip_ignored,
            skip_hidden,
        )
        .is_some()
    {
        return false;
    }
    if let Some(want_sym) = branch.symlink_filter
        && rec.is_symlink() != want_sym
    {
        return false;
    }
    if let Some(want_root) = branch.root_filter
        && (base.parent_id_of(id) == u32::MAX) != want_root
    {
        return false;
    }
    if !branch.parent_dir_not.is_empty() {
        let pid = base.parent_id_of(id);
        if pid != u32::MAX {
            if extf.excluded_parent_ids.contains(&pid) {
                return false;
            }
        } else {
            base.reconstruct_path(id, path_buf);
            let parent_s = match path_buf.rfind('/') {
                Some(0) => "/",
                Some(pos) => &path_buf[..pos],
                None => "",
            };
            if branch.parent_dir_not.iter().any(|p| p == parent_s) {
                return false;
            }
        }
    }
    if !kind_matches(branch.kind, rec.is_dir())
        || branch.depth_range.is_some_and(|r| !r.matches(rec.depth))
        || branch
            .len_range
            .is_some_and(|r| !r.matches(base.name_len_of(id)))
    {
        return false;
    }
    if let Some(want_empty) = branch.empty_filter {
        let is_empty = if rec.is_dir() {
            if !delta.has_deletions() && delta.alive_count == 0 {
                base.subtree_end_of(id) == id + 1 && !base.dir_has_live_nested_root(delta, id)
            } else if delta.alive_count > 0 && delta.live_nonempty(base).contains(&id) {
                false
            } else {
                base_dir_has_no_surviving_children(base, delta, id)
            }
        } else {
            base.size_u32_of(id) == 0
        };
        if is_empty != want_empty {
            return false;
        }
    }

    if !branch.exts_include.is_empty()
        && (rec.is_dir()
            || (!extf.has_inc(rec.ext_id())
                && (extf.inc_fallback.is_empty()
                    || !ext_matches_fallback(base.name_bytes(id), &extf.inc_fallback))))
    {
        return false;
    }
    if extf.has_exc(rec.ext_id())
        || (!extf.exc_fallback.is_empty()
            && !rec.is_dir()
            && ext_matches_fallback(base.name_bytes(id), &extf.exc_fallback))
    {
        return false;
    }

    if let Some(ref sr) = branch.size_range
        && (rec.is_dir() || !sr.matches(base.size_of(id)))
    {
        return false;
    }
    if let Some(ref mr) = branch.mtime_range
        && !mr.matches(base.mtime_of(id))
    {
        return false;
    }

    if !check_negated_and_child_ranges(
        branch,
        rec.is_dir(),
        rec.depth,
        || base.name_len_of(id),
        || base.size_of(id),
        || base.mtime_of(id),
        || base_dir_child_counts_live(base, delta, id, path_buf),
    ) {
        return false;
    }
    if !flags.skip_child_must
        && (!branch.child_must.is_empty() || !branch.child_must_not.is_empty())
    {
        if !rec.is_dir() {
            return false;
        }
        let dir_path = if delta.alive_count > 0 && delta.live_nonempty(base).contains(&id) {
            base.reconstruct_path(id, path_buf);
            path_buf.as_str()
        } else {
            ""
        };
        if !check_child_matchers(base, delta, Some(id), dir_path, branch, None) {
            return false;
        }
    }

    if let Some(hid) = extf.suffix_ext_hint
        && !rec.is_dir()
        && rec.ext_id() != hid
        && !(extf.suffix_ext_allow_zero && rec.ext_id() == 0)
        && !rec.is_hidden()
    {
        return false;
    }

    if !flags.skip_name_must
        && !(branch.name_must.is_empty() && branch.name_must_not.is_empty())
        && !matchers_pass(
            base.name_bytes(id),
            &branch.name_must,
            &branch.name_must_not,
            branch.match_diacritics,
        )
    {
        return false;
    }

    for x in &branch.kind_must_not {
        if !kind_matches(x.kind, rec.is_dir()) {
            continue;
        }
        let text = if x.on_path {
            base.reconstruct_path(id, path_buf);
            path_buf.as_bytes()
        } else {
            base.name_bytes(id)
        };
        if x.matcher.matches_mode(text, branch.match_diacritics) {
            return false;
        }
    }
    for (sub, sub_extf) in branch.kind_branch_must_not.iter().zip(&extf.kind_sub_extfs) {
        if !kind_matches(sub.kind, rec.is_dir()) {
            continue;
        }
        let Some(se) = sub_extf else {
            continue;
        };
        if sub.in_dir.is_some() || sub.parent_dir.is_some() {
            base.reconstruct_path(id, path_buf);
            if let Some(ref sc) = sub.in_dir
                && !crate::paths::str_is_strictly_under(path_buf, sc)
            {
                continue;
            }
            if let Some(ref pd) = sub.parent_dir {
                let p = path_buf
                    .rsplit_once('/')
                    .map_or("/", |(dir, _)| if dir.is_empty() { "/" } else { dir });
                if p != pd {
                    continue;
                }
            }
        }
        let mut sub_flags = VerifyFlags::unrestricted();
        sub_flags.skip_deletion_check = true;
        if verify_entry(base, id, sub, delta, sub_flags, se, path_buf) {
            return false;
        }
    }

    let need_path_must = !flags.skip_path_must && !branch.path_must.is_empty();
    let need_path_must_not = !flags.skip_path_must_not && !branch.path_must_not.is_empty();
    if need_path_must || need_path_must_not {
        base.reconstruct_path(id, path_buf);
        let must = if need_path_must {
            branch.path_must.as_slice()
        } else {
            &[]
        };
        let must_not = if need_path_must_not {
            branch.path_must_not.as_slice()
        } else {
            &[]
        };
        if !matchers_pass(path_buf.as_bytes(), must, must_not, branch.match_diacritics) {
            return false;
        }
    }

    check_regular_filter(
        branch.regular_filter,
        rec.is_dir(),
        rec.is_symlink(),
        base.size_u32_of(id) > 0,
        || {
            let mut raw_buf = Vec::new();
            base.reconstruct_path_bytes(id, &mut raw_buf);
            std::fs::symlink_metadata(Path::new(&os_str(&raw_buf))).is_ok_and(|m| m.is_file())
        },
    )
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn check_negated_and_child_ranges(
    branch: &QueryBranch,
    is_dir: bool,
    depth: u8,
    name_len_fn: impl FnOnce() -> usize,
    size_fn: impl Fn() -> u64,
    mtime_fn: impl Fn() -> i64,
    mut child_counts_fn: impl FnMut() -> (u32, u32),
) -> bool {
    let mut cached_counts: Option<(u32, u32)> = None;
    let mut name_len_opt: Option<usize> = None;
    let mut name_len_once = Some(name_len_fn);

    for nr in &branch.negated_ranges {
        let hit = match *nr {
            NegatedRange::Size(r) => is_dir || r.matches(size_fn()),
            NegatedRange::Mtime(r) => r.matches(mtime_fn()),
            NegatedRange::Len(r) => {
                r.matches(*name_len_opt.get_or_insert_with(|| (name_len_once.take().unwrap())()))
            }
            NegatedRange::Depth(r) => r.matches(depth),
            NegatedRange::ChildCount(r)
            | NegatedRange::ChildFileCount(r)
            | NegatedRange::ChildFolderCount(r) => {
                if !is_dir {
                    return false;
                }
                let (fc, dc) = *cached_counts.get_or_insert_with(&mut child_counts_fn);
                let v = match *nr {
                    NegatedRange::ChildCount(_) => fc + dc,
                    NegatedRange::ChildFileCount(_) => fc,
                    _ => dc,
                };
                r.matches(v)
            }
        };
        if hit {
            return false;
        }
    }

    if branch.child_count_range.is_some()
        || branch.child_file_count_range.is_some()
        || branch.child_folder_count_range.is_some()
    {
        if !is_dir {
            return false;
        }
        let (fc, dc) = *cached_counts.get_or_insert_with(&mut child_counts_fn);
        if branch
            .child_count_range
            .is_some_and(|r| !r.matches(fc + dc))
            || branch
                .child_file_count_range
                .is_some_and(|r| !r.matches(fc))
            || branch
                .child_folder_count_range
                .is_some_and(|r| !r.matches(dc))
        {
            return false;
        }
    }
    true
}

/// Extract a pure literal trailing basename suffix (no `/`, `*`, `?`, `[`, `]`, `{`, `}`, `\`) from a wildcard pattern.
#[inline]
pub(crate) fn extract_wildcard_trailing_basename_suffix(raw: &str) -> Option<&str> {
    let bytes = raw.as_bytes();
    let mut i = bytes.len();
    while i > 0 {
        let b = bytes[i - 1];
        if matches!(b, b'/' | b'*' | b'?' | b'[' | b']' | b'{' | b'}' | b'\\') {
            break;
        }
        i -= 1;
    }
    if i > 0 && bytes[i - 1] == b'\\' {
        return None;
    }
    let suf = &raw[i..];
    (!suf.is_empty()).then_some(suf)
}

#[inline]
fn str_is_self_or_under(path: &str, dir: &str) -> bool {
    path == dir
        || path
            .strip_prefix(dir.trim_end_matches('/'))
            .is_some_and(|r| r.starts_with('/'))
}

/// Sorted base parent folders for each `child:` / `!child:` matcher of a `QueryBranch` (`None` when no
/// trigram narrows it), looked up once and shared by the live rows and the base planner.
pub(crate) struct BranchLivePrep {
    pub child_must_sets: Vec<Option<Vec<u32>>>,
    pub child_must_not_sets: Vec<Option<Vec<u32>>>,
}

#[inline]
fn check_child_matchers(
    base: &MmapIndex,
    delta: &DeltaOverlay,
    base_dir_id: Option<u32>,
    dir_path: &str,
    branch: &QueryBranch,
    prep: Option<&BranchLivePrep>,
) -> bool {
    let has_idx = |cm: &NameMatcher, cached_base: Option<&Vec<u32>>| {
        if let Some(set) = cached_base {
            if delta.alive_count > 0 && !dir_path.is_empty() {
                for child in delta.live_children(dir_path) {
                    if cm.matches_mode(child.name().as_bytes(), branch.match_diacritics) {
                        return true;
                    }
                }
            }
            return base_dir_id.is_some_and(|bid| {
                !delta.is_subtree_deleted(bid) && set.binary_search(&bid).is_ok()
            });
        }
        merged_dir_has_child(
            base,
            delta,
            base_dir_id,
            dir_path,
            cm,
            branch.match_diacritics,
        )
    };
    for (idx, cm) in branch.child_must.iter().enumerate() {
        let cached = prep
            .and_then(|p| p.child_must_sets.get(idx))
            .and_then(Option::as_ref);
        if !has_idx(cm, cached) {
            return false;
        }
    }
    for (idx, cm) in branch.child_must_not.iter().enumerate() {
        let cached = prep
            .and_then(|p| p.child_must_not_sets.get(idx))
            .and_then(Option::as_ref);
        if has_idx(cm, cached) {
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn matches_live_prepared(
    base: &MmapIndex,
    delta: &DeltaOverlay,
    le: &LiveEntry,
    branch: &QueryBranch,
    prep: Option<&BranchLivePrep>,
    scope_norm: Option<&str>,
    parent_norm: Option<&str>,
    include_hidden: bool,
    skip_ignored: bool,
) -> bool {
    if branch.unsatisfiable {
        return false;
    }
    // Check `parent:` and `in:` FIRST so 40,000+ unrelated background live updates reject in ~3 ns!
    if let Some(target) = parent_norm
        && le.parent_path() != target
    {
        return false;
    }
    if let Some(norm) = scope_norm
        && (norm.is_empty() || !crate::paths::str_is_strictly_under(&le.full_path, norm))
    {
        return false;
    }
    let live_ext_eq = |ext: &str| -> bool {
        if ext.as_bytes().contains(&b'.') {
            ext_matches_one(le.name().as_bytes(), ext)
        } else {
            le.ext_eq(ext)
        }
    };
    if !kind_matches(branch.kind, le.is_dir)
        || (!branch.exts_include.is_empty()
            && (le.is_dir || !branch.exts_include.iter().any(|e| live_ext_eq(e))))
        || (!branch.exts_exclude.is_empty()
            && !le.is_dir
            && branch.exts_exclude.iter().any(|e| live_ext_eq(e)))
        || branch.hidden_filter.is_some_and(|w| le.is_hidden != w)
        || branch.symlink_filter.is_some_and(|w| le.is_symlink != w)
        || branch.depth_range.is_some_and(|r| !r.matches(le.depth))
        || branch
            .len_range
            .is_some_and(|r| !r.matches(le.name().len()))
        || branch
            .size_range
            .is_some_and(|r| le.is_dir || !r.matches(le.size))
        || branch.mtime_range.is_some_and(|r| !r.matches(le.mtime_sec))
    {
        return false;
    }
    if !matchers_pass(
        le.name().as_bytes(),
        &branch.name_must,
        &branch.name_must_not,
        branch.match_diacritics,
    ) || !matchers_pass(
        le.full_path.as_bytes(),
        &branch.path_must,
        &branch.path_must_not,
        branch.match_diacritics,
    ) {
        return false;
    }
    if branch.kind_must_not.iter().any(|x| {
        let text = if x.on_path {
            le.full_path.as_ref()
        } else {
            le.name()
        };
        kind_matches(x.kind, le.is_dir)
            && x.matcher
                .matches_mode(text.as_bytes(), branch.match_diacritics)
    }) || branch.kind_branch_must_not.iter().any(|sub| {
        kind_matches(sub.kind, le.is_dir)
            && matches_live_prepared(
                base,
                delta,
                le,
                sub,
                None,
                sub.in_dir.as_deref(),
                sub.parent_dir.as_deref(),
                true,
                false,
            )
    }) {
        return false;
    }
    // Like base entries: folders above the indexed root or the scope never hide what is inside.
    let above = if include_hidden && !skip_ignored {
        None
    } else {
        let fp = le.full_path.as_ref();
        base.roots
            .iter()
            .map(|r| r.path.as_str())
            .chain(scope_norm)
            .chain(parent_norm)
            .filter(|&r| r == "/" || str_is_self_or_under(fp, r))
            .max_by_key(|r| r.len())
    };
    if !include_hidden
        && branch.hidden_filter.is_none()
        && (le.is_hidden || path_has_hidden_component(&le.full_path, above))
    {
        return false;
    }
    if skip_ignored {
        let check_path = if le.is_dir {
            le.full_path.as_ref()
        } else {
            le.parent_path()
        };
        if path_has_ignored_component(check_path, above) {
            return false;
        }
    }
    if let Some(want_root) = branch.root_filter {
        let is_root = base.roots.iter().any(|r| r.path == le.full_path.as_ref());
        if is_root != want_root {
            return false;
        }
    }
    let path = le.full_path.as_ref();
    if (branch.in_dir_not.iter()).any(|d| crate::paths::str_is_strictly_under(path, d))
        || (branch.skip_dirs.iter()).any(|d| str_is_self_or_under(path, d))
    {
        return false;
    }
    if !branch.parent_dir_not.is_empty()
        && branch.parent_dir_not.iter().any(|p| p == le.parent_path())
    {
        return false;
    }
    if let Some(want_empty) = branch.empty_filter {
        let is_empty = if le.is_dir {
            delta.live_children(&le.full_path).next().is_none()
                && le
                    .base_dir_id()
                    .is_none_or(|bid| base_dir_has_no_surviving_children(base, delta, bid))
        } else {
            le.size == 0
        };
        if is_empty != want_empty {
            return false;
        }
    }
    if (!branch.child_must.is_empty() || !branch.child_must_not.is_empty())
        && (!le.is_dir
            || !check_child_matchers(base, delta, le.base_dir_id(), &le.full_path, branch, prep))
    {
        return false;
    }
    if !check_negated_and_child_ranges(
        branch,
        le.is_dir,
        le.depth,
        || le.name().len(),
        || le.size,
        || le.mtime_sec,
        || merged_dir_child_counts(base, delta, le.base_dir_id(), &le.full_path),
    ) {
        return false;
    }
    check_regular_filter(
        branch.regular_filter,
        le.is_dir,
        le.is_symlink,
        le.size > 0,
        || std::fs::symlink_metadata(le.full_path.as_ref()).is_ok_and(|m| m.is_file()),
    )
}

#[inline]
fn base_dir_has_no_surviving_children(base: &MmapIndex, delta: &DeltaOverlay, id: u32) -> bool {
    let entries = base.entries();
    let n = entries.len() as u32;
    if (id as usize) >= entries.len() || delta.is_subtree_deleted(id) {
        return true;
    }
    let end = base.subtree_end_of(id).min(n);
    // `id + 1` is always a direct child of `id` in DFS preorder; checking it first avoids binary
    // searching `deleted_singles` / `deleted_ranges` on the 99.99% of folders whose first child is alive!
    let mut child = id + 1;
    while child < end {
        if !delta.is_base_deleted(child) {
            return false;
        }
        let next = base.subtree_end_of(child).min(n);
        if next <= child {
            break;
        }
        child = next;
    }
    !base.dir_has_live_nested_root(delta, id)
}

#[inline]
fn base_dir_child_counts_live(
    base: &MmapIndex,
    delta: &DeltaOverlay,
    id: u32,
    path_buf: &mut String,
) -> (u32, u32) {
    let has_live_kids = delta.alive_count > 0 && delta.live_nonempty(base).contains(&id);
    if !has_live_kids {
        let end = base.subtree_end_of(id);
        if !delta.has_deletions_in_range(id.saturating_add(1), end)
            && !(delta.has_deletions()
                && base
                    .nested_roots()
                    .iter()
                    .any(|&(pid, r)| pid == id && delta.is_base_deleted(r)))
        {
            return base.direct_child_counts(id);
        }
        return merged_dir_child_counts(base, delta, Some(id), "");
    }
    base.reconstruct_path(id, path_buf);
    merged_dir_child_counts(base, delta, Some(id), path_buf.as_str())
}

/// Names of the separately mounted roots directly inside base folder `bid` that are still there and that
/// no live child of `dir_path` stands for already.
fn nested_root_names<'a>(
    base: &'a MmapIndex,
    delta: &'a DeltaOverlay,
    bid: u32,
    dir_path: &'a str,
) -> impl Iterator<Item = &'a [u8]> {
    base.nested_roots()
        .iter()
        .filter(move |&&(pid, root_id)| pid == bid && !delta.is_base_deleted(root_id))
        .map(move |&(_, root_id)| base.root_leaf_name(root_id))
        .filter(move |&leaf| {
            delta.alive_count == 0
                || dir_path.is_empty()
                || !delta
                    .live_children(dir_path)
                    .any(|le| le.name().as_bytes() == leaf)
        })
}

/// Visit every non-deleted direct child `(name_bytes, is_dir)` of a directory across base + live delta,
/// short-circuiting early if `visit` returns `true`.
fn walk_merged_direct_children(
    base: &MmapIndex,
    delta: &DeltaOverlay,
    base_dir_id: Option<u32>,
    dir_path: &str,
    mut visit: impl FnMut(&[u8], bool) -> bool,
) -> bool {
    if delta.alive_count > 0 && !dir_path.is_empty() {
        for le in delta.live_children(dir_path) {
            if visit(le.name().as_bytes(), le.is_dir) {
                return true;
            }
        }
    }
    if let Some(bid) = base_dir_id {
        let entries = base.entries();
        let n = entries.len() as u32;
        if (bid as usize) < entries.len() && !delta.is_subtree_deleted(bid) {
            let end = base.subtree_end_of(bid).min(n);
            let mut del_cur = delta.cursor_for_range(bid.saturating_add(1), end);
            let has_del = del_cur.has_any();
            let mut child = bid + 1;
            while child < end {
                let rec = &entries[child as usize];
                if !(has_del && del_cur.is_deleted_asc(child))
                    && visit(base.name_bytes(child), rec.is_dir())
                {
                    return true;
                }
                let next = base.subtree_end_of(child).min(n);
                if next <= child {
                    break;
                }
                child = next;
            }
            if nested_root_names(base, delta, bid, dir_path).any(|leaf| visit(leaf, true)) {
                return true;
            }
        }
    }
    false
}

/// Exact direct `(file_count, folder_count)` for a directory combining base index + live delta.
fn merged_dir_child_counts(
    base: &MmapIndex,
    delta: &DeltaOverlay,
    base_dir_id: Option<u32>,
    dir_path: &str,
) -> (u32, u32) {
    if let Some(bid) = base_dir_id {
        let n = base.entries().len() as u32;
        if bid < n && !delta.is_subtree_deleted(bid) {
            let end = base.subtree_end_of(bid).min(n);
            if !delta.has_deletions_in_range(bid.saturating_add(1), end) {
                let (mut files, mut dirs) = base.direct_child_counts(bid);
                // That counts every nested root, including removed ones and ones with a live entry.
                let all = base.nested_roots().iter().filter(|r| r.0 == bid).count();
                dirs -= (all - nested_root_names(base, delta, bid, dir_path).count()) as u32;
                if delta.alive_count > 0 && !dir_path.is_empty() {
                    for le in delta.live_children(dir_path) {
                        if le.is_dir {
                            dirs += 1;
                        } else {
                            files += 1;
                        }
                    }
                }
                return (files, dirs);
            }
        }
    }
    let mut files = 0u32;
    let mut dirs = 0u32;
    walk_merged_direct_children(base, delta, base_dir_id, dir_path, |_, is_dir| {
        if is_dir {
            dirs += 1;
        } else {
            files += 1;
        }
        false
    });
    (files, dirs)
}

/// Exact `child:<pattern>` test combining non-deleted base children + live delta children.
fn merged_dir_has_child(
    base: &MmapIndex,
    delta: &DeltaOverlay,
    base_dir_id: Option<u32>,
    dir_path: &str,
    cm: &crate::query::NameMatcher,
    match_diacritics: bool,
) -> bool {
    if delta.alive_count > 0 && !dir_path.is_empty() {
        for le in delta.live_children(dir_path) {
            if cm.matches_mode(le.name().as_bytes(), match_diacritics) {
                return true;
            }
        }
    }
    if let Some(bid) = base_dir_id {
        let entries = base.entries();
        let n = entries.len() as u32;
        if (bid as usize) < entries.len() && !delta.is_subtree_deleted(bid) {
            if nested_root_names(base, delta, bid, dir_path)
                .any(|leaf| cm.matches_mode(leaf, match_diacritics))
            {
                return true;
            }
            let end = base.subtree_end_of(bid).min(n);
            // For huge base folders (e.g. 760k-file browser caches), use trigram postings scoped to
            // `[bid + 1, end)` instead of walking hundreds of thousands of non-matching children!
            let tris = cm.trigrams();
            if end.saturating_sub(bid) > 512 && !tris.is_empty() {
                let unc = base.unique_name_count() as usize;
                let num_blocks = unc.div_ceil(crate::format::NAME_BLOCK_SIZE) as u32;
                let extra_sk = if cm.regex_literals_miss_unicode_sk() {
                    base.unicode_sk_name_ids()
                } else {
                    &[]
                };
                let mut slots = Vec::new();
                let mut missing = false;
                for &t in &tris {
                    match base.lookup_trigram(t) {
                        None => {
                            missing = true;
                            break;
                        }
                        Some(s) if (s.key_and_flags & crate::format::TRIGRAM_FLAG_ELIDED) == 0 => {
                            slots.push(s);
                        }
                        Some(_) => {}
                    }
                }
                if missing && extra_sk.is_empty() {
                    return false;
                }
                let use_trigrams = (missing && !extra_sk.is_empty())
                    || (!slots.is_empty() && num_blocks > 0 && {
                        slots.sort_unstable_by_key(|s| s.doc_freq);
                        (slots[0].doc_freq as usize) * 64 + extra_sk.len() < (end - bid) as usize
                    });
                if use_trigrams {
                    let blocks = if missing {
                        Vec::new()
                    } else {
                        base.decode_and_intersect_trigrams(&slots, 5, 32, 0)
                    };
                    let mut ids = Vec::new();
                    let mut check_nid = |nid: u32| -> bool {
                        if cm.matches_mode(base.name_bytes_by_id(nid), match_diacritics) {
                            ids.clear();
                            base.expand_name_id_range(nid, bid + 1, end, &mut ids);
                            for &cid in &ids {
                                if base.parent_id_of(cid) == bid && !delta.is_base_deleted(cid) {
                                    return true;
                                }
                            }
                        }
                        false
                    };
                    for &b in &blocks {
                        let n_lo = (b as usize) << crate::format::NAME_BLOCK_SHIFT;
                        let n_hi = (n_lo + crate::format::NAME_BLOCK_SIZE).min(unc);
                        for nid in n_lo..n_hi {
                            if check_nid(nid as u32) {
                                return true;
                            }
                        }
                    }
                    for &nid in extra_sk {
                        if blocks
                            .binary_search(&(nid >> crate::format::NAME_BLOCK_SHIFT))
                            .is_err()
                            && check_nid(nid)
                        {
                            return true;
                        }
                    }
                    return false;
                }
            }
            let mut del_cur = delta.cursor_for_range(bid.saturating_add(1), end);
            let has_del = del_cur.has_any();
            let mut child = bid + 1;
            while child < end {
                if !(has_del && del_cur.is_deleted_asc(child))
                    && cm.matches_mode(base.name_bytes(child), match_diacritics)
                {
                    return true;
                }
                let next = base.subtree_end_of(child).min(n);
                if next <= child {
                    break;
                }
                child = next;
            }
        }
    }
    false
}
