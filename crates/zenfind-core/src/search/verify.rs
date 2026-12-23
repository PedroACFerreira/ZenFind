//! Entry verification, extension bitset filter, and parent-cached enclosing skip checks.

use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::index::{DeltaOverlay, LiveEntry, MmapIndex};
use crate::query::{KindFilter, NegatedRange, QueryBranch};
use crate::simd::eq_ascii_casefold;

#[derive(Clone, Copy)]
pub(crate) struct VerifyFlags {
    pub include_hidden: bool,
    pub skip_ignored: bool,
    pub scope_dir_id: u32,
    pub skip_path_must: bool,
    /// Names were already tested against `name_must` AND `name_must_not`.
    pub skip_name_must: bool,
}

pub(crate) struct ExtFilter<'a> {
    pub inc_ids: Vec<u16>,
    pub inc_bits: [u64; 128],
    pub inc_fallback: Vec<&'a str>,
    pub exc_bits: [u64; 128],
    pub exc_fallback: Vec<&'a str>,
    pub has_exc: bool,
    pub suffix_ext_hint: Option<u16>,
    pub excluded_ranges: Vec<(u32, u32)>,
    pub excluded_parent_ids: Vec<u32>,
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
            excluded_ranges: Vec::new(),
            excluded_parent_ids: Vec::new(),
        };
        let saturated = base.ext_names.len() >= crate::format::ENTRY_EXT_MAX as usize;
        for ext in &branch.exts_include {
            if let Some(id) = base.lookup_ext_id(ext) {
                extf.inc_ids.push(id);
                let idx = id as usize;
                if idx < 8192 {
                    extf.inc_bits[idx >> 6] |= 1u64 << (idx & 63);
                }
            } else {
                let indexable = !ext.is_empty()
                    && ext.len() <= 16
                    && ext.bytes().all(|b| b.is_ascii_alphanumeric());
                if saturated || !indexable {
                    extf.inc_fallback.push(ext.as_str());
                }
            }
        }
        if !branch.exts_include.is_empty()
            && extf.inc_ids.is_empty()
            && extf.inc_fallback.is_empty()
        {
            return None;
        }
        // Extract an O(1) `EntryRec::ext_id` hint from `Suffix(".<alnum 1..=16>")` (`glob:"*.py"`, `-name "*.py"`)
        // OR from a trailing `.<alnum 1..=16>` suffix on a `path_must` wildcard (`src/*.rs`, `glob:src/**/*.rs`):
        // non-hidden regular files cannot end in `.<ext>` unless `rec.ext_id() == id`!
        if !saturated && extf.inc_ids.is_empty() && extf.inc_fallback.is_empty() {
            let mut ext_cand: Option<String> = None;
            for m in &branch.name_must {
                if let crate::query::NameMatcher::Suffix { lower, .. } = m
                    && let Some(ext_b) = lower.strip_prefix(b".")
                    && !ext_b.is_empty()
                    && ext_b.len() <= 16
                    && ext_b.iter().all(|b| b.is_ascii_alphanumeric())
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
                    {
                        let ext_part = &suf[dot_pos + 1..];
                        if !ext_part.is_empty()
                            && ext_part.len() <= 16
                            && ext_part.bytes().all(|b| b.is_ascii_alphanumeric())
                        {
                            ext_cand = Some(ext_part.to_ascii_lowercase());
                            break;
                        }
                    }
                }
            }
            if let Some(ref ext_s) = ext_cand {
                if let Some(id) = base.lookup_ext_id(ext_s) {
                    extf.suffix_ext_hint = Some(id);
                    if branch.kind == KindFilter::FilesOnly && !include_hidden {
                        extf.inc_ids.push(id);
                        let idx = id as usize;
                        if idx < 8192 {
                            extf.inc_bits[idx >> 6] |= 1u64 << (idx & 63);
                        }
                    }
                } else if branch.kind == KindFilter::FilesOnly && !include_hidden {
                    return None;
                }
            }
        }
        let n = base.entry_count() as u32;
        for d in &branch.in_dir_not {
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
                let idx = id as usize;
                if idx < 8192 {
                    extf.exc_bits[idx >> 6] |= 1u64 << (idx & 63);
                    extf.has_exc = true;
                }
            } else {
                let indexable = !ext.is_empty()
                    && ext.len() <= 16
                    && ext.bytes().all(|b| b.is_ascii_alphanumeric());
                if saturated || !indexable {
                    extf.exc_fallback.push(ext.as_str());
                }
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

/// Heavy dependency / build / VCS directories skipped by default in `zfd` / `zf tree` / `zf find`.
macro_rules! ignored_dirs {
    ($($name:literal)*) => {
        pub const IGNORED_DIR_NAMES: &[&[u8]] = &[$($name),*];

        #[inline]
        pub fn is_ignored_dir_name(name: &[u8]) -> bool {
            matches!(name, $($name)|*)
        }
    };
}
ignored_dirs! {
    b".git" b"node_modules" b"target" b".venv" b"venv" b"__pycache__" b".next" b".nuxt"
    b".svelte-kit" b".turbo" b".cache" b".pytest_cache" b".mypy_cache" b".ruff_cache" b".tox"
    b".gradle" b".idea" b".cargo" b".terraform" b"Pods"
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
    let mut best_end: Option<u32> = None;
    loop {
        if id == stop_id || id >= n {
            return best_end;
        }
        let rec = &entries[id as usize];
        let matched = (skip_hidden && rec.is_hidden())
            || (skip_ignored && rec.is_dir() && is_ignored_dir_name(base.name_bytes(id)));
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
            || (skip_ignored && rec.is_dir() && is_ignored_dir_name(base.name_bytes(id)))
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
pub fn path_has_ignored_component(path: &str, scope: Option<&str>) -> bool {
    let rel = match scope {
        Some(sc) => path.strip_prefix(sc.trim_end_matches('/')).unwrap_or(path),
        None => path,
    };
    rel.split('/')
        .any(|seg| is_ignored_dir_name(seg.as_bytes()))
}

#[inline]
pub fn path_has_hidden_component(path: &str, scope: Option<&str>) -> bool {
    let rel = match scope {
        Some(sc) => path.strip_prefix(sc.trim_end_matches('/')).unwrap_or(path),
        None => path,
    };
    rel.split('/')
        .any(|seg| seg.starts_with('.') && seg.len() > 1)
}

#[inline]
fn ext_matches_fallback(nb: &[u8], list: &[&str]) -> bool {
    nb.iter()
        .rposition(|&b| b == b'.')
        .filter(|&dot| dot > 0 && dot + 1 < nb.len())
        .is_some_and(|dot| {
            list.iter()
                .any(|fb| eq_ascii_casefold(&nb[dot + 1..], fb.as_bytes()))
        })
}

#[inline]
fn matchers_pass(
    bytes: &[u8],
    must: &[crate::query::NameMatcher],
    must_not: &[crate::query::NameMatcher],
    diac: bool,
) -> bool {
    must.iter().all(|m| m.matches_mode(bytes, diac))
        && !must_not.iter().any(|m| m.matches_mode(bytes, diac))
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
    if delta.has_deletions() && delta.is_base_deleted(id) {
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
    match branch.kind {
        KindFilter::Any => {}
        KindFilter::FilesOnly if rec.is_dir() => return false,
        KindFilter::DirsOnly if !rec.is_dir() => return false,
        _ => {}
    }

    if let Some(ref dr) = branch.depth_range
        && !dr.matches(rec.depth)
    {
        return false;
    }
    if let Some(ref lr) = branch.len_range
        && !lr.matches(base.name_len_of(id))
    {
        return false;
    }
    if let Some(want_empty) = branch.empty_filter {
        let is_empty = if rec.is_dir() {
            if !delta.has_deletions() && delta.alive_count == 0 {
                base.subtree_end_of(id) == id + 1
            } else {
                base.reconstruct_path(id, path_buf);
                let (fc, dc) = merged_dir_child_counts(base, delta, Some(id), path_buf);
                fc == 0 && dc == 0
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
    if !branch.child_must.is_empty() || !branch.child_must_not.is_empty() {
        if !rec.is_dir() {
            return false;
        }
        let dir_path = if delta.alive_count > 0 {
            base.reconstruct_path(id, path_buf);
            path_buf.as_str()
        } else {
            ""
        };
        if !check_child_matchers(base, delta, Some(id), dir_path, branch) {
            return false;
        }
    }

    if let Some(hid) = extf.suffix_ext_hint
        && !rec.is_dir()
        && rec.ext_id() != hid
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

    let need_path_must = !flags.skip_path_must && !branch.path_must.is_empty();
    if need_path_must || !branch.path_must_not.is_empty() {
        base.reconstruct_path(id, path_buf);
        let must = if need_path_must {
            branch.path_must.as_slice()
        } else {
            &[]
        };
        if !matchers_pass(
            path_buf.as_bytes(),
            must,
            &branch.path_must_not,
            branch.match_diacritics,
        ) {
            return false;
        }
    }

    if let Some(want_regular) = branch.regular_filter {
        let is_regular = if rec.is_dir() || rec.is_symlink() {
            false
        } else if base.size_u32_of(id) > 0 {
            true
        } else {
            let mut raw_buf = Vec::new();
            base.reconstruct_path_bytes(id, &mut raw_buf);
            let p = Path::new(std::ffi::OsStr::from_bytes(&raw_buf));
            std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file())
        };
        if is_regular != want_regular {
            return false;
        }
    }

    true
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

/// Extract a pure literal trailing basename suffix (no `/`, `*`, `?`, `[`, `]`, `\`) from a wildcard pattern.
#[inline]
pub(crate) fn extract_wildcard_trailing_basename_suffix(raw: &str) -> Option<&str> {
    let bytes = raw.as_bytes();
    let mut i = bytes.len();
    while i > 0 {
        let b = bytes[i - 1];
        if matches!(b, b'/' | b'*' | b'?' | b'[' | b']' | b'\\') {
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
fn check_child_matchers(
    base: &MmapIndex,
    delta: &DeltaOverlay,
    base_dir_id: Option<u32>,
    dir_path: &str,
    branch: &QueryBranch,
) -> bool {
    if !branch.child_must.iter().all(|cm| {
        merged_dir_has_child(
            base,
            delta,
            base_dir_id,
            dir_path,
            cm,
            branch.match_diacritics,
        )
    }) {
        return false;
    }
    !branch.child_must_not.iter().any(|cm| {
        merged_dir_has_child(
            base,
            delta,
            base_dir_id,
            dir_path,
            cm,
            branch.match_diacritics,
        )
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn matches_live(
    base: &MmapIndex,
    delta: &DeltaOverlay,
    le: &LiveEntry,
    branch: &QueryBranch,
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
    if let Some(norm) = scope_norm {
        if norm.is_empty() {
            return false;
        }
        if norm != "/" {
            let trimmed = norm.trim_end_matches('/');
            if !le
                .full_path
                .strip_prefix(trimmed)
                .is_some_and(|rest| rest.starts_with('/'))
            {
                return false;
            }
        }
    }
    match branch.kind {
        KindFilter::Any => {}
        KindFilter::FilesOnly if le.is_dir => return false,
        KindFilter::DirsOnly if !le.is_dir => return false,
        _ => {}
    }
    if !branch.exts_include.is_empty()
        && (le.is_dir || !branch.exts_include.iter().any(|e| le.ext_eq(e)))
    {
        return false;
    }
    if !branch.exts_exclude.is_empty() && branch.exts_exclude.iter().any(|e| le.ext_eq(e)) {
        return false;
    }
    // Like base entries: folders above the indexed root or the scope never hide what is inside.
    let above = if include_hidden && !skip_ignored {
        None
    } else {
        let roots = base.roots.iter().map(|r| r.path.as_str());
        roots
            .chain(scope_norm)
            .chain(parent_norm)
            .filter(|r| Path::new(le.full_path.as_ref()).starts_with(r))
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
    if let Some(want_hidden) = branch.hidden_filter
        && le.is_hidden != want_hidden
    {
        return false;
    }
    if let Some(want_sym) = branch.symlink_filter
        && le.is_symlink != want_sym
    {
        return false;
    }
    if let Some(want_root) = branch.root_filter {
        let is_root = base.roots.iter().any(|r| r.path == le.full_path.as_ref());
        if is_root != want_root {
            return false;
        }
    }
    if !branch.in_dir_not.is_empty()
        && branch.in_dir_not.iter().any(|d| {
            le.full_path.as_ref() == d
                || le
                    .full_path
                    .strip_prefix(d.trim_end_matches('/'))
                    .is_some_and(|r| r.starts_with('/'))
        })
    {
        return false;
    }
    if !branch.parent_dir_not.is_empty()
        && branch.parent_dir_not.iter().any(|p| p == le.parent_path())
    {
        return false;
    }
    if let Some(ref dr) = branch.depth_range
        && !dr.matches(le.depth)
    {
        return false;
    }
    if let Some(ref lr) = branch.len_range
        && !lr.matches(le.name().len())
    {
        return false;
    }
    if let Some(want_empty) = branch.empty_filter {
        let is_empty = if le.is_dir {
            let (fc, dc) = merged_dir_child_counts(base, delta, le.base_dir_id(), &le.full_path);
            fc == 0 && dc == 0
        } else {
            le.size == 0
        };
        if is_empty != want_empty {
            return false;
        }
    }
    if let Some(ref sr) = branch.size_range
        && (le.is_dir || !sr.matches(le.size))
    {
        return false;
    }
    if let Some(ref mr) = branch.mtime_range
        && !mr.matches(le.mtime_sec)
    {
        return false;
    }
    if (!branch.child_must.is_empty() || !branch.child_must_not.is_empty())
        && (!le.is_dir
            || !check_child_matchers(base, delta, le.base_dir_id(), &le.full_path, branch))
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
    matchers_pass(
        le.name().as_bytes(),
        &branch.name_must,
        &branch.name_must_not,
        branch.match_diacritics,
    ) && matchers_pass(
        le.full_path.as_bytes(),
        &branch.path_must,
        &branch.path_must_not,
        branch.match_diacritics,
    ) && branch.regular_filter.is_none_or(|want_regular| {
        let is_regular = if le.is_dir || le.is_symlink {
            false
        } else if le.size > 0 {
            true
        } else {
            std::fs::symlink_metadata(le.full_path.as_ref()).is_ok_and(|m| m.is_file())
        };
        is_regular == want_regular
    })
}

#[inline]
fn base_dir_child_counts_live(
    base: &MmapIndex,
    delta: &DeltaOverlay,
    id: u32,
    path_buf: &mut String,
) -> (u32, u32) {
    if !delta.has_deletions() && delta.alive_count == 0 {
        return base.direct_child_counts(id);
    }
    let dir_path = if delta.alive_count > 0 {
        base.reconstruct_path(id, path_buf);
        path_buf.as_str()
    } else {
        ""
    };
    merged_dir_child_counts(base, delta, Some(id), dir_path)
}

/// Exact direct `(file_count, folder_count)` for a directory combining base index + live delta.
fn merged_dir_child_counts(
    base: &MmapIndex,
    delta: &DeltaOverlay,
    base_dir_id: Option<u32>,
    dir_path: &str,
) -> (u32, u32) {
    let mut files = 0u32;
    let mut dirs = 0u32;
    if let Some(bid) = base_dir_id {
        let entries = base.entries();
        let n = entries.len() as u32;
        if (bid as usize) < entries.len() && !delta.is_subtree_deleted(bid) {
            let end = base.subtree_end_of(bid).min(n);
            let mut child = bid + 1;
            while child < end {
                let rec = &entries[child as usize];
                if !delta.is_base_deleted(child) {
                    if rec.is_dir() {
                        dirs += 1;
                    } else {
                        files += 1;
                    }
                }
                let next = base.subtree_end_of(child).min(n);
                if next <= child {
                    break;
                }
                child = next;
            }
        }
    }
    if delta.alive_count > 0 && !dir_path.is_empty() {
        for le in delta.live_children(dir_path) {
            if le.is_dir {
                dirs += 1;
            } else {
                files += 1;
            }
        }
    }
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
    if let Some(bid) = base_dir_id {
        let entries = base.entries();
        let n = entries.len() as u32;
        if (bid as usize) < entries.len() && !delta.is_subtree_deleted(bid) {
            let end = base.subtree_end_of(bid).min(n);
            let mut child = bid + 1;
            while child < end {
                if !delta.is_base_deleted(child)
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
    if delta.alive_count > 0 && !dir_path.is_empty() {
        for le in delta.live_children(dir_path) {
            if cm.matches_mode(le.name().as_bytes(), match_diacritics) {
                return true;
            }
        }
    }
    false
}
