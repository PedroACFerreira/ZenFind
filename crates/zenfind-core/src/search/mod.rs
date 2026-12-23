//! Lean, sub-millisecond query executor over `MmapIndex` (`ZFNIDX03`) + `DeltaOverlay`.

mod plan;
mod rank;
mod verify;

use std::time::Instant;

use rayon::prelude::*;

use crate::index::{DeltaOverlay, LiveIndex, MmapIndex};
use crate::query::{DupeMode, KindFilter, ParsedQuery, QueryBranch, SortBy};
use crate::search::plan::eval_branch_base;
use crate::search::rank::{
    cand_is_live, cand_live_idx, cand_make_live, cmp_cand, filter_dupes_by_mtime,
    filter_dupes_by_name, filter_dupes_by_size, first_highlight_any, sort_cands,
};
use crate::search::verify::{VerifyFlags, matches_live};

pub use crate::search::rank::cmp_bytes_ci;
pub(crate) use crate::search::verify::enclosing_skip_end;
pub use crate::search::verify::{
    IGNORED_DIR_NAMES, is_ignored_dir_name, path_has_hidden_component, path_has_ignored_component,
};
pub use crate::stats::{
    DirStats, ExtStat, FileStat, SubdirStat, compute_dir_stats, compute_live_dir_stats,
};
pub use crate::tree::{render_cached_tree, render_live_tree};

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SearchHit {
    pub path: String,
    pub parent: String,
    pub name: String,
    pub size: u64,
    pub mtime_sec: i64,
    pub is_dir: bool,
    pub is_symlink: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_start: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_end: Option<u32>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SearchResponse {
    pub total_matches: u64,
    pub elapsed_us: u64,
    pub indexed_total: u64,
    pub hits: Vec<SearchHit>,
}

/// Lean path-only response for JSON/local callers.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct PathsResponse {
    pub total_matches: u64,
    pub elapsed_us: u64,
    pub indexed_total: u64,
    pub paths: Vec<String>,
}

/// Zero-allocation contiguous NUL-delimited path buffer for binary IPC (`0x01`/`0x02` frames) and CLI streaming.
#[derive(Clone, Debug)]
pub struct RawPathsBuf {
    pub total_matches: u64,
    pub elapsed_us: u64,
    pub indexed_total: u64,
    pub count: usize,
    pub data: Vec<u8>,
}

impl RawPathsBuf {
    /// Lossless raw OS-byte iterator (never drops non-UTF-8 paths!).
    pub fn iter_bytes(&self) -> impl Iterator<Item = &[u8]> {
        self.data.split(|&b| b == 0).take(self.count)
    }

    /// Lossy/UTF-8 string iterator for JSON and GUI consumers.
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.iter_bytes()
            .filter_map(|s| std::str::from_utf8(s).ok())
    }
}

#[derive(Clone, Debug)]
pub struct SearchOptions {
    pub sort: SortBy,
    pub limit: usize,
    pub offset: usize,
    pub include_hidden: bool,
    pub skip_ignored: bool,
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            sort: SortBy::Relevance,
            limit: 100,
            offset: 0,
            include_hidden: true,
            skip_ignored: false,
        }
    }
}

pub(crate) fn empty_delta() -> &'static DeltaOverlay {
    static EMPTY: std::sync::OnceLock<DeltaOverlay> = std::sync::OnceLock::new();
    EMPTY.get_or_init(DeltaOverlay::default)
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

/// Stream NUL-delimited path chunks into `emit_chunk` using a bounded ~1 MiB scratch buffer
/// (keeps daemon RAM flat even on unbounded queries returning millions of paths!).
pub fn execute_live_paths_streaming<W, H, C>(
    writer: &mut W,
    live: &LiveIndex,
    query: &ParsedQuery,
    opts: &SearchOptions,
    dir_trailing_slash: bool,
    mut on_header: H,
    mut emit_chunk: C,
) -> std::io::Result<()>
where
    H: FnMut(&mut W, u64, u64, u64, usize) -> std::io::Result<()>,
    C: FnMut(&mut W, &[u8]) -> std::io::Result<()>,
{
    let t0 = Instant::now();
    let (base, delta) = live.snapshot_state();
    let sel = select_candidates(&base, &delta, query, opts);
    let elapsed_us = t0.elapsed().as_micros() as u64;
    let slice = if sel.take_end == 0 {
        &[][..]
    } else {
        &sel.cands[opts.offset..sel.take_end]
    };
    on_header(
        writer,
        sel.exact_total,
        elapsed_us,
        sel.total_indexed,
        slice.len(),
    )?;
    if slice.is_empty() {
        return Ok(());
    }

    let live_added = &delta.added;
    let mut pcache = PathCache::new();
    let init_cap = slice
        .len()
        .min(16_384)
        .saturating_mul(64)
        .clamp(256, 1024 * 1024);
    let mut chunk_buf = Vec::with_capacity(init_cap);

    let entries = base.entries();
    for &cref in slice {
        let (bytes, is_dir): (&[u8], bool) = if !cand_is_live(cref) {
            (
                pcache.resolve_bytes(&base, cref),
                dir_trailing_slash && entries[cref as usize].is_dir(),
            )
        } else {
            let live_entry = &live_added[cand_live_idx(cref)];
            (
                live_entry.full_path.as_bytes(),
                dir_trailing_slash && live_entry.is_dir,
            )
        };
        let add_slash = is_dir && bytes != b"/";
        if !chunk_buf.is_empty()
            && chunk_buf.len() + bytes.len() + usize::from(add_slash) + 1 > 1024 * 1024
        {
            emit_chunk(writer, &chunk_buf)?;
            chunk_buf.clear();
        }
        chunk_buf.extend_from_slice(bytes);
        if add_slash {
            chunk_buf.push(b'/');
        }
        chunk_buf.push(0);
    }
    if !chunk_buf.is_empty() {
        emit_chunk(writer, &chunk_buf)?;
    }

    Ok(())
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
            && b.exts_exclude.is_empty()
            && b.in_dir == first.in_dir
            && b.in_dir_not == first.in_dir_not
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

struct SelectedCands {
    exact_total: u64,
    total_indexed: u64,
    cands: Vec<u32>,
    take_end: usize,
}

fn select_candidates(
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
        DupeMode::Name if opts.sort == SortBy::Relevance => SortBy::NameAsc,
        DupeMode::Size if opts.sort == SortBy::Relevance => SortBy::SizeDesc,
        DupeMode::Modified if opts.sort == SortBy::Relevance => SortBy::ModifiedDesc,
        _ => opts.sort,
    };
    let flags = VerifyFlags {
        include_hidden: opts.include_hidden,
        skip_ignored: opts.skip_ignored,
        scope_dir_id: u32::MAX,
        skip_path_must: false,
        skip_name_must: false,
    };

    let (base_total, mut cands): (u64, Vec<u32>) = if query.branches.len() == 1 {
        let cap = if need_all {
            usize::MAX
        } else {
            opts.offset.saturating_add(opts.limit)
        };
        eval_branch_base(base, primary, delta, flags, effective_sort, cap)
    } else if let Some(merged) = try_merge_ext_or_branches(&query.branches) {
        let cap = if need_all {
            usize::MAX
        } else {
            opts.offset.saturating_add(opts.limit)
        };
        eval_branch_base(base, &merged, delta, flags, effective_sort, cap)
    } else {
        let mut union = Vec::new();
        for branch in &query.branches {
            let (_, ids) = eval_branch_base(base, branch, delta, flags, effective_sort, usize::MAX);
            union.extend(ids);
        }
        if union.len() >= 16_384 {
            union.par_sort_unstable();
        } else {
            union.sort_unstable();
        }
        union.dedup();
        (union.len() as u64, union)
    };

    let mut live_count = 0u64;
    if !live_added.is_empty() && delta.alive_count > 0 {
        let pre_scopes: Vec<(Option<String>, Option<String>)> = query
            .branches
            .iter()
            .map(|b| {
                let sc = b
                    .in_dir
                    .as_deref()
                    .map(|p| MmapIndex::normalize_dir_path(p).unwrap_or_default());
                let pd = b
                    .parent_dir
                    .as_deref()
                    .map(|p| MmapIndex::normalize_dir_path(p).unwrap_or_default());
                (sc, pd)
            })
            .collect();

        let matches_idx = |idx: usize| -> bool {
            let le = &live_added[idx];
            le.alive
                && query.branches.iter().zip(&pre_scopes).any(|(b, (sc, pd))| {
                    matches_live(
                        base,
                        delta,
                        le,
                        b,
                        sc.as_deref(),
                        pd.as_deref(),
                        opts.include_hidden,
                        opts.skip_ignored,
                    )
                })
        };

        if pre_scopes.len() == 1
            && let Some(ref pd) = pre_scopes[0].1
        {
            // O(1) parent-dir hash lookup in `DeltaOverlay::kids`!
            for &idx in delta.live_children_indices(pd) {
                if matches_idx(idx as usize) {
                    cands.push(cand_make_live(idx as usize));
                    live_count += 1;
                }
            }
        } else if pre_scopes.len() == 1
            && let Some(ref sc) = pre_scopes[0].0
        {
            // O(log L + K) BTreeMap subtree range (zero rebuilds under heavy live file churn)!
            for idx in delta.live_in_subtree(sc) {
                if matches_idx(idx as usize) {
                    cands.push(cand_make_live(idx as usize));
                    live_count += 1;
                }
            }
        } else if pre_scopes.iter().all(|(sc, _)| sc.is_some()) {
            let mut union_idx: Vec<u32> = Vec::new();
            for (sc, _) in &pre_scopes {
                if let Some(s) = sc {
                    union_idx.extend(delta.live_in_subtree(s));
                }
            }
            union_idx.sort_unstable();
            union_idx.dedup();
            for idx in union_idx {
                if matches_idx(idx as usize) {
                    cands.push(cand_make_live(idx as usize));
                    live_count += 1;
                }
            }
        } else if live_added.len() >= 4_096 {
            let hits: Vec<u32> = (0..live_added.len())
                .into_par_iter()
                .filter_map(|idx| matches_idx(idx).then_some(cand_make_live(idx)))
                .collect();
            live_count = hits.len() as u64;
            cands.extend_from_slice(&hits);
        } else {
            for idx in 0..live_added.len() {
                if matches_idx(idx) {
                    cands.push(cand_make_live(idx));
                    live_count += 1;
                }
            }
        }
    }

    let exact_total = match query.dupe_mode {
        DupeMode::None => base_total + live_count,
        DupeMode::Name => {
            filter_dupes_by_name(base, live_added, &mut cands, query.modes.match_case);
            cands.len() as u64
        }
        DupeMode::Size => {
            filter_dupes_by_size(base, live_added, &mut cands);
            cands.len() as u64
        }
        DupeMode::Modified => {
            filter_dupes_by_mtime(base, live_added, &mut cands);
            cands.len() as u64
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
    let cmp = |a: &u32, b: &u32| {
        cmp_cand(
            base,
            live_added,
            *a,
            *b,
            effective_sort,
            primary,
            mixed_live,
        )
    };
    if take_end < cands.len() {
        if cands.len() >= 16_384 && take_end <= 8_192 {
            let chunk_sz = (cands.len() / 32).clamp(4_096, 65_536);
            let mut reduced: Vec<u32> = cands
                .par_chunks(chunk_sz)
                .flat_map_iter(|slice| {
                    let mut local = slice.to_vec();
                    if local.len() > take_end {
                        local.select_nth_unstable_by(take_end, cmp);
                        local.truncate(take_end);
                    }
                    local
                })
                .collect();
            if reduced.len() > take_end {
                reduced.select_nth_unstable_by(take_end, cmp);
                reduced.truncate(take_end);
            }
            cands = reduced;
        } else {
            cands.select_nth_unstable_by(take_end, cmp);
            cands.truncate(take_end);
        }
    }
    sort_cands(
        base,
        live_added,
        &mut cands,
        effective_sort,
        primary,
        mixed_live,
    );

    SelectedCands {
        exact_total,
        total_indexed,
        cands,
        take_end,
    }
}

/// Parent-cached path builder — avoids redundant root walks on sibling hits (90%+ cache hit rate in DFS order).
struct PathCache {
    last_parent: u32,
    parent_buf: String,
    path_buf: String,
    parent_bytes: Vec<u8>,
    path_bytes: Vec<u8>,
}

impl PathCache {
    fn new() -> Self {
        Self {
            last_parent: u32::MAX - 1,
            parent_buf: String::with_capacity(256),
            path_buf: String::with_capacity(256),
            parent_bytes: Vec::with_capacity(256),
            path_bytes: Vec::with_capacity(256),
        }
    }

    #[inline]
    fn resolve(&mut self, base: &MmapIndex, id: u32) -> (&str, &str, &str) {
        let pid = base.parent_id_of(id);
        if pid != self.last_parent {
            self.last_parent = pid;
            if pid == u32::MAX {
                self.parent_buf.clear();
            } else {
                base.reconstruct_path(pid, &mut self.parent_buf);
            }
        }
        let nb = base.name_bytes(id);
        self.path_buf.clear();
        if self.parent_buf.is_empty() {
            if let Ok(s) = std::str::from_utf8(nb) {
                self.path_buf.push_str(s);
            } else {
                self.path_buf.push_str(&String::from_utf8_lossy(nb));
            }
            let nlen = self.path_buf.len();
            return (&self.path_buf, &self.parent_buf, &self.path_buf[..nlen]);
        }
        self.path_buf.push_str(&self.parent_buf);
        if !self.parent_buf.ends_with('/') {
            self.path_buf.push('/');
        }
        let name_start = self.path_buf.len();
        if let Ok(s) = std::str::from_utf8(nb) {
            self.path_buf.push_str(s);
        } else {
            self.path_buf.push_str(&String::from_utf8_lossy(nb));
        }
        (
            &self.path_buf,
            &self.parent_buf,
            &self.path_buf[name_start..],
        )
    }

    #[inline]
    fn resolve_bytes(&mut self, base: &MmapIndex, id: u32) -> &[u8] {
        let pid = base.parent_id_of(id);
        if pid != self.last_parent {
            self.last_parent = pid;
            if pid == u32::MAX {
                self.parent_bytes.clear();
            } else {
                base.reconstruct_path_bytes(pid, &mut self.parent_bytes);
            }
        }
        let nb = base.name_bytes(id);
        self.path_bytes.clear();
        if self.parent_bytes.is_empty() {
            self.path_bytes.extend_from_slice(nb);
            return &self.path_bytes;
        }
        self.path_bytes.extend_from_slice(&self.parent_bytes);
        if !self.parent_bytes.ends_with(b"/") {
            self.path_bytes.push(b'/');
        }
        self.path_bytes.extend_from_slice(nb);
        &self.path_bytes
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

    let entries = base.entries();
    let live_added = &delta.added;
    let mut hits = Vec::with_capacity(sel.take_end - opts.offset);
    let mut pcache = PathCache::new();

    for &cref in &sel.cands[opts.offset..sel.take_end] {
        if !cand_is_live(cref) {
            let id = cref;
            let rec = &entries[id as usize];
            let (full_path, parent_path, name_slice) = pcache.resolve(base, id);
            let (ms, me) = first_highlight_any(&query.branches, name_slice);
            hits.push(SearchHit {
                path: full_path.to_owned(),
                parent: parent_path.to_owned(),
                name: name_slice.to_owned(),
                size: base.size_of(id),
                mtime_sec: base.mtime_of(id),
                is_dir: rec.is_dir(),
                is_symlink: rec.is_symlink(),
                match_start: ms,
                match_end: me,
            });
        } else {
            let le = &live_added[cand_live_idx(cref)];
            let (ms, me) = first_highlight_any(&query.branches, le.name());
            hits.push(SearchHit {
                path: le.full_path.to_string(),
                parent: le.parent_path().to_string(),
                name: le.name().to_string(),
                size: le.size,
                mtime_sec: le.mtime_sec,
                is_dir: le.is_dir,
                is_symlink: le.is_symlink,
                match_start: ms,
                match_end: me,
            });
        }
    }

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
    let sel = select_candidates(base, delta, query, opts);
    if sel.take_end == 0 {
        return RawPathsBuf {
            total_matches: sel.exact_total,
            elapsed_us: t0.elapsed().as_micros() as u64,
            indexed_total: sel.total_indexed,
            count: 0,
            data: Vec::new(),
        };
    }

    let live_added = &delta.added;
    let slice = &sel.cands[opts.offset..sel.take_end];
    let count = slice.len();

    let encode_chunk = |ch: &[u32]| {
        let mut buf = Vec::with_capacity(ch.len().min(4_096) * 64);
        let mut pcache = PathCache::new();
        for &cref in ch {
            let bytes = if !cand_is_live(cref) {
                pcache.resolve_bytes(base, cref)
            } else {
                live_added[cand_live_idx(cref)].full_path.as_bytes()
            };
            buf.extend_from_slice(bytes);
            buf.push(0);
        }
        buf
    };
    let data = if count >= 4_096 {
        let chunk_sz = (count / 16).clamp(1_024, 32_768);
        let parts: Vec<Vec<u8>> = slice.par_chunks(chunk_sz).map(encode_chunk).collect();
        let mut out = Vec::with_capacity(parts.iter().map(Vec::len).sum());
        for p in parts {
            out.extend_from_slice(&p);
        }
        out
    } else {
        encode_chunk(slice)
    };

    RawPathsBuf {
        total_matches: sel.exact_total,
        elapsed_us: t0.elapsed().as_micros() as u64,
        indexed_total: sel.total_indexed,
        count,
        data,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::RootMeta;
    use crate::index::build_and_write_index;
    use crate::scanner::{RawDirNode, RawEntry, ScannedRoot};
    use std::path::{Path, PathBuf};

    fn test_scratch_dir(tag: &str) -> PathBuf {
        let base = std::env::var_os("CARGO_TARGET_TMPDIR")
            .or_else(|| std::env::var_os("XDG_CACHE_HOME"))
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
            .unwrap_or_else(std::env::temp_dir);
        let dir = base.join(format!("zenfind-test-{tag}-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    fn sample_live_index(tag: &str) -> (LiveIndex, PathBuf) {
        let dir = test_scratch_dir(tag);
        let idx_path = dir.join("test.zfn");

        let mk_dir =
            |name: &str, mtime: i64, files_in: &[(&str, u64, i64)], subdirs: Vec<RawDirNode>| {
                let mut names = Vec::new();
                let mut files = Vec::with_capacity(files_in.len());
                for &(fname, size, fmtime) in files_in {
                    let off = names.len() as u32;
                    names.extend_from_slice(fname.as_bytes());
                    files.push(RawEntry {
                        size,
                        mtime_u32: fmtime.clamp(0, u32::MAX as i64) as u32,
                        name_off: off,
                        name_len: fname.len() as u16,
                        is_symlink: false,
                    });
                }
                RawDirNode {
                    name: name.as_bytes().to_vec(),
                    mtime_sec: mtime,
                    names,
                    files,
                    subdirs,
                }
            };
        let tree = mk_dir(
            "/proj",
            1_700_000_000,
            &[("README.md", 1200, 1_700_000_100)],
            vec![
                mk_dir(
                    "src",
                    1_700_000_000,
                    &[
                        ("main.rs", 5000, 1_700_000_500),
                        ("lib.rs", 3000, 1_700_000_400),
                    ],
                    vec![],
                ),
                mk_dir(
                    "target",
                    1_700_000_000,
                    &[("generated.rs", 99_000, 1_700_000_900)],
                    vec![],
                ),
                mk_dir(
                    ".hidden_dir",
                    1_700_000_000,
                    &[("secret.rs", 2500, 1_700_000_200)],
                    vec![],
                ),
            ],
        );
        let scanned = vec![ScannedRoot {
            meta: RootMeta {
                path: "/proj".into(),
                fstype: "btrfs".into(),
                dev_id: 1,
                entry_id: 0,
                btrfs_subvol_id: 0,
                btrfs_transid: 0,
                scan_backend: "test".into(),
                skipped_paths: Vec::new(),
            },
            tree,
            started_unix_sec: 0,
        }];
        let mmap = build_and_write_index(scanned, &idx_path).expect("build test index");
        (LiveIndex::new(mmap), dir)
    }

    #[test]
    fn slash_paths_with_short_segments_match_across_folders_and_the_root() {
        let (live, tmp_dir) = sample_live_index("slash_short");
        for (query, want) in [
            ("path:rc/ma", 1),
            ("path:RC/Li", 1),
            ("path:oj/sr", 3),
            ("path:oj/re", 1),
            ("path:oj/src/ma", 1),
            ("path:rc/ge", 0),
            ("in:/proj/src path:rc/li", 1),
            ("in:/proj/src path:oj/sr", 2),
            // Below a folder of that name; the folder itself does not count.
            ("path:/src/", 2),
            ("path:RC/", 2),
            ("path:/rc/", 0),
            ("in:/proj/src path:src/", 2),
        ] {
            let got =
                execute_live_paths(&live, &ParsedQuery::parse(query), &SearchOptions::default());
            assert_eq!(got.total_matches, want, "{query}");
        }
        let _ = std::fs::remove_dir_all(tmp_dir);
    }

    #[test]
    fn scoped_filters_agree_for_scanned_and_live_files() {
        let (_, dir) = sample_live_index("scoped");
        let [one, two] = ["one", "two"].map(|r| dir.join(r));
        for sub in ["one/src", "one/target", "one/.hid", "two"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
            std::fs::write(dir.join(sub).join("scanned.rs"), "x").unwrap();
        }
        let scanned = crate::scanner::scan_roots(&[one.clone(), two.clone()], &[], None).unwrap();
        let live = LiveIndex::new(build_and_write_index(scanned, &dir.join("s.zfn")).unwrap());
        let one = one.display();
        // `(query, only what is neither hidden nor in a build folder, files per round)`
        let cases = [
            (format!("ext:rs parent:{one}/target in:{one}/src"), false, 0),
            (format!("ext:rs parent:{one}/target in:{one}"), false, 1),
            (format!("ext:rs parent:{one}/target"), true, 1),
            (format!("ext:rs parent:{one}/.hid"), true, 1),
            ("ext:rs !in:/".to_string(), false, 0),
        ];
        // The same files once from the scan, then again as live additions.
        for round in 1..=2 {
            for (query, visible, per_round) in &cases {
                let opts = SearchOptions {
                    include_hidden: !visible,
                    skip_ignored: *visible,
                    ..Default::default()
                };
                let got = execute_live_paths(&live, &ParsedQuery::parse(query), &opts);
                assert_eq!(
                    got.total_matches,
                    per_round * round,
                    "{query}, round {round}"
                );
            }
            for sub in ["one/src", "one/target", "one/.hid", "two"] {
                let file = dir.join(sub).join("live.rs");
                std::fs::write(&file, "x").unwrap();
                live.upsert_path(&file);
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dfs_skip_pure_size_stats_and_live_dir_delete() {
        let (live, tmp_dir) = sample_live_index("v07");

        // 1. `skip_ignored` + `!include_hidden` skips `target/` and `.hidden_dir/` completely.
        let q_rs = ParsedQuery::parse("in:/proj *.rs");
        let p = execute_live_paths(
            &live,
            &q_rs,
            &SearchOptions {
                sort: SortBy::PathAsc,
                limit: 50,
                offset: 0,
                include_hidden: false,
                skip_ignored: true,
            },
        );
        assert_eq!(p.paths, vec!["/proj/src/lib.rs", "/proj/src/main.rs"]);

        // 2. Pure-size zone-map fast path (`size:>4000`) returns only files > 4000 bytes.
        let q_sz = ParsedQuery::parse("size:>4000");
        let r_sz = execute_live_paths(
            &live,
            &q_sz,
            &SearchOptions {
                sort: SortBy::SizeDesc,
                ..Default::default()
            },
        );
        assert_eq!(
            r_sz.paths,
            vec!["/proj/target/generated.rs", "/proj/src/main.rs"]
        );

        // 3. Invalid filter returns 0 hits instead of all entries.
        let q_bad = ParsedQuery::parse("regex:[unclosed");
        let r_bad = execute_live_paths(&live, &q_bad, &SearchOptions::default());
        assert!(r_bad.paths.is_empty());

        // 4. `in:/` resolves across roots mounted beneath `/`.
        let q_root = ParsedQuery::parse("in:/ README.md");
        let r_root = execute_live_paths(&live, &q_root, &SearchOptions::default());
        assert_eq!(r_root.paths, vec!["/proj/README.md"]);

        // 5. Zero-disk-I/O `compute_live_dir_stats` respects `skip_ignored` & computes exact subdirs + extensions.
        let st = compute_live_dir_stats(&live, "/proj", false, true, 10).expect("stats");
        assert_eq!(st.total_files, 3);
        assert_eq!(st.total_dirs, 1);
        assert_eq!(st.total_bytes, 1200 + 5000 + 3000);
        assert_eq!(st.top_subdirs[0].name, "src");
        assert_eq!(st.top_subdirs[0].bytes, 8000);
        assert_eq!(st.top_extensions[0].ext, "rs");
        assert_eq!(st.top_extensions[0].files, 2);

        // 6. Deleting a directory hides its ENTIRE base subtree immediately in searches, stats, AND tree!
        live.remove_path(Path::new("/proj/src"));
        let after_del = execute_live_paths(
            &live,
            &q_rs,
            &SearchOptions {
                sort: SortBy::PathAsc,
                limit: 50,
                offset: 0,
                include_hidden: false,
                skip_ignored: true,
            },
        );
        assert!(after_del.paths.is_empty());

        let (tree_out, dirs, files, _) =
            render_live_tree(&live, "/proj", 3, false, true, false, false, 100).expect("live tree");
        assert_eq!(dirs, 0);
        assert_eq!(files, 1);
        assert!(!tree_out.contains("src/"));
        assert!(tree_out.contains("README.md"));

        // 7. Deleted dir itself returns error on `tree` and `stats`.
        assert!(render_live_tree(&live, "/proj/src", 2, true, false, false, false, 50).is_err());
        assert!(compute_live_dir_stats(&live, "/proj/src", true, false, 10).is_err());

        let _ = std::fs::remove_dir_all(tmp_dir);
    }

    #[test]
    fn sort_regex_slash_path_glob_and_rebuild_replay() {
        let (live, tmp_dir) = sample_live_index("r4");

        // 1. Slash-path fast path (`src/main.rs` AND `in:/proj/src src/main.rs` scope-prefix edge case!).
        let q_slash = ParsedQuery::parse("src/main.rs");
        let r_slash = execute_live_paths(&live, &q_slash, &SearchOptions::default());
        assert_eq!(r_slash.paths, vec!["/proj/src/main.rs"]);

        let q_scoped_slash = ParsedQuery::parse("in:/proj/src src/main.rs");
        let r_scoped_slash = execute_live_paths(&live, &q_scoped_slash, &SearchOptions::default());
        assert_eq!(r_scoped_slash.paths, vec!["/proj/src/main.rs"]);

        // 2. Regex trigram extraction (`^main\.rs$`) + alternation fallback (`^(lib|main)\.rs$`).
        let q_re = ParsedQuery::parse(r"regex:^main\.rs$");
        let r_re = execute_live_paths(&live, &q_re, &SearchOptions::default());
        assert_eq!(r_re.paths, vec!["/proj/src/main.rs"]);

        let q_re_alt = ParsedQuery::parse(r#"regex:"^(lib|main)\.rs$""#);
        let r_re_alt = execute_live_paths(
            &live,
            &q_re_alt,
            &SearchOptions {
                sort: SortBy::PathAsc,
                ..Default::default()
            },
        );
        assert_eq!(
            r_re_alt.paths,
            vec!["/proj/src/lib.rs", "/proj/src/main.rs"]
        );

        // 3. `glob:`, `!glob:`, and `lit:` modifiers (immune to keywords/wildcards/regex mode).
        let q_glob = ParsedQuery::parse(r#"in:/proj glob:"*.rs" !glob:"*gen*" !glob:"*sec*""#);
        let r_glob = execute_live_paths(
            &live,
            &q_glob,
            &SearchOptions {
                sort: SortBy::PathAsc,
                ..Default::default()
            },
        );
        assert_eq!(r_glob.paths, vec!["/proj/src/lib.rs", "/proj/src/main.rs"]);

        // 4. Mixed base + live `PathAsc` / `PathDesc` sort (strict total order, never panics!).
        let live_dir = tmp_dir.join("live_fs");
        let _ = std::fs::create_dir_all(&live_dir);
        let f_a = live_dir.join("aaa_live.rs");
        let f_z = live_dir.join("zzz_live.rs");
        std::fs::write(&f_a, "fn a() {}").unwrap();
        std::fs::write(&f_z, "fn z() {}").unwrap();
        live.upsert_path(&f_a);
        live.upsert_path(&f_z);
        let q_all_rs = ParsedQuery::parse("*.rs");
        let r_asc = execute_live_paths(
            &live,
            &q_all_rs,
            &SearchOptions {
                sort: SortBy::PathAsc,
                limit: 100,
                ..Default::default()
            },
        );
        assert_eq!(r_asc.paths.len(), 6);
        let mut expected_asc = r_asc.paths.clone();
        // The live files sit outside the indexed root here, so they follow it.
        expected_asc.sort_by(|a, b| {
            let outside = |p: &str| !p.starts_with("/proj");
            (outside(a).cmp(&outside(b))).then_with(|| cmp_bytes_ci(a.as_bytes(), b.as_bytes()))
        });
        assert_eq!(r_asc.paths, expected_asc);

        // 5. Causal rebuild replay: upsert -> remove during rebuild must NOT resurrect deleted file!
        live.begin_rebuild();
        let f_ephemeral = live_dir.join("ephemeral.rs");
        std::fs::write(&f_ephemeral, "fn e() {}").unwrap();
        live.upsert_path(&f_ephemeral);
        std::fs::remove_file(&f_ephemeral).unwrap();
        live.remove_path(&f_ephemeral);
        let (_, tmp_dir2) = sample_live_index("r4_new");
        let new_mmap = MmapIndex::open(&tmp_dir2.join("test.zfn")).unwrap();
        live.finish_rebuild(new_mmap);
        let r_eph = execute_live_paths(
            &live,
            &ParsedQuery::parse("ephemeral.rs"),
            &SearchOptions::default(),
        );
        assert!(r_eph.paths.is_empty());

        let _ = std::fs::remove_dir_all(tmp_dir);
        let _ = std::fs::remove_dir_all(tmp_dir2);
    }

    #[test]
    fn diacritic_slash_or_groups_and_relative_globs() {
        let dir = test_scratch_dir("r5");
        let idx_path = dir.join("r5.zfn");
        let mk = |name: &str, files_in: &[(&str, u64)], subdirs: Vec<RawDirNode>| {
            let mut names = Vec::new();
            let mut files = Vec::new();
            for &(fname, size) in files_in {
                let off = names.len() as u32;
                names.extend_from_slice(fname.as_bytes());
                files.push(RawEntry {
                    size,
                    mtime_u32: 1_700_000_000,
                    name_off: off,
                    name_len: fname.len() as u16,
                    is_symlink: false,
                });
            }
            RawDirNode {
                name: name.as_bytes().to_vec(),
                mtime_sec: 1_700_000_000,
                names,
                files,
                subdirs,
            }
        };
        let tree = mk(
            "/r5",
            &[],
            vec![
                mk("café", &[("menu.txt", 100)], vec![]),
                mk("cafe", &[("menu.txt", 100)], vec![]),
                mk("sub", &[("alpha.rs", 200), ("beta.iso", 500)], vec![]),
                mk("other", &[("alpha.rs", 200), ("beta.iso", 500)], vec![]),
            ],
        );
        let mmap = build_and_write_index(
            vec![ScannedRoot {
                meta: RootMeta {
                    path: "/r5".into(),
                    fstype: "btrfs".into(),
                    dev_id: 1,
                    entry_id: 0,
                    btrfs_subvol_id: 0,
                    btrfs_transid: 0,
                    scan_backend: "test".into(),
                    skipped_paths: Vec::new(),
                },
                tree,
                started_unix_sec: 0,
            }],
            &idx_path,
        )
        .unwrap();
        let live = LiveIndex::new(mmap);

        // 1. ASCII slash query matches accented directory (`café/menu.txt` + `cafe/menu.txt`)!
        let r_cafe = execute_live_paths(
            &live,
            &ParsedQuery::parse("cafe/menu.txt"),
            &SearchOptions {
                sort: SortBy::PathAsc,
                ..Default::default()
            },
        );
        assert_eq!(r_cafe.paths, vec!["/r5/cafe/menu.txt", "/r5/café/menu.txt"]);

        // 2. `<foo OR bar> in:/r5/sub` AND `<size:<300 | *.iso> in:/r5/sub` never leak outside `/r5/sub`!
        let r_or = execute_live_paths(
            &live,
            &ParsedQuery::parse("<alpha.rs OR beta.iso> in:/r5/sub"),
            &SearchOptions {
                sort: SortBy::PathAsc,
                ..Default::default()
            },
        );
        assert_eq!(r_or.paths, vec!["/r5/sub/alpha.rs", "/r5/sub/beta.iso"]);

        let r_lt = execute_live_paths(
            &live,
            &ParsedQuery::parse("<size:<300 | *.iso> in:/r5/sub"),
            &SearchOptions {
                sort: SortBy::PathAsc,
                ..Default::default()
            },
        );
        assert_eq!(r_lt.paths, vec!["/r5/sub/alpha.rs", "/r5/sub/beta.iso"]);

        // 3. Relative slash-glob (`sub/*.rs`) matches `/r5/sub/alpha.rs`!
        let r_sglob = execute_live_paths(
            &live,
            &ParsedQuery::parse("sub/*.rs"),
            &SearchOptions::default(),
        );
        assert_eq!(r_sglob.paths, vec!["/r5/sub/alpha.rs"]);

        // 4. More than 8 OR alternatives inside `<...>` are preserved up to 32 branches!
        let pq_12 = ParsedQuery::parse(
            "<a1 | a2 | a3 | a4 | a5 | a6 | a7 | a8 | a9 | a10 | a11 | a12> in:/r5/sub",
        );
        assert_eq!(pq_12.branches.len(), 12);

        let _ = std::fs::remove_dir_all(dir);
    }
}
