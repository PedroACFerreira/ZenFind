//! Live delta overlay (`DeltaOverlay`, `LiveEntry`, `DeltaSnapshot`, `DeletionCursor`) and zero-crawl root extraction.

use std::collections::{BTreeMap, Bound, btree_map};
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::sync::Arc;

use rustc_hash::FxHashMap;

use crate::format::{COL_BLOCK_SHIFT, COL_BLOCK_SIZE, RootMeta};
use crate::name_tables::CaseFoldAliases;
use crate::paths::{ensure_private_dir, str_is_under_dir};
use crate::scanner::{RawDirNode, ScannedRoot};

use super::{
    LiveNameLookup, MmapIndex, cmp_sibling, deepest_root_idx_for_str, invalid_data,
    is_indexable_ext, private_file_options,
};

/// Lazy `name -> position in RawDirNode::files` maps for the folders a live overlay is folded into,
/// so folding `K` changes into a folder of `N` files costs `O(N + K)` instead of `O(N * K)`.
#[derive(Default)]
struct FoldFileIndex<'a> {
    /// Keyed by folder path relative to the root being folded (`""` = the root itself).
    by_dir: FxHashMap<&'a str, FxHashMap<Box<[u8]>, usize>>,
}

impl<'a> FoldFileIndex<'a> {
    /// Below this many files a linear scan beats building a map.
    const MIN_FILES: usize = 64;

    fn position(&mut self, dir: &'a str, node: &RawDirNode, name: &[u8]) -> Option<usize> {
        if node.files.len() < Self::MIN_FILES && !self.by_dir.contains_key(dir) {
            return node.files.iter().position(|f| f.name(&node.names) == name);
        }
        self.by_dir
            .entry(dir)
            .or_insert_with(|| {
                node.files
                    .iter()
                    .enumerate()
                    .map(|(i, f)| (f.name(&node.names).into(), i))
                    .collect()
            })
            .get(name)
            .copied()
    }

    /// Drop file `name` from `node`. Order is not kept: the index builder sorts every folder.
    fn remove(&mut self, dir: &'a str, node: &mut RawDirNode, name: &[u8]) {
        let Some(pos) = self.position(dir, node, name) else {
            return;
        };
        node.files.swap_remove(pos);
        if let Some(map) = self.by_dir.get_mut(dir) {
            map.remove(name);
            if let Some(moved) = node.files.get(pos) {
                map.insert(moved.name(&node.names).into(), pos);
            }
        }
    }

    /// Record the file just pushed onto `node.files`.
    fn appended(&mut self, dir: &str, node: &RawDirNode) {
        if let Some(map) = self.by_dir.get_mut(dir)
            && let Some(f) = node.files.last()
        {
            map.insert(f.name(&node.names).into(), node.files.len() - 1);
        }
    }

    /// Forget `dir` and every folder beneath it once it stops being a folder.
    fn forget_subtree(&mut self, dir: &str) {
        self.by_dir.retain(|k, _| !str_is_under_dir(k, dir));
    }
}

impl MmapIndex {
    /// Reconstruct an exact `ScannedRoot` from an existing indexed root `root_idx` without touching
    /// the filesystem. Used during background rescans to preserve entries on temporarily unplugged
    /// or unmounted drives while online drives catch up cleanly.
    pub fn extract_scanned_root(&self, root_idx: usize) -> Option<ScannedRoot> {
        let mut meta = self.roots.get(root_idx)?.clone();
        let ts = if meta.scanned_unix_sec > 0 {
            meta.scanned_unix_sec
        } else {
            self.header().built_unix_sec
        };
        meta.scanned_unix_sec = ts;
        let root_id = meta.entry_id;
        let entries = self.entries();
        if (root_id as usize) >= entries.len() || !entries[root_id as usize].is_dir() {
            return None;
        }
        let root_end = self.subtree_end_of(root_id).min(entries.len() as u32);
        let dirs = self.dirs();
        let d_start = self.dir_index_of(root_id);
        let d_end = if root_end == 0 {
            0
        } else {
            self.dir_rank_inclusive(root_end - 1)
        };
        if d_end <= d_start || d_end > dirs.len() {
            return None;
        }
        let d_count = d_end - d_start;
        let mut nodes: Vec<Option<RawDirNode>> = (0..d_count).map(|_| None).collect();

        // Reverse DFS order visits every child directory strictly before its parent directory.
        for rel in (0..d_count).rev() {
            let d = &dirs[d_start + rel];
            let id = d.entry_id;
            if !self.is_dir_at(id, d_start + rel) {
                return None;
            }
            let end = d.subtree_end.min(root_end);
            let mut cur = id + 1;
            let mut file_end = cur;
            let mut name_cap = 0usize;
            while file_end < end && !entries[file_end as usize].is_dir() {
                name_cap += self.name_bytes(file_end).len().min(u16::MAX as usize);
                file_end += 1;
            }
            let mut names = Vec::with_capacity(name_cap);
            let mut files = Vec::with_capacity((file_end - cur) as usize);
            let mut subdirs = Vec::new();
            while cur < file_end {
                let nm = self.name_bytes(cur);
                if let Ok(off) = u32::try_from(names.len()) {
                    let nlen = nm.len().min(u16::MAX as usize);
                    names.extend_from_slice(&nm[..nlen]);
                    files.push(crate::scanner::RawEntry {
                        size: self.size_of(cur),
                        mtime_u32: self.mtime_u32_of(cur),
                        name_off: off,
                        name_len: nlen as u16,
                        is_symlink: entries[cur as usize].is_symlink(),
                    });
                }
                cur += 1;
            }
            while cur < end {
                let sub_idx = self.dir_index_of(cur);
                let sub_rel = sub_idx.checked_sub(d_start)?;
                let sub_end = dirs.get(sub_idx)?.subtree_end.min(root_end).max(cur + 1);
                if let Some(child_node) = nodes.get_mut(sub_rel).and_then(Option::take) {
                    subdirs.push(child_node);
                }
                cur = sub_end;
            }
            nodes[rel] = Some(RawDirNode {
                name: self.full_root_or_name_bytes(id).to_vec(),
                mtime_sec: self.mtime_of(id),
                names,
                files,
                subdirs,
            });
        }

        Some(ScannedRoot {
            meta,
            tree: nodes.into_iter().next().flatten()?,
            started_unix_sec: ts,
        })
    }

    /// Reconstruct `ScannedRoot` for `root_idx` while folding `snap` (`deleted_ranges`,
    /// `single_deletes`, and `live_entries`) directly in memory with zero disk crawl.
    /// Preserves `meta.scanned_unix_sec` as the root's last real disk-scan timestamp.
    pub fn extract_scanned_root_with_delta(
        &self,
        root_idx: usize,
        snap: &DeltaSnapshot,
    ) -> Option<ScannedRoot> {
        let mut meta = self.roots.get(root_idx)?.clone();
        let ts = if meta.scanned_unix_sec > 0 {
            meta.scanned_unix_sec
        } else {
            self.header().built_unix_sec
        };
        meta.scanned_unix_sec = ts;
        let root_id = meta.entry_id;
        let entries = self.entries();
        if (root_id as usize) >= entries.len() || !entries[root_id as usize].is_dir() {
            return None;
        }
        let root_end = self.subtree_end_of(root_id).min(entries.len() as u32);
        let dirs = self.dirs();
        let d_start = self.dir_index_of(root_id);
        let d_end = if root_end == 0 {
            0
        } else {
            self.dir_rank_inclusive(root_end - 1)
        };
        if d_end <= d_start || d_end > dirs.len() {
            return None;
        }
        let d_count = d_end - d_start;

        let mut ranges = snap.deleted_ranges.clone();
        if !ranges.windows(2).all(|w| w[0].0 <= w[1].0) {
            ranges.sort_unstable();
        }
        let mut singles = snap.single_deletes.clone();
        if !singles.windows(2).all(|w| w[0] <= w[1]) {
            singles.sort_unstable();
            singles.dedup();
        }
        let is_range_del = |id: u32| -> bool {
            let p = ranges.partition_point(|&(lo, _)| lo <= id);
            p > 0 && id < ranges[p - 1].1
        };
        let is_single_del = |id: u32| -> bool { singles.binary_search(&id).is_ok() };

        let mut root_live: Vec<&DeltaLiveRecord> = snap
            .live_entries
            .iter()
            .filter(|rec| deepest_root_idx_for_str(&self.roots, &rec.path) == Some(root_idx))
            .collect();
        if !root_live.windows(2).all(|w| w[0].path <= w[1].path) {
            root_live.sort_by(|a, b| a.path.cmp(&b.path));
        }
        let live_dir_paths: rustc_hash::FxHashSet<&str> = root_live
            .iter()
            .filter(|r| r.is_dir)
            .map(|r| r.path.as_str())
            .collect();

        let mut nodes: Vec<Option<RawDirNode>> = (0..d_count).map(|_| None).collect();
        let mut path_buf = String::new();

        for rel in (0..d_count).rev() {
            let d = &dirs[d_start + rel];
            let id = d.entry_id;
            if !self.is_dir_at(id, d_start + rel) {
                return None;
            }
            if rel > 0 && is_range_del(id) {
                continue;
            }
            let end = d.subtree_end.min(root_end);
            let mut cur = id + 1;
            let mut file_end = cur;
            let mut surv_files = 0usize;
            let mut name_cap = 0usize;
            while file_end < end && !entries[file_end as usize].is_dir() {
                if !is_range_del(file_end) && !is_single_del(file_end) {
                    surv_files += 1;
                    name_cap += self.name_bytes(file_end).len().min(u16::MAX as usize);
                }
                file_end += 1;
            }
            let mut names = Vec::with_capacity(name_cap);
            let mut files = Vec::with_capacity(surv_files);
            let mut subdirs = Vec::new();
            while cur < file_end {
                if !is_range_del(cur) && !is_single_del(cur) {
                    let nm = self.name_bytes(cur);
                    if let Ok(off) = u32::try_from(names.len()) {
                        let nlen = nm.len().min(u16::MAX as usize);
                        names.extend_from_slice(&nm[..nlen]);
                        files.push(crate::scanner::RawEntry {
                            size: self.size_of(cur),
                            mtime_u32: self.mtime_u32_of(cur),
                            name_off: off,
                            name_len: nlen as u16,
                            is_symlink: entries[cur as usize].is_symlink(),
                        });
                    }
                }
                cur += 1;
            }
            while cur < end {
                let sub_idx = self.dir_index_of(cur);
                let sub_rel = sub_idx.checked_sub(d_start)?;
                let sub_end = dirs.get(sub_idx)?.subtree_end.min(root_end).max(cur + 1);
                if let Some(child_node) = nodes.get_mut(sub_rel).and_then(Option::take) {
                    subdirs.push(child_node);
                }
                cur = sub_end;
            }
            if rel > 0 && is_single_del(id) && files.is_empty() && subdirs.is_empty() {
                self.reconstruct_path(id, &mut path_buf);
                if !live_dir_paths.contains(path_buf.as_str()) {
                    continue;
                }
            }
            nodes[rel] = Some(RawDirNode {
                name: self.full_root_or_name_bytes(id).to_vec(),
                mtime_sec: self.mtime_of(id),
                names,
                files,
                subdirs,
            });
        }

        let mut tree = nodes.into_iter().next().flatten()?;
        let mut file_index = FoldFileIndex::default();

        // Without the slash that `/` ends in.
        let root_path = meta.path.trim_end_matches('/');
        for rec in root_live {
            if rec.path == meta.path {
                if rec.is_dir {
                    tree.mtime_sec = rec.mtime_sec;
                }
                continue;
            }
            let below = rec.path.strip_prefix(root_path);
            let Some(rel_path) = below.and_then(|s| s.strip_prefix('/')) else {
                continue;
            };
            if rel_path.is_empty() {
                continue;
            }
            let (parent_rel, leaf) = match rel_path.rsplit_once('/') {
                Some((p, l)) => (p, l),
                None => ("", rel_path),
            };
            let lb = leaf.as_bytes();
            if lb.is_empty() {
                continue;
            }

            // One folder must have one key: an unnormalised path would give it a second one.
            if rel_path.contains("//") {
                file_index.by_dir.clear();
            }

            // A name is never both a file and a folder, so files need looking at only when the folder is new.
            let mut cur_node = &mut tree;
            if !parent_rel.is_empty() {
                let mut seg_start = 0usize;
                let mut missing_parent = false;
                let mut norm_parent_buf = String::new();
                let has_double_slash = rel_path.contains("//");
                if has_double_slash {
                    norm_parent_buf.push_str(root_path);
                }
                for seg in parent_rel.split('/') {
                    let cur_rel = &parent_rel[..seg_start.saturating_sub(1)];
                    let seg_end = seg_start + seg.len();
                    seg_start = seg_end + 1;
                    if seg.is_empty() {
                        continue;
                    }
                    if has_double_slash {
                        norm_parent_buf.push('/');
                        norm_parent_buf.push_str(seg);
                    }
                    let sb = seg.as_bytes();
                    let idx = match cur_node
                        .subdirs
                        .binary_search_by(|d| cmp_sibling(&d.name, sb))
                    {
                        Ok(i) => i,
                        Err(ins) => {
                            let parent_abs = if has_double_slash {
                                norm_parent_buf.as_str()
                            } else {
                                &rec.path[..root_path.len() + 1 + seg_end]
                            };
                            if !live_dir_paths.contains(parent_abs) {
                                missing_parent = true;
                                break;
                            }
                            file_index.remove(cur_rel, cur_node, sb);
                            cur_node
                                .subdirs
                                .insert(ins, RawDirNode::empty(sb.to_vec(), rec.mtime_sec));
                            ins
                        }
                    };
                    cur_node = &mut cur_node.subdirs[idx];
                }
                if missing_parent {
                    continue;
                }
            }

            if rec.is_dir {
                match cur_node
                    .subdirs
                    .binary_search_by(|d| cmp_sibling(&d.name, lb))
                {
                    Ok(i) => cur_node.subdirs[i].mtime_sec = rec.mtime_sec,
                    Err(ins) => {
                        file_index.remove(parent_rel, cur_node, lb);
                        cur_node
                            .subdirs
                            .insert(ins, RawDirNode::empty(lb.to_vec(), rec.mtime_sec));
                    }
                }
            } else {
                if let Ok(i) = cur_node
                    .subdirs
                    .binary_search_by(|d| cmp_sibling(&d.name, lb))
                {
                    cur_node.subdirs.remove(i);
                    file_index.forget_subtree(rel_path);
                }
                let mtime_u32 = rec.mtime_sec.clamp(0, u32::MAX as i64) as u32;
                let nlen = lb.len().min(u16::MAX as usize);
                let clamped_lb = &lb[..nlen];
                if let Some(pos) = file_index.position(parent_rel, cur_node, clamped_lb) {
                    let f = &mut cur_node.files[pos];
                    f.size = rec.size;
                    f.mtime_u32 = mtime_u32;
                    f.is_symlink = rec.is_symlink;
                } else if let Ok(off) = u32::try_from(cur_node.names.len()) {
                    cur_node.names.extend_from_slice(clamped_lb);
                    cur_node.files.push(crate::scanner::RawEntry {
                        size: rec.size,
                        mtime_u32,
                        name_off: off,
                        name_len: nlen as u16,
                        is_symlink: rec.is_symlink,
                    });
                    file_index.appended(parent_rel, cur_node);
                }
            }
        }

        Some(ScannedRoot {
            meta,
            tree,
            started_unix_sec: ts,
        })
    }
}

/// 64-bit ASCII-lowercased 2-gram/1-gram Bloom signature for `LiveEntry` names.
/// Non-ASCII filenames return `u64::MAX` so diacritic-folded ASCII queries never miss them.
#[inline]
pub fn compute_live_name_sig(bytes: &[u8]) -> u64 {
    if !bytes.is_ascii() {
        return u64::MAX;
    }
    compute_ascii_query_sig(bytes)
}

/// 64-bit ASCII-lowercased 2-gram Bloom mask for a required ASCII query substring (`len >= 2`).
/// Substring containment is 100% monotonic on 2-grams: every 2-byte window of `needle` is also a
/// 2-byte window of `haystack`, while `< 2`-byte or non-ASCII needles return `0` (match-all mask).
#[inline]
pub fn compute_ascii_query_sig(bytes: &[u8]) -> u64 {
    if bytes.len() < 2 || !bytes.is_ascii() {
        return 0;
    }
    let mut sig = 0u64;
    for w in bytes.windows(2) {
        let h = (w[0].to_ascii_lowercase() as u32)
            .wrapping_mul(131)
            .wrapping_add(w[1].to_ascii_lowercase() as u32);
        sig |= 1u64 << ((h ^ (h >> 6)) & 63);
    }
    sig
}

pub const LIVE_NAME_UNKNOWN: u32 = u32::MAX;
pub const LIVE_NAME_ABSENT_ALL: u32 = u32::MAX - 1;
pub const LIVE_NAME_CI_ONLY_BIT: u32 = 0x8000_0000;
pub(super) const EXT_FLAG_SHADOWS_BASE: u8 = 0x40;
/// On directories (`is_dir == true`, `ext_len == 0`), bit 7 of `ext_raw` marks a parent-directory
/// mtime-only refresh (`refresh_surviving_dirs_metadata`) so child file edits are not double-counted
/// toward compaction `dirty_count`. (`ext_eq` / `ext_lower` return early when `elen == 0`.)
pub(super) const EXT_FLAG_PARENT_MTIME_ONLY: u8 = 0x80;

#[repr(transparent)]
pub struct AtomicNameId(std::sync::atomic::AtomicU32);

impl AtomicNameId {
    #[inline(always)]
    pub const fn new(v: u32) -> Self {
        Self(std::sync::atomic::AtomicU32::new(v))
    }

    #[inline(always)]
    pub fn load(&self) -> u32 {
        self.0.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[inline(always)]
    pub fn store(&self, v: u32) {
        self.0.store(v, std::sync::atomic::Ordering::Relaxed);
    }
}

impl Clone for AtomicNameId {
    #[inline(always)]
    fn clone(&self) -> Self {
        Self::new(self.load())
    }
}

impl std::fmt::Debug for AtomicNameId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.load().fmt(f)
    }
}

/// Real-time entry added or modified since the last `.zfn` snapshot.
/// Compact 56-byte zero-extra-alloc live entry: stores ONE shared `Arc<str>` for `full_path`
/// (also used as the lookup-map key) plus an inline 64-bit `name_sig` Bloom filter so linear
/// live scans skip non-matching rows without dereferencing `full_path`.
#[derive(Clone, Debug)]
pub struct LiveEntry {
    pub full_path: Arc<str>,
    pub name_sig: u64,
    pub size: u64,
    pub mtime_sec: i64,
    pub(super) base_dir_id_raw: u32,
    pub(super) base_name_id_raw: AtomicNameId,
    pub(super) parent_len: u16,
    pub(super) ext_raw: u8,
    pub depth: u8,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub is_hidden: bool,
    pub alive: bool,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<LiveEntry>() == 56);

impl LiveEntry {
    #[inline(always)]
    fn parent_split(&self) -> usize {
        if self.parent_len != u16::MAX {
            self.parent_len as usize
        } else {
            self.full_path.rfind('/').unwrap_or(0)
        }
    }

    #[inline(always)]
    pub fn parent_path(&self) -> &str {
        let plen = self.parent_split();
        if plen == 0 {
            if self.full_path.starts_with('/') {
                "/"
            } else {
                ""
            }
        } else {
            // The parent of `C:/a` is `C:/`.
            let on_drive_top = cfg!(windows) && plen == 2 && self.full_path.as_bytes()[1] == b':';
            &self.full_path[..plen + usize::from(on_drive_top)]
        }
    }

    #[inline(always)]
    pub fn name(&self) -> &str {
        let plen = self.parent_split();
        let off = if plen > 0 && plen + 1 < self.full_path.len() {
            plen + 1
        } else if self.full_path.len() > 1 && self.full_path.as_bytes()[0] == b'/' {
            1
        } else {
            0
        };
        &self.full_path[off..]
    }

    #[inline(always)]
    pub fn base_dir_id(&self) -> Option<u32> {
        (self.base_dir_id_raw != u32::MAX).then_some(self.base_dir_id_raw)
    }

    #[inline(always)]
    pub fn base_name_id(&self) -> Option<u32> {
        let raw = self.base_name_id_raw.load();
        (raw < LIVE_NAME_CI_ONLY_BIT).then_some(raw)
    }

    #[inline(always)]
    pub fn base_name_encoding(&self) -> u32 {
        self.base_name_id_raw.load()
    }

    #[inline(always)]
    pub fn set_base_name_encoding(&self, enc: u32) {
        self.base_name_id_raw.store(enc);
    }

    #[inline(always)]
    pub fn base_name_lookup(
        &self,
        aliases: Option<&CaseFoldAliases>,
        match_case: bool,
    ) -> Option<LiveNameLookup> {
        let raw = self.base_name_id_raw.load();
        if raw == LIVE_NAME_UNKNOWN {
            None
        } else if raw == LIVE_NAME_ABSENT_ALL {
            Some(LiveNameLookup::Absent)
        } else if (raw & LIVE_NAME_CI_ONLY_BIT) == 0 {
            let c = match aliases {
                Some(a) => a.canonical_of(raw),
                None => raw,
            };
            Some(LiveNameLookup::Matched(c))
        } else if match_case {
            Some(LiveNameLookup::Absent)
        } else {
            Some(LiveNameLookup::Matched(raw & !LIVE_NAME_CI_ONLY_BIT))
        }
    }

    #[inline(always)]
    pub fn ext_eq(&self, lower: &str) -> bool {
        let elen = (self.ext_raw & 0x3F) as usize;
        if elen == 0 {
            // `c++`, `code-workspace`: not in the extension table, so matched by name like base rows.
            return !self.is_dir
                && !is_indexable_ext(lower.as_bytes())
                && self.name().rsplit_once('.').is_some_and(|(stem, ext)| {
                    !stem.is_empty() && !ext.is_empty() && ext.eq_ignore_ascii_case(lower)
                });
        }
        if elen != lower.len() {
            return false;
        }
        let raw = &self.full_path[self.full_path.len() - elen..];
        if (self.ext_raw & 0x80) == 0 {
            raw == lower
        } else {
            raw.eq_ignore_ascii_case(lower)
        }
    }

    #[inline]
    pub fn ext_lower(&self) -> std::borrow::Cow<'_, str> {
        let elen = (self.ext_raw & 0x3F) as usize;
        if elen == 0 {
            std::borrow::Cow::Borrowed("")
        } else {
            let raw = &self.full_path[self.full_path.len() - elen..];
            if (self.ext_raw & 0x80) == 0 {
                std::borrow::Cow::Borrowed(raw)
            } else {
                std::borrow::Cow::Owned(raw.to_ascii_lowercase())
            }
        }
    }
}

const DELTA_SNAP_MAGIC: [u8; 8] = *b"ZFNDLT02";
const DELTA_SNAP_HEADER_LEN: usize = 52;

/// Compact serializable live entry record for zero-crawl `--build-worker` delta compaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeltaLiveRecord {
    pub path: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    pub mtime_sec: i64,
}

/// Binary snapshot of a [`DeltaOverlay`] passed from `zenfindd` to `--build-worker`
/// so armed, non-blind roots can be compacted in memory without crawling the disk.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeltaSnapshot {
    pub base_built_unix_sec: i64,
    pub base_entry_count: u32,
    pub base_header_checksum: u64,
    pub deleted_ranges: Vec<(u32, u32)>,
    pub single_deletes: Vec<u32>,
    pub live_entries: Vec<DeltaLiveRecord>,
}

fn open_delta_snap_writer(path: &Path) -> io::Result<BufWriter<File>> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let _ = fs::remove_file(path);
    let file = private_file_options().create_new(true).open(path)?;
    Ok(BufWriter::with_capacity(64 * 1024, file))
}

#[inline]
fn write_delta_snap_header(
    w: &mut BufWriter<File>,
    base_built_unix_sec: i64,
    base_entry_count: u32,
    base_header_checksum: u64,
    n_ranges: u64,
    n_singles: u64,
    n_live: u64,
) -> io::Result<()> {
    w.write_all(&DELTA_SNAP_MAGIC)?;
    w.write_all(&base_built_unix_sec.to_le_bytes())?;
    w.write_all(&base_entry_count.to_le_bytes())?;
    w.write_all(&base_header_checksum.to_le_bytes())?;
    w.write_all(&n_ranges.to_le_bytes())?;
    w.write_all(&n_singles.to_le_bytes())?;
    w.write_all(&n_live.to_le_bytes())
}

#[inline]
fn write_delta_live_record(
    w: &mut BufWriter<File>,
    path_bytes: &[u8],
    is_dir: bool,
    is_symlink: bool,
    size: u64,
    mtime_sec: i64,
) -> io::Result<()> {
    let plen = u32::try_from(path_bytes.len()).map_err(|_| invalid_data("delta path too long"))?;
    let flags = (u8::from(is_dir)) | (u8::from(is_symlink) << 1);
    w.write_all(&[flags])?;
    w.write_all(&size.to_le_bytes())?;
    w.write_all(&mtime_sec.to_le_bytes())?;
    w.write_all(&plen.to_le_bytes())?;
    w.write_all(path_bytes)
}

impl DeltaSnapshot {
    #[inline]
    pub fn matches_base(&self, base: &MmapIndex) -> bool {
        base.header().built_unix_sec == self.base_built_unix_sec
            && base.header().entry_count == self.base_entry_count
            && base.header().checksum == self.base_header_checksum
    }

    pub fn read_from_file(path: &Path) -> io::Result<Self> {
        let bytes = fs::read(path)?;
        if bytes.len() < DELTA_SNAP_HEADER_LEN || bytes[..8] != DELTA_SNAP_MAGIC {
            return Err(invalid_data("invalid delta snapshot header"));
        }
        let base_built_unix_sec = i64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let base_entry_count = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
        let base_header_checksum = u64::from_le_bytes(bytes[20..28].try_into().unwrap());
        let n_ranges = usize::try_from(u64::from_le_bytes(bytes[28..36].try_into().unwrap()))
            .map_err(|_| invalid_data("delta ranges count overflow"))?;
        let n_singles = usize::try_from(u64::from_le_bytes(bytes[36..44].try_into().unwrap()))
            .map_err(|_| invalid_data("delta singles count overflow"))?;
        let n_live = usize::try_from(u64::from_le_bytes(bytes[44..52].try_into().unwrap()))
            .map_err(|_| invalid_data("delta live count overflow"))?;
        let mut pos = DELTA_SNAP_HEADER_LEN;
        let ranges_bytes = n_ranges
            .checked_mul(8)
            .ok_or_else(|| invalid_data("delta ranges overflow"))?;
        let singles_bytes = n_singles
            .checked_mul(4)
            .ok_or_else(|| invalid_data("delta singles overflow"))?;
        let Some(after_dels) = pos
            .checked_add(ranges_bytes)
            .and_then(|p| p.checked_add(singles_bytes))
        else {
            return Err(invalid_data("delta snapshot deletions overflow"));
        };
        if bytes.len() < after_dels {
            return Err(invalid_data("truncated delta snapshot deletions"));
        }
        let mut deleted_ranges = Vec::with_capacity(n_ranges);
        for _ in 0..n_ranges {
            let lo = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
            let hi = u32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().unwrap());
            if lo > hi {
                return Err(invalid_data("corrupt delta deleted range"));
            }
            deleted_ranges.push((lo, hi));
            pos += 8;
        }
        let mut single_deletes = Vec::with_capacity(n_singles);
        for _ in 0..n_singles {
            let id = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
            single_deletes.push(id);
            pos += 4;
        }
        let mut live_entries = Vec::with_capacity(n_live.min((bytes.len() - pos) / 21));
        for _ in 0..n_live {
            if bytes.len() - pos < 21 {
                return Err(invalid_data("truncated delta live record"));
            }
            let flags = bytes[pos];
            let size = u64::from_le_bytes(bytes[pos + 1..pos + 9].try_into().unwrap());
            let mtime_sec = i64::from_le_bytes(bytes[pos + 9..pos + 17].try_into().unwrap());
            let plen = usize::try_from(u32::from_le_bytes(
                bytes[pos + 17..pos + 21].try_into().unwrap(),
            ))
            .map_err(|_| invalid_data("delta path length overflow"))?;
            pos += 21;
            let Some(end_pos) = pos.checked_add(plen).filter(|&e| e <= bytes.len()) else {
                return Err(invalid_data("truncated delta live path"));
            };
            let path = std::str::from_utf8(&bytes[pos..end_pos])
                .map_err(|_| invalid_data("invalid utf-8 in delta live path"))?
                .to_string();
            pos = end_pos;
            live_entries.push(DeltaLiveRecord {
                path,
                is_dir: (flags & 1) != 0,
                is_symlink: (flags & 2) != 0,
                size,
                mtime_sec,
            });
        }
        if pos != bytes.len() {
            return Err(invalid_data("trailing bytes in delta snapshot"));
        }
        Ok(Self {
            base_built_unix_sec,
            base_entry_count,
            base_header_checksum,
            deleted_ranges,
            single_deletes,
            live_entries,
        })
    }
}

/// Promote sparse sorted `deleted_singles` to a dense 1-bit-per-entry bitmap only above this threshold
/// so normal live churn uses ~60 KiB instead of eagerly allocating a 5.6 MiB bitmap on the first delete!
const DELETE_BITMAP_THRESHOLD: usize = 65_536;

#[derive(Clone, Default)]
pub struct DeltaOverlay {
    /// Sorted, merged, non-overlapping deleted base directory subtrees `[start, end)`.
    pub deleted_ranges: Vec<(u32, u32)>,
    /// Sorted single-entry deletions while sparse (<= `DELETE_BITMAP_THRESHOLD`).
    pub(super) deleted_singles: Vec<u32>,
    /// Dense 1-bit-per-base-entry copy-on-write bitmap promoted ONLY under heavy (>65K) single-entry deletion churn.
    pub(super) deleted_bits: Arc<Vec<u64>>,
    /// Exact deduplicated count of deleted base entries.
    pub(super) deleted_exact: u64,
    /// Number of single-entry base deletions (for compaction dirty heuristic).
    pub(super) single_deletes: usize,
    /// Active live entries that shadow an existing single base entry (`EXT_FLAG_SHADOWS_BASE`),
    /// avoiding double-counting modified files in `dirty_count()`.
    pub shadowed_base: usize,
    /// Active live directory entries created solely by `refresh_surviving_dirs_metadata`
    /// (`EXT_FLAG_PARENT_MTIME_ONLY`), avoiding 2x-3x dirty inflation when files change inside dirs.
    pub parent_mtime_only_dirs: usize,
    pub added: Vec<LiveEntry>,
    pub(super) free_slots: Vec<usize>,
    /// O(1) running count of live entries (`le.alive == true`).
    pub alive_count: u64,
    /// Ordered live path -> `added` index map: supports both point lookups and zero-rebuild
    /// `O(log L + K)` subtree range scans without invalidating/resorting under heavy file churn.
    pub path_to_added: BTreeMap<Arc<str>, u32>,
    /// Live directories only (`alive && is_dir`), keeping `vouch_for` `O(log D_live)` instead of `O(L)`.
    pub live_dirs: BTreeMap<Arc<str>, u32>,
    pub live_events_total: u64,
    /// Some live name is not valid UTF-8, so its stored path is only an approximation.
    pub has_lossy_paths: bool,
    pub(super) kids: std::sync::OnceLock<Arc<FxHashMap<Box<str>, Vec<u32>>>>,
    pub(super) nonempty: std::sync::OnceLock<Arc<rustc_hash::FxHashSet<u32>>>,
    /// Which names `dupe:` counts differently than the index file does, ignoring case and not. Kept up
    /// to date from the first `dupe:` on; before that it costs nothing.
    name_dupes: [crate::search::LiveDupeCell; 2],
    /// Incremental live changes for `sizedupe:` (`0`) and `dmdupe:` (`1`).
    col_dupes: [crate::search::LiveColDupeCell; 2],
}

pub struct SubtreeIter<'a>(Option<btree_map::Range<'a, Arc<str>, u32>>);

impl Iterator for SubtreeIter<'_> {
    type Item = u32;
    #[inline]
    fn next(&mut self) -> Option<u32> {
        self.0.as_mut()?.next().map(|(_, &idx)| idx)
    }
}

#[inline]
fn btree_subtree_range<'a>(
    map: &'a BTreeMap<Arc<str>, u32>,
    dir: &str,
) -> Option<btree_map::Range<'a, Arc<str>, u32>> {
    if dir.is_empty() || map.is_empty() {
        return None;
    }
    if dir == "/" && !cfg!(windows) {
        return Some(map.range::<str, _>((Bound::Excluded("/"), Bound::Unbounded)));
    }
    let t = dir.trim_end_matches('/');
    // `b'/' + 1 == b'0'`, so `[t/, t0)` is the exact half-open byte range of strict descendants!
    if t.len() < 510 {
        let mut lo_buf = [0u8; 512];
        let mut hi_buf = [0u8; 512];
        lo_buf[..t.len()].copy_from_slice(t.as_bytes());
        lo_buf[t.len()] = b'/';
        hi_buf[..t.len()].copy_from_slice(t.as_bytes());
        hi_buf[t.len()] = b'0';
        let lo = unsafe { std::str::from_utf8_unchecked(&lo_buf[..t.len() + 1]) };
        let hi = unsafe { std::str::from_utf8_unchecked(&hi_buf[..t.len() + 1]) };
        Some(map.range::<str, _>((Bound::Included(lo), Bound::Excluded(hi))))
    } else {
        let lo = format!("{t}/");
        let hi = format!("{t}0");
        Some(map.range::<str, _>((Bound::Included(lo.as_str()), Bound::Excluded(hi.as_str()))))
    }
}

/// Zero-allocation monotonic ascending cursor over `DeltaOverlay` deletions in `[lo, hi)`.
///
/// Replaces two `O(log D)` binary searches per entry with `O(1)` amortized pointer advances
/// — and becomes a single predicted-not-taken branch on chunks with zero overlapping deletions.
pub struct DeletionCursor<'a> {
    delta: &'a DeltaOverlay,
    active: bool,
    range_idx: usize,
    single_idx: usize,
}

impl<'a> DeletionCursor<'a> {
    #[inline]
    pub fn new_for_range(delta: &'a DeltaOverlay, lo: u32, hi: u32) -> Self {
        let active = delta.has_deletions_in_range(lo, hi);
        if !active {
            return Self {
                delta,
                active: false,
                range_idx: 0,
                single_idx: 0,
            };
        }
        let range_idx = delta.deleted_ranges.partition_point(|&(_, end)| end <= lo);
        let single_idx = if delta.deleted_bits.is_empty() {
            delta.deleted_singles.partition_point(|&x| x < lo)
        } else {
            0
        };
        Self {
            delta,
            active: true,
            range_idx,
            single_idx,
        }
    }

    #[inline(always)]
    pub fn has_any(&self) -> bool {
        self.active
    }

    /// True ONLY if the entire subtree rooted at `dir_id` was removed (`dir_id` non-decreasing).
    #[inline(always)]
    pub fn is_subtree_deleted_asc(&mut self, dir_id: u32) -> bool {
        if !self.active || self.delta.deleted_ranges.is_empty() {
            return false;
        }
        let ranges = &self.delta.deleted_ranges;
        while self.range_idx < ranges.len() && ranges[self.range_idx].1 <= dir_id {
            self.range_idx += 1;
        }
        self.range_idx < ranges.len() && dir_id >= ranges[self.range_idx].0
    }

    /// True if any entry in 128-entry column block `bi` (`[bi*128, bi*128 + 128)`) is deleted.
    /// Caller must pass non-decreasing `bi`. Fast-skips clean blocks via a single OR of two `u64`
    /// words when `deleted_bits` is active and `deleted_ranges` do not overlap the block.
    #[inline(always)]
    pub fn block128_has_deletions_asc(&mut self, bi: usize) -> bool {
        if !self.active {
            return false;
        }
        let b_lo = (bi << COL_BLOCK_SHIFT) as u32;
        let b_hi = b_lo.saturating_add(COL_BLOCK_SIZE as u32);
        let ranges = &self.delta.deleted_ranges;
        while self.range_idx < ranges.len() && ranges[self.range_idx].1 <= b_lo {
            self.range_idx += 1;
        }
        if self.range_idx < ranges.len() && ranges[self.range_idx].0 < b_hi {
            return true;
        }
        if !self.delta.deleted_bits.is_empty() {
            let w0 = bi << 1;
            let bits = &self.delta.deleted_bits;
            let lo_word = bits.get(w0).copied().unwrap_or(0);
            let hi_word = bits.get(w0 + 1).copied().unwrap_or(0);
            return (lo_word | hi_word) != 0;
        }
        let singles = &self.delta.deleted_singles;
        while self.single_idx < singles.len() && singles[self.single_idx] < b_lo {
            self.single_idx += 1;
        }
        self.single_idx < singles.len() && singles[self.single_idx] < b_hi
    }

    /// True if `id` is deleted (`id` must be monotonically non-decreasing `>= lo`).
    #[inline(always)]
    pub fn is_deleted_asc(&mut self, id: u32) -> bool {
        if !self.active {
            return false;
        }
        if !self.delta.deleted_bits.is_empty() {
            return self.delta.is_base_deleted(id);
        }
        if self.is_subtree_deleted_asc(id) {
            return true;
        }
        let singles = &self.delta.deleted_singles;
        while self.single_idx < singles.len() && singles[self.single_idx] < id {
            self.single_idx += 1;
        }
        self.single_idx < singles.len() && singles[self.single_idx] == id
    }
}

impl DeltaOverlay {
    fn kids_map(&self) -> &FxHashMap<Box<str>, Vec<u32>> {
        self.kids.get_or_init(|| {
            let mut m: FxHashMap<Box<str>, Vec<u32>> = FxHashMap::default();
            for (i, le) in self.added.iter().enumerate() {
                if le.alive && le.full_path.as_ref() != "/" {
                    let p = le.parent_path();
                    if let Some(v) = m.get_mut(p) {
                        v.push(i as u32);
                    } else {
                        m.insert(p.into(), vec![i as u32]);
                    }
                }
            }
            Arc::new(m)
        })
    }

    #[inline]
    pub fn dirty_count(&self) -> usize {
        (self.single_deletes + self.alive_count as usize)
            .saturating_sub(self.shadowed_base + self.parent_mtime_only_dirs)
            + self.deleted_ranges.len() * 16
    }

    /// Actionable dirty count excluding delta changes belonging to currently offline roots.
    pub fn dirty_count_excluding_roots(
        &self,
        roots: &[crate::format::RootMeta],
        base_entry_count: u32,
        excluded: &[String],
    ) -> usize {
        if excluded.is_empty() || roots.is_empty() || self.dirty_count() == 0 {
            return self.dirty_count();
        }
        let excluded_flags: Vec<bool> = roots
            .iter()
            .map(|r| excluded.iter().any(|ex| ex == &r.path))
            .collect();
        if !excluded_flags.iter().any(|&b| b) {
            return self.dirty_count();
        }
        if excluded_flags.iter().all(|&b| b) {
            return 0;
        }
        let mut singles_online = 0usize;
        let mut ranges_online = 0usize;
        for (ri, r) in roots.iter().enumerate() {
            if excluded_flags[ri] {
                continue;
            }
            let lo = r.entry_id;
            let hi = roots
                .get(ri + 1)
                .map_or(base_entry_count, |nr| nr.entry_id)
                .max(lo);
            if lo >= hi {
                continue;
            }
            ranges_online += self.deleted_ranges.partition_point(|&(s, _)| s < hi)
                - self.deleted_ranges.partition_point(|&(s, _)| s < lo);
            if self.deleted_bits.is_empty() {
                singles_online += self.deleted_singles.partition_point(|&id| id < hi)
                    - self.deleted_singles.partition_point(|&id| id < lo);
            } else {
                let end = hi.min((self.deleted_bits.len() * 64) as u32);
                if lo < end {
                    let w0 = (lo as usize) >> 6;
                    let w1 = ((end - 1) as usize) >> 6;
                    for wi in w0..=w1 {
                        let mut bits = self.deleted_bits[wi];
                        if wi == w0 {
                            bits &= u64::MAX << (lo & 63);
                        }
                        if wi == w1 {
                            bits &= u64::MAX >> (63 - ((end - 1) & 63));
                        }
                        while bits != 0 {
                            let id = (wi * 64 + bits.trailing_zeros() as usize) as u32;
                            if !self.is_subtree_deleted(id) {
                                singles_online += 1;
                            }
                            bits &= bits - 1;
                        }
                    }
                }
            }
        }
        let mut alive_online = 0usize;
        let mut shadowed_online = 0usize;
        let mut pmo_online = 0usize;
        for le in &self.added {
            if !le.alive {
                continue;
            }
            if super::deepest_root_idx_for_str(roots, &le.full_path)
                .is_some_and(|ri| excluded_flags[ri])
            {
                continue;
            }
            alive_online += 1;
            if (le.ext_raw & EXT_FLAG_SHADOWS_BASE) != 0 {
                shadowed_online += 1;
            }
            if le.is_dir && (le.ext_raw & EXT_FLAG_PARENT_MTIME_ONLY) != 0 {
                pmo_online += 1;
            }
        }
        (singles_online + alive_online).saturating_sub(shadowed_online + pmo_online)
            + ranges_online * 16
    }

    /// Stream this overlay directly to `path` bound to `base`'s header identity without
    /// allocating a `String` or `DeltaLiveRecord` per live row.
    pub fn write_to_file_for_base(&self, base: &MmapIndex, path: &Path) -> io::Result<()> {
        let mut w = open_delta_snap_writer(path)?;
        let n_singles: u64 = if self.deleted_bits.is_empty() {
            self.deleted_singles.len() as u64
        } else {
            let mut cnt = 0u64;
            for (wi, &word) in self.deleted_bits.iter().enumerate() {
                let mut bits = word;
                while bits != 0 {
                    let id = (wi * 64 + bits.trailing_zeros() as usize) as u32;
                    if !self.is_subtree_deleted(id) {
                        cnt += 1;
                    }
                    bits &= bits - 1;
                }
            }
            cnt
        };
        let n_live = self
            .path_to_added
            .values()
            .filter(|&&idx| self.added[idx as usize].alive)
            .count() as u64;
        write_delta_snap_header(
            &mut w,
            base.header().built_unix_sec,
            base.header().entry_count,
            base.header().checksum,
            self.deleted_ranges.len() as u64,
            n_singles,
            n_live,
        )?;
        for &(lo, hi) in &self.deleted_ranges {
            w.write_all(&lo.to_le_bytes())?;
            w.write_all(&hi.to_le_bytes())?;
        }
        if self.deleted_bits.is_empty() {
            for &id in &self.deleted_singles {
                w.write_all(&id.to_le_bytes())?;
            }
        } else {
            for (wi, &word) in self.deleted_bits.iter().enumerate() {
                let mut bits = word;
                while bits != 0 {
                    let id = (wi * 64 + bits.trailing_zeros() as usize) as u32;
                    if !self.is_subtree_deleted(id) {
                        w.write_all(&id.to_le_bytes())?;
                    }
                    bits &= bits - 1;
                }
            }
        }
        for &idx in self.path_to_added.values() {
            let le = &self.added[idx as usize];
            if le.alive {
                write_delta_live_record(
                    &mut w,
                    le.full_path.as_bytes(),
                    le.is_dir,
                    le.is_symlink,
                    le.size,
                    le.mtime_sec,
                )?;
            }
        }
        w.flush()
    }

    pub fn live_children_indices(&self, dir: &str) -> &[u32] {
        self.kids_map().get(dir).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn live_children(&self, dir: &str) -> impl Iterator<Item = &LiveEntry> {
        self.live_children_indices(dir)
            .iter()
            .map(|&i| &self.added[i as usize])
    }

    /// Zero-rebuild `O(log L + K)` iterator of `alive` indices strictly under `dir`.
    #[inline]
    pub fn live_in_subtree(&self, dir: &str) -> SubtreeIter<'_> {
        SubtreeIter(btree_subtree_range(&self.path_to_added, dir))
    }

    /// Zero-rebuild `O(log D_live + K)` iterator of live directory indices strictly under `dir`.
    #[inline]
    pub fn live_dirs_in_subtree(&self, dir: &str) -> SubtreeIter<'_> {
        SubtreeIter(btree_subtree_range(&self.live_dirs, dir))
    }

    pub fn live_nonempty(&self, base: &MmapIndex) -> &rustc_hash::FxHashSet<u32> {
        self.nonempty.get_or_init(|| {
            Arc::new(
                self.kids_map()
                    .iter()
                    .filter(|(_, v)| !v.is_empty())
                    .filter_map(|(parent, _)| base.resolve_dir_id(parent))
                    .collect(),
            )
        })
    }

    #[inline]
    fn invalidate_caches(&mut self) {
        self.kids.take();
        self.nonempty.take();
    }

    #[inline(always)]
    pub fn has_deletions(&self) -> bool {
        self.deleted_exact > 0
    }

    #[inline(always)]
    pub fn is_base_deleted(&self, id: u32) -> bool {
        if self.deleted_exact == 0 {
            return false;
        }
        if !self.deleted_bits.is_empty() {
            return self
                .deleted_bits
                .get((id as usize) >> 6)
                .is_some_and(|&w| ((w >> (id & 63)) & 1) != 0);
        }
        self.is_subtree_deleted(id)
            || (!self.deleted_singles.is_empty() && self.deleted_singles.binary_search(&id).is_ok())
    }

    /// True ONLY if the entire subtree rooted at `dir_id` was actually removed (not merely touched).
    #[inline]
    pub fn is_subtree_deleted(&self, dir_id: u32) -> bool {
        if self.deleted_ranges.is_empty() {
            return false;
        }
        let idx = self.deleted_ranges.partition_point(|&(lo, _)| lo <= dir_id);
        idx > 0 && dir_id < self.deleted_ranges[idx - 1].1
    }

    /// True if ANY base entry in `[lo, hi)` is marked deleted (O(log D) while sparse, fast word scan if dense).
    #[inline]
    pub fn has_deletions_in_range(&self, lo: u32, hi: u32) -> bool {
        if self.deleted_exact == 0 || lo >= hi {
            return false;
        }
        if !self.deleted_ranges.is_empty() {
            let idx = self.deleted_ranges.partition_point(|&(_, end)| end <= lo);
            if idx < self.deleted_ranges.len() && self.deleted_ranges[idx].0 < hi {
                return true;
            }
        }
        if !self.deleted_bits.is_empty() {
            let end = hi.min((self.deleted_bits.len() * 64) as u32);
            if lo >= end {
                return false;
            }
            let w0 = (lo as usize) >> 6;
            let w1 = ((end - 1) as usize) >> 6;
            if w0 == w1 {
                let b0 = lo & 63;
                let b1 = (end - 1) & 63;
                let mask = (u64::MAX << b0) & (u64::MAX >> (63 - b1));
                return (self.deleted_bits[w0] & mask) != 0;
            }
            if (self.deleted_bits[w0] & (u64::MAX << (lo & 63))) != 0 {
                return true;
            }
            if self.deleted_bits[w0 + 1..w1].iter().any(|&w| w != 0) {
                return true;
            }
            let b1 = (end - 1) & 63;
            return (self.deleted_bits[w1] & (u64::MAX >> (63 - b1))) != 0;
        }
        let idx = self.deleted_singles.partition_point(|&id| id < lo);
        idx < self.deleted_singles.len() && self.deleted_singles[idx] < hi
    }

    #[inline(always)]
    pub fn deleted_approx_count(&self) -> u64 {
        self.deleted_exact
    }

    /// Visit every deleted base entry ID (`< entry_count`) exactly once.
    pub fn for_each_deleted_base_id(&self, entry_count: u32, mut f: impl FnMut(u32)) {
        if self.deleted_exact == 0 {
            return;
        }
        if !self.deleted_bits.is_empty() {
            for (wi, &word) in self.deleted_bits.iter().enumerate() {
                let mut w = word;
                let base = (wi as u32) << 6;
                while w != 0 {
                    let tz = w.trailing_zeros();
                    let id = base + tz;
                    if id < entry_count {
                        f(id);
                    }
                    w &= w - 1;
                }
            }
            return;
        }
        for &(lo, hi) in &self.deleted_ranges {
            let end = hi.min(entry_count);
            for id in lo..end {
                f(id);
            }
        }
        for &id in &self.deleted_singles {
            if id < entry_count {
                f(id);
            }
        }
    }

    #[inline]
    pub fn cursor_for_range(&self, lo: u32, hi: u32) -> DeletionCursor<'_> {
        DeletionCursor::new_for_range(self, lo, hi)
    }

    pub(crate) fn name_dupes(&self, match_case: bool) -> &crate::search::LiveDupeCell {
        &self.name_dupes[usize::from(match_case)]
    }

    pub(crate) fn col_dupes(&self, is_mtime: bool) -> &crate::search::LiveColDupeCell {
        &self.col_dupes[usize::from(is_mtime)]
    }

    #[inline]
    pub(super) fn note_col_slot(&mut self, slot: usize) {
        let slots = self.added.len();
        for cell in &mut self.col_dupes {
            cell.note_slot(slot as u32, slots);
        }
    }

    /// `added[slot]` came, went, or now holds another entry.
    #[inline]
    pub(super) fn note_slot(&mut self, slot: usize) {
        let slots = self.added.len();
        for cell in &mut self.name_dupes {
            cell.note_slot(slot as u32, slots);
        }
        for cell in &mut self.col_dupes {
            cell.note_slot(slot as u32, slots);
        }
    }

    /// Base entries `[lo, hi)` are about to be deleted.
    fn note_range_deletion(&mut self, lo: u32, hi: u32) {
        /// Past this many entries, some of them gone already, `dupe:` starts over instead.
        const MAX_WALK: u32 = 65_536;
        if !self.name_dupes.iter_mut().any(|c| c.is_watching())
            && !self.col_dupes.iter_mut().any(|c| c.is_watching())
        {
            return;
        }
        if !self.has_deletions_in_range(lo, hi) {
            for cell in &mut self.name_dupes {
                cell.note_deleted(lo, hi);
            }
            for cell in &mut self.col_dupes {
                cell.note_deleted(lo, hi);
            }
        } else if hi - lo <= MAX_WALK {
            let fresh: Vec<u32> = (lo..hi).filter(|&id| !self.is_base_deleted(id)).collect();
            for run in fresh.chunk_by(|a, b| a + 1 == *b) {
                let (r_lo, r_hi) = (run[0], run[run.len() - 1] + 1);
                for cell in &mut self.name_dupes {
                    cell.note_deleted(r_lo, r_hi);
                }
                for cell in &mut self.col_dupes {
                    cell.note_deleted(r_lo, r_hi);
                }
            }
        } else {
            self.name_dupes = Default::default();
            self.col_dupes = Default::default();
        }
    }

    #[inline]
    fn set_deleted_bit(&mut self, i: usize) -> bool {
        let w = i >> 6;
        let bit = 1u64 << (i & 63);
        let bits = Arc::make_mut(&mut self.deleted_bits);
        let fresh = (bits[w] & bit) == 0;
        if fresh {
            bits[w] |= bit;
            self.deleted_exact += 1;
        }
        fresh
    }

    fn promote_to_bitmap(&mut self, entry_count: usize) {
        let words = entry_count.div_ceil(64);
        if self.deleted_bits.len() < words {
            Arc::make_mut(&mut self.deleted_bits).resize(words, 0);
        }
        self.deleted_exact = 0;
        let ranges = self.deleted_ranges.clone();
        for (lo, hi) in ranges {
            self.set_bits_range(lo, hi, entry_count);
        }
        for id in std::mem::take(&mut self.deleted_singles) {
            if (id as usize) < entry_count {
                self.set_deleted_bit(id as usize);
            }
        }
    }

    fn set_bits_range(&mut self, lo: u32, hi: u32, entry_count: usize) {
        let mut cur = lo as usize;
        let end = hi.min(entry_count as u32) as usize;
        while cur < end && (cur & 63) != 0 {
            self.set_deleted_bit(cur);
            cur += 1;
        }
        if cur + 64 <= end {
            let bits = Arc::make_mut(&mut self.deleted_bits);
            while cur + 64 <= end {
                let w = cur >> 6;
                let prev = bits[w];
                if prev != u64::MAX {
                    self.deleted_exact += (64 - prev.count_ones()) as u64;
                    bits[w] = u64::MAX;
                }
                cur += 64;
            }
        }
        while cur < end {
            self.set_deleted_bit(cur);
            cur += 1;
        }
    }

    pub(super) fn mark_id_deleted(&mut self, id: u32, entry_count: usize) -> bool {
        let fresh = self.record_id_deleted(id, entry_count);
        if fresh {
            for cell in &mut self.name_dupes {
                cell.note_deleted(id, id + 1);
            }
            for cell in &mut self.col_dupes {
                cell.note_deleted(id, id + 1);
            }
        }
        fresh
    }

    fn record_id_deleted(&mut self, id: u32, entry_count: usize) -> bool {
        if (id as usize) >= entry_count {
            return false;
        }
        if !self.deleted_bits.is_empty() {
            let fresh = self.set_deleted_bit(id as usize);
            if fresh {
                self.single_deletes += 1;
            }
            return fresh;
        }
        if self.is_subtree_deleted(id) {
            return false;
        }
        if let Err(pos) = self.deleted_singles.binary_search(&id) {
            self.deleted_singles.insert(pos, id);
            self.deleted_exact += 1;
            self.single_deletes += 1;
            if self.deleted_singles.len() > DELETE_BITMAP_THRESHOLD {
                self.promote_to_bitmap(entry_count);
            }
            return true;
        }
        false
    }

    pub(super) fn mark_range_deleted(&mut self, lo: u32, hi: u32, entry_count: usize) {
        let hi = hi.min(entry_count as u32);
        if lo >= hi {
            return;
        }
        self.note_range_deletion(lo, hi);
        // Splice only the existing ranges that touch `[lo, hi)`.
        let i = self.deleted_ranges.partition_point(|&(_, b)| b < lo);
        let j = i + self.deleted_ranges[i..].partition_point(|&(a, _)| a <= hi);
        let (mut a, mut b, mut old) = (lo, hi, 0u64);
        for &(x, y) in &self.deleted_ranges[i..j] {
            a = a.min(x);
            b = b.max(y);
            old += (y - x) as u64;
        }
        self.deleted_ranges.splice(i..j, [(a, b)]);
        let grown = (b - a) as u64 - old;

        if !self.deleted_bits.is_empty() {
            let prev_exact = self.deleted_exact;
            self.set_bits_range(lo, hi, entry_count);
            let newly_set = self.deleted_exact.saturating_sub(prev_exact);
            let absorbed = grown.saturating_sub(newly_set) as usize;
            self.single_deletes = self.single_deletes.saturating_sub(absorbed);
        } else {
            // Drop any single deletes now subsumed by `[lo, hi)` and recompute exact count cleanly.
            let lo_pos = self.deleted_singles.partition_point(|&x| x < lo);
            let hi_pos = self.deleted_singles.partition_point(|&x| x < hi);
            let removed = hi_pos - lo_pos;
            if removed > 0 {
                self.deleted_singles.drain(lo_pos..hi_pos);
                self.single_deletes = self.single_deletes.saturating_sub(removed);
            }
            self.deleted_exact = self.deleted_exact + grown - removed as u64;
        }
    }

    #[inline]
    pub(super) fn retire_live_slot(&mut self, idx: usize) {
        if self.added[idx].alive {
            if (self.added[idx].ext_raw & EXT_FLAG_SHADOWS_BASE) != 0 {
                self.shadowed_base = self.shadowed_base.saturating_sub(1);
                self.added[idx].ext_raw &= !EXT_FLAG_SHADOWS_BASE;
            }
            if self.added[idx].is_dir && (self.added[idx].ext_raw & EXT_FLAG_PARENT_MTIME_ONLY) != 0
            {
                self.parent_mtime_only_dirs = self.parent_mtime_only_dirs.saturating_sub(1);
                self.added[idx].ext_raw &= !EXT_FLAG_PARENT_MTIME_ONLY;
            }
            let parent_became_empty = if let Some(arc) = self.kids.get_mut() {
                let p = self.added[idx].parent_path();
                if let Some(v) = Arc::make_mut(arc).get_mut(p) {
                    v.retain(|&x| x != idx as u32);
                    v.is_empty()
                } else {
                    true
                }
            } else {
                true
            };
            if parent_became_empty {
                self.nonempty.take();
            }
            self.added[idx].alive = false;
            self.alive_count = self.alive_count.saturating_sub(1);
            let p = self.added[idx].full_path.as_ref();
            self.path_to_added.remove(p);
            if self.added[idx].is_dir {
                self.live_dirs.remove(p);
            }
            self.free_slots.push(idx);
            self.note_slot(idx);
        }
    }

    /// Retire all live entries strictly beneath `dir` in `O(log L + K)` via `BTreeMap` range lookup,
    /// except those at or under an indexed root nested in `dir`, which belong to that root.
    pub(super) fn retire_live_subtree_excluding_roots(&mut self, dir: &str, roots: &[RootMeta]) {
        if self.alive_count == 0 {
            return;
        }
        let mut victims: Vec<u32> = self.live_in_subtree(dir).collect();
        let nested: Vec<&str> = roots
            .iter()
            .map(|r| r.path.as_str())
            .filter(|r| crate::paths::str_is_strictly_under(r, dir))
            .collect();
        if !nested.is_empty() {
            victims.retain(|&idx| {
                let p = self.added[idx as usize].full_path.as_ref();
                !nested.iter().any(|r| str_is_under_dir(p, r))
            });
        }
        if victims.is_empty() {
            return;
        }
        if !nested.is_empty() {
            // A surviving root may hang off a folder retired here: rebuild the child map instead.
            self.invalidate_caches();
        }
        // Drop whole `kids` keys for `dir` and any live subdirectories beneath `dir` first
        // so retiring `K` siblings inside `dir` is `O(K)` instead of `O(K^2)` `Vec::retain`!
        if let Some(arc) = self.kids.get_mut() {
            let map = Arc::make_mut(arc);
            map.remove(dir);
            for &idx in &victims {
                let le = &self.added[idx as usize];
                if le.is_dir {
                    map.remove(le.full_path.as_ref());
                }
            }
            self.nonempty.take();
        }
        for idx in victims {
            self.retire_live_slot(idx as usize);
        }
    }

    /// Reclaim dead (`!alive`) temp-file churn if disk compaction failed.
    pub fn compact_dead_added(&mut self) {
        self.invalidate_caches();
        if self.added.len() as u64 == self.alive_count {
            return;
        }
        // Every entry gets another slot.
        self.name_dupes = Default::default();
        self.col_dupes = Default::default();
        let old = std::mem::take(&mut self.added);
        self.free_slots.clear();
        self.path_to_added.clear();
        self.live_dirs.clear();
        self.alive_count = 0;
        self.shadowed_base = 0;
        self.parent_mtime_only_dirs = 0;
        for le in old {
            if le.alive {
                let idx = self.added.len() as u32;
                self.path_to_added.insert(Arc::clone(&le.full_path), idx);
                if le.is_dir {
                    self.live_dirs.insert(Arc::clone(&le.full_path), idx);
                    if (le.ext_raw & EXT_FLAG_PARENT_MTIME_ONLY) != 0 {
                        self.parent_mtime_only_dirs += 1;
                    }
                }
                if (le.ext_raw & EXT_FLAG_SHADOWS_BASE) != 0 {
                    self.shadowed_base += 1;
                }
                self.added.push(le);
                self.alive_count += 1;
            }
        }
    }
}
