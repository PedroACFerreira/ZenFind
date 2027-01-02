//! Directory freshness vouching (`LiveWatcher::vouch_for*`, `Exempt`, `Unvouched`) and rank bitset helpers.

use std::path::Path;
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::Ordering;
#[cfg(unix)]
use std::time::Instant;

#[cfg(unix)]
use rayon::prelude::*;

use crate::index::{LiveIndex, MmapIndex};
#[cfg(unix)]
use crate::paths::{MetadataExt, OsStrExt};
#[cfg(unix)]
use crate::scanner::{has_unindexed_below, is_excluded_path};

#[allow(unused_imports)]
use super::{
    LiveWatcher, VERIFY_BUDGET, WatcherMode, bytes_matches_user_watch_skip, bytes_slash_depth,
    is_watch_skipped_dir_name,
};

impl LiveWatcher {
    /// Empty if the live index lists exactly what is under `canon_dir` on disk right now, otherwise the
    /// folders in the way. `None` when that cannot be told at all.
    ///
    /// Waits for queued events first, then requires every folder below `canon_dir` to be either
    /// watched live or provably unchanged since the scan (same timestamps, older than the scan). That covers build/cache folders and folders beyond the watch cap, which get no events.
    pub fn vouch_for(
        &self,
        canon_dir: &Path,
        live: &LiveIndex,
        exempt: &Exempt,
    ) -> Option<Vec<Unvouched>> {
        self.vouch_for_depth(canon_dir, live, exempt, None)
    }

    pub fn vouch_for_depth(
        &self,
        canon_dir: &Path,
        live: &LiveIndex,
        exempt: &Exempt,
        max_depth: Option<usize>,
    ) -> Option<Vec<Unvouched>> {
        if !self.sync() {
            return None;
        }
        self.vouch_for_depth_synced(canon_dir, live, exempt, max_depth)
    }

    /// Same as `vouch_for_depth`, assuming the caller already completed a barrier `self.sync()`
    /// across the batch of directories being checked (`B5`).
    pub fn vouch_for_depth_synced(
        &self,
        canon_dir: &Path,
        live: &LiveIndex,
        exempt: &Exempt,
        max_depth: Option<usize>,
    ) -> Option<Vec<Unvouched>> {
        self.vouch_for_depth_synced_detailed(canon_dir, live, exempt, max_depth)
            .ok()
    }

    /// Detailed variant of [`Self::vouch_for_depth_synced`] distinguishing `VERIFY_BUDGET` exhaustion
    /// from offline/unwatched/catching-up states.
    ///
    /// See [`WatcherMode::is_vouchable`].
    #[cfg(not(unix))]
    pub fn vouch_for_depth_synced_detailed(
        &self,
        _canon_dir: &Path,
        _live: &LiveIndex,
        _exempt: &Exempt,
        _max_depth: Option<usize>,
    ) -> Result<Vec<Unvouched>, VouchError> {
        Err(VouchError::UnwatchedOrOffline)
    }

    /// Detailed variant of [`Self::vouch_for_depth_synced`] distinguishing `VERIFY_BUDGET` exhaustion
    /// from offline/unwatched/catching-up states.
    #[cfg(unix)]
    pub fn vouch_for_depth_synced_detailed(
        &self,
        canon_dir: &Path,
        live: &LiveIndex,
        exempt: &Exempt,
        max_depth: Option<usize>,
    ) -> Result<Vec<Unvouched>, VouchError> {
        let trusted = || {
            self.kind.is_vouchable()
                && self.st.is_active()
                && self.is_armed()
                && !self.st.blind.load(Ordering::Acquire)
                && !self.st.catching_up.load(Ordering::Acquire)
        };
        let canon = canon_dir.to_str().ok_or(VouchError::UnwatchedOrOffline)?;
        if !trusted() || is_excluded_path(canon) || has_unindexed_below(canon) {
            return Err(VouchError::UnwatchedOrOffline);
        }
        let dir_meta =
            std::fs::symlink_metadata(canon_dir).map_err(|_| VouchError::UnwatchedOrOffline)?;
        if !dir_meta.is_dir() || !trusted() {
            return Err(VouchError::UnwatchedOrOffline);
        }
        let (base, delta) = live.snapshot_state();
        let root = base
            .roots
            .iter()
            .filter(|r| crate::paths::str_is_under_dir(canon, &r.path))
            .max_by_key(|r| r.path.len())
            .ok_or(VouchError::UnwatchedOrOffline)?;
        // A root nested below `canon` has directory ranks of its own, which the one range checked here
        // does not cover.
        if base
            .roots
            .iter()
            .any(|r| crate::paths::str_is_strictly_under(&r.path, canon))
        {
            return Err(VouchError::UnwatchedOrOffline);
        }
        let root_meta =
            std::fs::symlink_metadata(&root.path).map_err(|_| VouchError::UnwatchedOrOffline)?;
        let root_live_dev = root_meta.dev();
        #[cfg(target_os = "linux")]
        let elsewhere = dir_meta.dev() != root_live_dev;
        #[cfg(not(target_os = "linux"))]
        let elsewhere = crate::scanner::is_other_drive(&root_meta, &dir_meta, canon_dir);
        if elsewhere || (root.dev_id != 0 && root_live_dev != root.dev_id) {
            return Err(VouchError::UnwatchedOrOffline);
        }
        // Any nested `.snapshots`, `timeshift-btrfs`, or `.zfn.tmp.*` below `canon` makes the index
        // incomplete for `find`/`fd` unless that entry has already been removed.
        let skipped_present = |sp: &String| {
            crate::paths::str_is_under_dir(sp, canon) && std::fs::symlink_metadata(sp).is_ok()
        };
        if base
            .roots
            .iter()
            .flat_map(|r| &r.skipped_paths)
            .any(skipped_present)
            || self
                .st
                .live_skipped_paths
                .lock()
                .is_ok_and(|g| g.iter().any(skipped_present))
        {
            return Err(VouchError::UnwatchedOrOffline);
        }
        let canon_skip = canon.trim_end_matches('/').len();
        // Scoped catch-up check: if an oversized subtree missed inline walking, ONLY queries
        // overlapping that specific subtree fall back — all sibling projects stay 100% live!
        let overlaps_dirty = |dp: &String| -> bool {
            if crate::paths::str_is_under_dir(canon, dp) {
                return true;
            }
            if crate::paths::str_is_under_dir(dp, canon) {
                if let Some(m) = max_depth
                    && dp[canon_skip..].bytes().filter(|&b| b == b'/').count() > m
                {
                    return false;
                }
                if !exempt.filters(dp, canon_skip) && !exempt.prunes(dp, canon_skip) {
                    return true;
                }
            }
            false
        };
        if [
            &self.st.dirty_subtrees,
            &self.st.catching_up_subtrees,
            &self.st.unverified_roots,
        ]
        .into_iter()
        .any(|mtx| mtx.lock().map_or(true, |g| g.iter().any(overlaps_dirty)))
        {
            return Err(VouchError::UnwatchedOrOffline);
        }
        if delta.has_lossy_paths {
            let self_lossy = delta
                .path_to_added
                .get(canon)
                .is_some_and(|&i| delta.added[i as usize].full_path.contains('\u{fffd}'));
            if self_lossy
                || delta
                    .live_in_subtree(canon)
                    .any(|i| delta.added[i as usize].full_path.contains('\u{fffd}'))
            {
                return Err(VouchError::UnwatchedOrOffline);
            }
        }
        if self.kind == WatcherMode::Fanotify {
            #[cfg(unix)]
            let uid_zero = unsafe { libc::geteuid() == 0 };
            #[cfg(not(unix))]
            let uid_zero = false;
            return (self.st.all_drives && uid_zero)
                .then(Vec::new)
                .ok_or(VouchError::UnwatchedOrOffline);
        }

        let root_id_opt = base
            .resolve_dir_id(canon)
            .filter(|&id| !delta.is_subtree_deleted(id));
        let rank_end = |id: u32| base.dir_rank_inclusive(base.subtree_end_of(id) - 1);
        let root_ranks = root_id_opt.map(|rid| (dir_rank(&base, rid), rank_end(rid)));

        let user_watch_skips = self.st.user_watch_skips_snapshot();
        let max_user_skip_depth = user_watch_skips
            .iter()
            .map(|s| bytes_slash_depth(s))
            .max()
            .unwrap_or(0);

        // Copy only the tiny `dir_bits` word slice covering `canon` and check live `extra_dirs`
        // so `watched_snap` read lock is dropped in microseconds!
        let mut in_the_way: Vec<Unvouched> = Vec::new();
        let mut canon_known = false;
        let (word_base, local_bits): (usize, Vec<u64>) = {
            let guard = self
                .st
                .watched_snap
                .read()
                .map_err(|_| VouchError::UnwatchedOrOffline)?;
            let snap = guard
                .as_ref()
                .filter(|s| Arc::ptr_eq(&s.base, &base))
                .ok_or(VouchError::UnwatchedOrOffline)?;
            let watched = |id: u32| bit(&snap.dir_bits, dir_rank(&base, id));
            let check_live_dir = |idx: u32, canon_known: &mut bool, out: &mut Vec<Unvouched>| {
                let le = &delta.added[idx as usize];
                let path = le.full_path.as_ref();
                if le.base_dir_id().is_none() && crate::paths::str_is_under_dir(path, canon) {
                    *canon_known |= path == canon;
                    if let Some(m) = max_depth {
                        let rel_depth = path[canon_skip..].bytes().filter(|&b| b == b'/').count();
                        if rel_depth >= m {
                            return;
                        }
                    }
                    if path != canon && exempt.prunes(path, canon_skip) {
                        return;
                    }
                    if (self.kind == WatcherMode::FsEvents
                        && !self.st.is_skipped_below(path.as_bytes(), root.path.len()))
                        || snap.extra_dirs.contains(Path::new(path))
                        || base.resolve_dir_id(path).is_some_and(watched)
                    {
                        return;
                    }
                    if !crate::paths::is_access_ok(Path::new(path), libc::R_OK | libc::X_OK) {
                        out.push(Unvouched::closed(path));
                    } else if !exempt.filters(path, canon_skip) {
                        out.push(Unvouched::unseen(path, canon_skip, &user_watch_skips));
                    }
                }
            };
            if let Some(&self_idx) = delta.live_dirs.get(canon) {
                check_live_dir(self_idx, &mut canon_known, &mut in_the_way);
            }
            for idx in delta.live_dirs_in_subtree(canon) {
                check_live_dir(idx, &mut canon_known, &mut in_the_way);
            }
            match root_ranks {
                Some((r0, r1)) if r0 < r1 => {
                    let wb = r0 >> 6;
                    let we = ((r1 - 1) >> 6).min(snap.dir_bits.len().saturating_sub(1));
                    let slice = if wb <= we && wb < snap.dir_bits.len() {
                        snap.dir_bits[wb..=we].to_vec()
                    } else {
                        Vec::new()
                    };
                    (wb, slice)
                }
                _ => (0, Vec::new()),
            }
        };

        // Folders from the scan: all of them are one contiguous run of directory ranks.
        let Some(root_id) = root_id_opt else {
            return canon_known
                .then_some(in_the_way)
                .ok_or(VouchError::UnwatchedOrOffline);
        };
        let entries = base.entries();
        let root_depth = entries[root_id as usize].depth;
        let depth_cap: Option<u8> = max_depth
            .and_then(|m| (root_depth as usize).checked_add(m))
            .and_then(|d| (d < 255).then_some(d as u8));
        let direct_prefix = canon.trim_end_matches('/');
        let direct_pruned: rustc_hash::FxHashSet<&str> = exempt
            .pruned
            .iter()
            .filter_map(|p| {
                let rel = p.strip_prefix(direct_prefix)?.strip_prefix('/')?;
                (!rel.is_empty() && !rel.contains('/')).then_some(rel)
            })
            .collect();
        let (mut r, end) = root_ranks.unwrap();
        let can_collapse_ignored = exempt.collapse_ignored && exempt.filtered.is_empty();
        let mut ignored_end = 0u32;
        let mut skip_pbuf = Vec::with_capacity(256);
        let mut unwatched: Vec<(u32, u32)> = Vec::new();
        while r < end {
            let rel_word = (r >> 6).saturating_sub(word_base);
            let wval = local_bits.get(rel_word).copied().unwrap_or(0);
            // Jump over runs of watched folders 64 at a time.
            let gaps = !wval >> (r & 63);
            if gaps == 0 {
                r = (r | 63) + 1;
                continue;
            }
            r += gaps.trailing_zeros() as usize;
            if r >= end {
                break;
            }
            let id = base.dirs()[r].entry_id;
            if delta.is_subtree_deleted(id)
                || (id != root_id && depth_cap.is_some_and(|cap| entries[id as usize].depth >= cap))
            {
                r = rank_end(id);
                continue;
            }
            if id != root_id
                && !exempt.pruned.is_empty()
                && let Ok(seg) = std::str::from_utf8(base.name_bytes(id))
                && (exempt.pruned.contains(seg)
                    || (entries[id as usize].depth == root_depth.saturating_add(1)
                        && direct_pruned.contains(seg)))
            {
                r = rank_end(id);
                continue;
            }
            // Collapse `user_watch_skips` subtree roots directly via `subtree_end` into a single
            // `Unvouched` subtree instead of statting thousands of unwatched child folders.
            if can_collapse_ignored && !user_watch_skips.is_empty() {
                let is_user_skip_root = if id == root_id {
                    bytes_matches_user_watch_skip(canon.as_bytes(), &user_watch_skips)
                } else if (entries[id as usize].depth as usize) <= max_user_skip_depth {
                    base.reconstruct_path_bytes(id, &mut skip_pbuf);
                    bytes_matches_user_watch_skip(&skip_pbuf, &user_watch_skips)
                } else {
                    false
                };
                if is_user_skip_root {
                    let raw = if id == root_id {
                        canon.as_bytes()
                    } else {
                        skip_pbuf.as_slice()
                    };
                    let name = String::from_utf8_lossy(raw);
                    if name.contains('\u{fffd}') {
                        return Err(VouchError::UnwatchedOrOffline);
                    }
                    if id == root_id || !exempt.prunes(&name, canon_skip) {
                        let p = Path::new(std::ffi::OsStr::from_bytes(raw));
                        if !crate::paths::is_access_ok(p, libc::R_OK | libc::X_OK) {
                            in_the_way.push(Unvouched::closed(&name));
                        } else {
                            in_the_way.push(Unvouched::unseen(
                                &name,
                                canon_skip,
                                &user_watch_skips,
                            ));
                        }
                    }
                    r = rank_end(id);
                    continue;
                }
            }
            if can_collapse_ignored
                && id != root_id
                && id >= ignored_end
                && is_watch_skipped_dir_name(base.name_bytes(id))
            {
                ignored_end = base.subtree_end_of(id);
            }
            let grp_end = if can_collapse_ignored && id < ignored_end {
                ignored_end
            } else {
                0
            };
            unwatched.push((id, grp_end));
            r += 1;
        }
        let root_scan_sec = if root.scanned_unix_sec > 0 {
            root.scanned_unix_sec
        } else {
            self.st
                .scanned_sec_for_root(&root.path, base.header().built_unix_sec)
        };
        let started = Instant::now();
        let skip = canon.trim_end_matches('/').len();
        let from_scan: Result<Vec<Vec<Unvouched>>, VouchError> = unwatched
            .par_chunks(256)
            .map(|chunk| {
                let mut local = Vec::new();
                let mut path = Vec::with_capacity(256);
                let mut skip_until = 0u32;
                for &(id, grp_end) in chunk {
                    if id < skip_until {
                        continue;
                    }
                    if started.elapsed() > VERIFY_BUDGET {
                        return Err(VouchError::VerifyBudget);
                    }
                    base.reconstruct_path_bytes(id, &mut path);
                    let name = String::from_utf8_lossy(&path);
                    if id != root_id && exempt.prunes(&name, skip) {
                        skip_until = skip_until.max(base.subtree_end_of(id));
                        continue;
                    }
                    let blocked = match folder_state(&path, base.mtime_of(id), root_scan_sec) {
                        FolderState::Unchanged => continue,
                        FolderState::Unreadable => {
                            skip_until = skip_until.max(base.subtree_end_of(id));
                            Unvouched::closed(&name)
                        }
                        FolderState::Unknown if exempt.filters(&name, skip) => continue,
                        FolderState::Unknown => {
                            if grp_end > 0 {
                                skip_until = skip_until.max(grp_end);
                            }
                            Unvouched::unseen(&name, skip, &user_watch_skips)
                        }
                    };
                    if name.contains('\u{fffd}') {
                        return Err(VouchError::UnwatchedOrOffline);
                    }
                    local.push(blocked);
                }
                Ok(local)
            })
            .collect();
        for batch in from_scan? {
            in_the_way.extend(batch);
        }
        in_the_way.sort_unstable();
        in_the_way.dedup();
        Ok(in_the_way)
    }
}

/// Reason why `vouch_for_depth_synced_detailed` refused to vouch for a directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VouchError {
    VerifyBudget,
    UnwatchedOrOffline,
}

/// A folder the index cannot answer for.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Unvouched {
    pub path: String,
    /// Its permissions keep this user out, so a tool walking the disk stops there too.
    pub closed: bool,
}

impl Unvouched {
    #[cfg(unix)]
    fn closed(path: &str) -> Self {
        Self {
            path: path.to_string(),
            closed: true,
        }
    }

    /// Names the outermost build/cache or `skip_watch` folder around `path` when there is one,
    /// as those go unwatched whole. `root_len` is the length of the searched folder.
    #[cfg(unix)]
    fn unseen(path: &str, root_len: usize, user_watch_skips: &[Vec<u8>]) -> Self {
        let heavy = |p: &&str| {
            let name = p.rsplit('/').next().unwrap_or(p);
            is_watch_skipped_dir_name(name.as_bytes())
                || bytes_matches_user_watch_skip(p.as_bytes(), user_watch_skips)
        };
        Self {
            path: ancestors_below(path, root_len)
                .find(heavy)
                .unwrap_or(path)
                .to_string(),
            closed: false,
        }
    }
}

/// `/r/a`, `/r/a/b`, `/r/a/b/c` for `/r/a/b/c` below a folder whose path is `root_len` long.
#[allow(dead_code)]
fn ancestors_below(path: &str, root_len: usize) -> impl Iterator<Item = &str> {
    path.bytes()
        .enumerate()
        .skip(root_len + 1)
        .filter(|&(_, b)| b == b'/')
        .map(|(i, _)| &path[..i])
        .chain((path.len() > root_len).then_some(path))
}

/// Folders below the searched one that a caller can do without.
#[derive(Default)]
pub struct Exempt {
    /// Walked by the caller, but nothing inside is listed: names, or absolute paths.
    pub filtered: rustc_hash::FxHashSet<String>,
    /// Never opened or descended into by the caller (e.g. gitignored/hidden folders in `fd`).
    pub pruned: rustc_hash::FxHashSet<String>,
    /// True when the caller never drops a folder via `-path`/`-false` without walking it.
    pub collapse_ignored: bool,
}

impl Exempt {
    #[allow(dead_code)]
    pub(super) fn filters(&self, path: &str, root_len: usize) -> bool {
        !self.filtered.is_empty()
            && ancestors_below(path, root_len).any(|p| {
                self.filtered.contains(p)
                    || self.filtered.contains(p.rsplit('/').next().unwrap_or(p))
            })
    }

    #[allow(dead_code)]
    pub(super) fn prunes(&self, path: &str, root_len: usize) -> bool {
        !self.pruned.is_empty()
            && ancestors_below(path, root_len).any(|p| {
                self.pruned.contains(p) || self.pruned.contains(p.rsplit('/').next().unwrap_or(p))
            })
    }
}

#[cfg(unix)]
enum FolderState {
    /// Untouched since before the scan began (a change within the scan's own second would not show in
    /// the timestamps). The change time also gives away new permissions and restored timestamps.
    Unchanged,
    /// There, but this user may not list it or look inside.
    Unreadable,
    Unknown,
}

#[cfg(unix)]
fn folder_state(path: &[u8], indexed_mtime: i64, scan_started: i64) -> FolderState {
    let p = Path::new(std::ffi::OsStr::from_bytes(path));
    let Ok(m) = std::fs::symlink_metadata(p) else {
        return FolderState::Unknown;
    };
    if !m.is_dir() {
        return FolderState::Unknown;
    }
    // Runs for every unwatched folder, so the usual answer takes one look at the permissions.
    let mine = m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o500 == 0o500;
    if !mine && !crate::paths::is_access_ok(p, libc::R_OK | libc::X_OK) {
        return FolderState::Unreadable;
    }
    // Kernel inode timestamps (`current_time` / coarse realtime clock) can lag `SystemTime::now()`
    // by up to one scheduler tick across a second boundary, so require strictly older than `scan_started - 1`.
    if m.mtime() == indexed_mtime && m.mtime().max(m.ctime()) < scan_started.saturating_sub(1) {
        FolderState::Unchanged
    } else {
        FolderState::Unknown
    }
}

#[allow(dead_code)]
pub(super) fn dir_rank(base: &MmapIndex, dir_id: u32) -> usize {
    base.dir_rank_inclusive(dir_id).saturating_sub(1)
}

#[allow(dead_code)]
pub(super) fn subtree_dir_count(base: &MmapIndex, dir_id: u32) -> usize {
    let sub_end = base.subtree_end_of(dir_id).min(base.entry_count() as u32);
    base.dir_rank_inclusive(sub_end.saturating_sub(1))
        .saturating_sub(dir_rank(base, dir_id))
}

#[allow(dead_code)]
pub(super) fn bit(bits: &[u64], i: usize) -> bool {
    bits.get(i >> 6).is_some_and(|w| w >> (i & 63) & 1 != 0)
}

/// Returns `true` if the bit was clear.
#[allow(dead_code)]
pub(super) fn set_bit(bits: &mut [u64], i: usize) -> bool {
    let was = bit(bits, i);
    if let Some(w) = bits.get_mut(i >> 6) {
        *w |= 1u64 << (i & 63);
    }
    !was
}

#[allow(dead_code)]
pub(super) fn clear_bit(bits: &mut [u64], i: usize) {
    if let Some(w) = bits.get_mut(i >> 6) {
        *w &= !(1u64 << (i & 63));
    }
}
