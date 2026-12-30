//! Thread-safe `LiveIndex` pairing `MmapIndex` with `DeltaOverlay`, lock-free COW clones, and pre-statted rebuild journal.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use rustc_hash::FxHashMap;

use crate::paths::{MetadataExt, OsStrExt, str_is_under_dir};

use super::delta::{EXT_FLAG_PARENT_MTIME_ONLY, EXT_FLAG_SHADOWS_BASE};
use super::{
    AtomicNameId, DeltaOverlay, DeltaSnapshot, LIVE_NAME_CI_ONLY_BIT, LiveEntry, MmapIndex,
    compute_live_name_sig, deepest_root_idx_for_str, is_indexable_ext, normalize_path_str,
};

/// Pre-statted entry attributes obtained via `fstatat(dir_fd, child, AT_SYMLINK_NOFOLLOW)`
/// on an `O_NOFOLLOW | O_DIRECTORY` descriptor (or `lstat_in_roots` outside locks) so children
/// are never statted through a swapped parent path or re-statted under `rebuild_journal.lock()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreStattedMeta {
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    pub mtime_sec: i64,
}

impl PreStattedMeta {
    #[inline]
    pub fn from_metadata(m: &fs::Metadata) -> Self {
        let is_dir = m.is_dir();
        Self {
            is_dir,
            is_symlink: m.file_type().is_symlink(),
            size: if is_dir { 0 } else { m.len() },
            mtime_sec: m.mtime(),
        }
    }
}

pub(super) type JournalEntry = (PathBuf, bool, Option<PreStattedMeta>);

/// Atomic pairing of `MmapIndex` base and its matching `DeltaOverlay` (zero torn snapshots!).
pub struct LiveState {
    pub base: Arc<MmapIndex>,
    pub delta: Arc<DeltaOverlay>,
}

/// Thread-safe live index combining zero-copy mmap base + real-time delta overlay
/// plus an atomic rebuild journal so concurrent file events during compaction are never lost.
///
/// Lock ordering invariant: ALWAYS acquire `rebuild_journal` BEFORE `relisted`, and `relisted`
/// BEFORE `state`! Readers call `snapshot_state()` to clone two `Arc`s in ~10 ns and immediately
/// drop the read lock, while writers clone shared `DeltaOverlay`s outside `state.read()`.
pub struct LiveIndex {
    state: RwLock<LiveState>,
    pub(super) rebuild_journal: Mutex<Option<Vec<JournalEntry>>>,
    /// Folders the watcher listed while a rebuild was running. Lock only AFTER `rebuild_journal` and BEFORE `state`.
    relisted: Mutex<rustc_hash::FxHashSet<PathBuf>>,
    compact_wake_fd: AtomicI32,
    compact_wake_threshold: AtomicUsize,
    compact_wake_armed: AtomicBool,
}

impl LiveIndex {
    pub fn new(base: MmapIndex) -> Self {
        Self {
            state: RwLock::new(LiveState {
                base: Arc::new(base),
                delta: Arc::new(DeltaOverlay::default()),
            }),
            rebuild_journal: Mutex::new(None),
            relisted: Mutex::new(Default::default()),
            compact_wake_fd: AtomicI32::new(-1),
            compact_wake_threshold: AtomicUsize::new(0),
            compact_wake_armed: AtomicBool::new(true),
        }
    }

    /// Configure an eventfd to wake once when `delta_dirty_count()` crosses `threshold`.
    pub fn set_compact_wake(&self, wake_fd: i32, threshold: usize) {
        self.compact_wake_threshold
            .store(threshold, Ordering::Relaxed);
        self.compact_wake_fd.store(wake_fd, Ordering::Release);
        self.compact_wake_armed.store(true, Ordering::Release);
    }

    #[inline]
    fn maybe_wake_compact(&self, dirty: usize) {
        let thresh = self.compact_wake_threshold.load(Ordering::Relaxed);
        if thresh > 0 && dirty >= thresh && self.compact_wake_armed.swap(false, Ordering::AcqRel) {
            crate::signal_wake_fd(self.compact_wake_fd.load(Ordering::Acquire));
        }
    }

    /// Write the current `DeltaOverlay` snapshot atomically (`0600`) to `path`, streaming
    /// directly to `BufWriter<File>` bound to the matching `MmapIndex` header identity.
    pub fn write_delta_snapshot(&self, path: &Path) -> io::Result<()> {
        let (base, delta) = self.snapshot_state();
        delta.write_to_file_for_base(&base, path)
    }

    /// Restore a saved `DeltaSnapshot` onto this `LiveIndex` if its header identity matches `base`.
    pub fn replay_delta_snapshot(&self, snap: &DeltaSnapshot) -> bool {
        let _j = self.rebuild_journal.lock().unwrap();
        let base_ok = self.snapshot_base();
        if !snap.matches_base(&base_ok) {
            return false;
        }
        let dirty = self.mutate_delta_cow(|base, delta| {
            let ec = base.entry_count();
            for &(lo, hi) in &snap.deleted_ranges {
                delta.mark_range_deleted(lo, hi, ec);
            }
            for &id in &snap.single_deletes {
                delta.mark_id_deleted(id, ec);
            }
            for rec in &snap.live_entries {
                Self::apply_upsert_raw_hinted(
                    base,
                    delta,
                    Path::new(&rec.path),
                    rec.is_dir,
                    rec.is_symlink,
                    rec.size,
                    rec.mtime_sec,
                    None,
                    false,
                );
            }
        });
        self.maybe_wake_compact(dirty);
        true
    }

    pub fn snapshot_base(&self) -> Arc<MmapIndex> {
        Arc::clone(&self.state.read().unwrap().base)
    }

    /// O(1) lock-free-duration snapshot of `(base, delta)` so queries never hold `RwLockReadGuard` while running.
    pub fn snapshot_state(&self) -> (Arc<MmapIndex>, Arc<DeltaOverlay>) {
        let st = self.state.read().unwrap();
        (Arc::clone(&st.base), Arc::clone(&st.delta))
    }

    /// True once the overlay took in a non-UTF-8 path, which it can only hold as lossy text.
    pub fn has_lossy_paths(&self) -> bool {
        self.state.read().is_ok_and(|st| st.delta.has_lossy_paths)
    }

    /// Current live delta entry footprint (used for compaction scheduling and dynamic RSS budgets).
    pub fn delta_len(&self) -> usize {
        let st = self.state.read().unwrap();
        st.delta.added.len().max(st.delta.alive_count as usize)
            + st.delta.single_deletes
            + st.delta.deleted_ranges.len() * 16
    }

    /// Return sorted, deduplicated root paths from `st.base.roots` that have any live deletions,
    /// live additions, or `extra_dirty_paths` (mapping every path to its deepest matching root
    /// so edits under `/home/alice` mark ONLY `/home` dirty and NEVER `/`).
    pub fn dirty_roots(&self, extra_dirty_paths: &[PathBuf]) -> Vec<PathBuf> {
        let (base, delta) = self.snapshot_state();
        if base.roots.is_empty() {
            return Vec::new();
        }
        let mut dirty = vec![false; base.roots.len()];
        let ec = base.entry_count() as u32;

        for (i, r) in base.roots.iter().enumerate() {
            let lo = r.entry_id;
            let hi = base.roots.get(i + 1).map_or(ec, |nr| nr.entry_id).max(lo);
            if delta.has_deletions_in_range(lo, hi) {
                dirty[i] = true;
            }
        }

        for le in &delta.added {
            if le.alive
                && let Some(idx) = deepest_root_idx_for_str(&base.roots, &le.full_path)
            {
                dirty[idx] = true;
            }
        }

        for p in extra_dirty_paths {
            let norm = normalize_path_str(p);
            if let Some(idx) = deepest_root_idx_for_str(&base.roots, &norm) {
                dirty[idx] = true;
            } else {
                // If `p` is a parent directory above configured child mounts (e.g. `/`), mark covered roots dirty.
                for (idx, r) in base.roots.iter().enumerate() {
                    if str_is_under_dir(&r.path, &norm) {
                        dirty[idx] = true;
                    }
                }
            }
        }

        let mut out: Vec<PathBuf> = base
            .roots
            .iter()
            .enumerate()
            .filter(|&(i, _)| dirty[i])
            .map(|(_, r)| PathBuf::from(&r.path))
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Begin recording live file events into the rebuild journal before `scan_roots` starts.
    pub fn begin_rebuild(&self) {
        let mut j = self.rebuild_journal.lock().unwrap();
        *j = Some(Vec::new());
        self.relisted.lock().unwrap().clear();
    }

    /// Atomically arm `rebuild_journal` AND capture the exact `Arc<DeltaOverlay>` snapshot
    /// aligned with the start of journaling (zero race window for in-memory delta compaction!).
    pub fn begin_rebuild_and_snapshot(&self) -> Arc<DeltaOverlay> {
        self.begin_rebuild_and_snapshot_with_base().1
    }

    /// Atomically arm `rebuild_journal` AND capture `(Arc<MmapIndex>, Arc<DeltaOverlay>)` at the
    /// exact causal cut so `DeltaSnapshot` binds to the exact base it was taken from.
    pub fn begin_rebuild_and_snapshot_with_base(&self) -> (Arc<MmapIndex>, Arc<DeltaOverlay>) {
        let mut j = self.rebuild_journal.lock().unwrap();
        *j = Some(Vec::new());
        self.relisted.lock().unwrap().clear();
        let st = self.state.read().unwrap();
        (Arc::clone(&st.base), Arc::clone(&st.delta))
    }

    /// `dir` is about to be listed. A rescan running now may have read children of it that vanished
    /// before its watch landed, and no event or listing would ever name those.
    pub(crate) fn note_listed(&self, dir: &Path) {
        if self.rebuild_journal.lock().unwrap().is_some() {
            self.relisted.lock().unwrap().insert(dir.to_path_buf());
        }
    }

    /// Drop what `new_base` holds directly inside the folders noted by [`Self::note_listed`] and is no
    /// longer on disk.
    fn prune_relisted(&self, new_base: &MmapIndex, delta: &mut DeltaOverlay) {
        let dirs = std::mem::take(&mut *self.relisted.lock().unwrap());
        for dir in dirs {
            let Some(id) = new_base.resolve_dir_id_bytes(dir.as_os_str().as_bytes()) else {
                continue;
            };
            if delta.is_subtree_deleted(id) {
                continue;
            }
            // An unplugged nested drive's mount folder is empty, yet its indexed files must stay.
            if new_base.roots.iter().any(|r| r.entry_id == id)
                && std::fs::read_dir(&dir).is_ok_and(|mut d| d.next().is_none())
            {
                continue;
            }
            // A folder that is itself gone or swapped is for its parent's events and listing to report.
            let Some(mut is_gone) = crate::watcher::gone_child_probe(&dir, &new_base.roots) else {
                continue;
            };
            let end = new_base
                .subtree_end_of(id)
                .min(new_base.entry_count() as u32);
            let mut child = id + 1;
            while child < end {
                let name = new_base.name_bytes(child);
                if !delta.is_base_deleted(child)
                    && !new_base.roots.iter().any(|r| r.entry_id == child)
                    && is_gone(name)
                {
                    let p = dir.join(std::ffi::OsStr::from_bytes(name));
                    Self::apply_remove_parts_hinted(new_base, delta, &p, Some(id));
                }
                child = new_base.subtree_end_of(child).max(child + 1);
            }
        }
    }

    /// Atomically install `new_base` with ALL events recorded during scan AND replay.
    pub fn finish_rebuild(&self, new_base: MmapIndex) {
        self.finish_rebuild_preserving(new_base, &[]);
    }

    /// Atomically install `new_base`, carrying forward live delta deletions and additions for any
    /// `preserved_roots` (such as offline external drives or unscanned roots) before replaying
    /// coalesced `rebuild_journal` events.
    pub fn finish_rebuild_preserving(&self, new_base: MmapIndex, preserved_roots: &[PathBuf]) {
        use rustc_hash::FxHashSet;

        let new_base = Arc::new(new_base);
        let mut staged_delta = DeltaOverlay::default();
        let preserved_set: FxHashSet<String> = preserved_roots
            .iter()
            .flat_map(|p| {
                let norm = normalize_path_str(p);
                [norm, crate::paths::index_string(p)]
            })
            .collect();

        // Events journaled under the previous roots must not leak into an index of other roots.
        let indexed = |p: &Path| new_base.roots.iter().any(|r| p.starts_with(&r.path));
        let in_preserved_root = |p: &Path| -> bool {
            if preserved_set.is_empty() {
                return false;
            }
            let s = p.to_string_lossy();
            deepest_root_idx_for_str(&new_base.roots, &s)
                .is_some_and(|ri| preserved_set.contains(&new_base.roots[ri].path))
        };

        // Take `(old_base, old_delta)` AND the initial journal batch under `rebuild_journal.lock()`
        // so `old_delta` is causally aligned with `first_batch` (preserving lock order `journal -> state`).
        let (old_snap, first_batch) = {
            let mut j = self.rebuild_journal.lock().unwrap();
            let snap = (!preserved_set.is_empty()).then(|| self.snapshot_state());
            let batch = match j.as_mut() {
                Some(v) if !v.is_empty() => std::mem::take(v),
                _ => Vec::new(),
            };
            (snap, batch)
        };

        if let Some((old_base, old_delta)) = old_snap {
            Self::carry_forward_preserved_delta(
                &old_base,
                &old_delta,
                &new_base,
                &preserved_set,
                &mut staged_delta,
            );
        }

        // Unlocked drain rounds re-check `lstat_in_roots` outside all locks (catching any ancestor
        // swapped for a symlink during scan), while final tail replay under `rebuild_journal.lock()`
        // uses `pre_meta` from `apply_event_batch_hinted` with zero `lstat` syscalls under lock!
        let replay = |delta: &mut DeltaOverlay,
                      batch: Vec<JournalEntry>,
                      skip_preserved: bool,
                      use_prestatted: bool| {
            let coalesced = coalesce_rebuild_journal(batch);
            for (path, is_upsert, pre_meta) in coalesced {
                if !indexed(&path) || (skip_preserved && in_preserved_root(&path)) {
                    continue;
                }
                if is_upsert {
                    let meta = (use_prestatted.then_some(pre_meta).flatten()).or_else(|| {
                        crate::watcher::lstat_in_roots(&path, &new_base.roots)
                            .map(|m| PreStattedMeta::from_metadata(&m))
                    });
                    if let Some(m) = meta {
                        Self::apply_upsert_raw_hinted(
                            &new_base,
                            delta,
                            &path,
                            m.is_dir,
                            m.is_symlink,
                            m.size,
                            m.mtime_sec,
                            None,
                            false,
                        );
                    } else {
                        Self::apply_remove_parts_hinted(&new_base, delta, &path, None);
                    }
                } else {
                    Self::apply_remove_parts_hinted(&new_base, delta, &path, None);
                }
            }
        };

        if !first_batch.is_empty() {
            replay(
                &mut staged_delta,
                first_batch,
                !preserved_set.is_empty(),
                false,
            );
        }
        self.prune_relisted(&new_base, &mut staged_delta);

        // Drain subsequent journaled batches adaptively up to 32 rounds outside `state.write()`
        // while keeping `*j = Some(...)` armed until the remaining tail is tiny!
        for _ in 0..32 {
            let (batch, relisted_pending) = {
                let mut j = self.rebuild_journal.lock().unwrap();
                let rel_nonempty = !self.relisted.lock().unwrap().is_empty();
                match j.as_mut() {
                    Some(v) if !v.is_empty() => (std::mem::take(v), rel_nonempty),
                    Some(_) if rel_nonempty => (Vec::new(), true),
                    _ => break,
                }
            };
            let drained_len = batch.len();
            if !batch.is_empty() {
                replay(&mut staged_delta, batch, false, false);
            }
            if relisted_pending {
                self.prune_relisted(&new_base, &mut staged_delta);
            }
            if drained_len <= 16 && !relisted_pending {
                let tail_tiny = {
                    let j = self.rebuild_journal.lock().unwrap();
                    let rel_empty = self.relisted.lock().unwrap().is_empty();
                    j.as_ref().is_none_or(|v| v.len() <= 16) && rel_empty
                };
                if tail_tiny {
                    break;
                }
            }
        }

        // Release cold `.zfn` pages on `new_base` BEFORE acquiring locks (keeping hot lookup
        // headers warm), swap pointers in microseconds, and release `old_base` AFTER dropping locks!
        new_base.release_cold_pages();

        // Final atomic swap under `rebuild_journal -> relisted -> state.write()`: drain any last tail events cleanly!
        let mut j = self.rebuild_journal.lock().unwrap();
        replay(&mut staged_delta, j.take().unwrap_or_default(), false, true);
        self.prune_relisted(&new_base, &mut staged_delta);
        let (old_base, new_dirty) = {
            let mut st = self.state.write().unwrap();
            let prev = std::mem::replace(&mut st.base, Arc::clone(&new_base));
            let d = staged_delta.dirty_count();
            st.delta = Arc::new(staged_delta);
            (prev, d)
        };
        drop(j);
        self.compact_wake_armed.store(true, Ordering::Release);
        self.maybe_wake_compact(new_dirty);
        if !Arc::ptr_eq(&old_base, &new_base) {
            old_base.release_pages();
        }
    }

    fn carry_forward_preserved_delta(
        old_base: &MmapIndex,
        old_delta: &DeltaOverlay,
        new_base: &MmapIndex,
        preserved_set: &rustc_hash::FxHashSet<String>,
        staged_delta: &mut DeltaOverlay,
    ) {
        let old_ec = old_base.entry_count() as u32;
        let new_ec = new_base.entry_count();

        for (old_ri, old_r) in old_base.roots.iter().enumerate() {
            if !preserved_set.contains(&old_r.path) {
                continue;
            }
            let Some(new_ri) = new_base.roots.iter().position(|nr| nr.path == old_r.path) else {
                continue;
            };
            let old_lo = old_r.entry_id;
            let old_hi = old_base
                .roots
                .get(old_ri + 1)
                .map_or(old_ec, |nr| nr.entry_id)
                .max(old_lo);
            let new_r = &new_base.roots[new_ri];
            let new_lo = new_r.entry_id;
            let new_hi = new_base
                .roots
                .get(new_ri + 1)
                .map_or(new_ec as u32, |nr| nr.entry_id)
                .max(new_lo);

            if !old_delta.has_deletions_in_range(old_lo, old_hi) {
                continue;
            }

            let same_root_identity = new_r.path == old_r.path
                && new_r.dev_id == old_r.dev_id
                && new_r.scanned_unix_sec == old_r.scanned_unix_sec;
            if same_root_identity && new_hi - new_lo == old_hi - old_lo {
                // Fast O(D) exact ID shift for identically extracted roots!
                let r_start = old_delta
                    .deleted_ranges
                    .partition_point(|&(_, end)| end <= old_lo);
                for &(r_lo, r_hi) in &old_delta.deleted_ranges[r_start..] {
                    if r_lo >= old_hi {
                        break;
                    }
                    let c_lo = r_lo.max(old_lo);
                    let c_hi = r_hi.min(old_hi);
                    if c_lo < c_hi {
                        staged_delta.mark_range_deleted(
                            new_lo + (c_lo - old_lo),
                            new_lo + (c_hi - old_lo),
                            new_ec,
                        );
                    }
                }
                if old_delta.deleted_bits.is_empty() {
                    let s_lo = old_delta.deleted_singles.partition_point(|&x| x < old_lo);
                    let s_hi = old_delta.deleted_singles.partition_point(|&x| x < old_hi);
                    for &id in &old_delta.deleted_singles[s_lo..s_hi] {
                        staged_delta.mark_id_deleted(new_lo + (id - old_lo), new_ec);
                    }
                } else {
                    for id in old_lo..old_hi {
                        if old_delta.is_base_deleted(id) && !old_delta.is_subtree_deleted(id) {
                            staged_delta.mark_id_deleted(new_lo + (id - old_lo), new_ec);
                        }
                    }
                }
            } else {
                // Fallback path-based carry-forward if the preserved root's span changed.
                let mut p = String::new();
                for id in old_lo..old_hi {
                    if !old_delta.is_base_deleted(id) {
                        continue;
                    }
                    old_base.reconstruct_path(id, &mut p);
                    if old_base.entries()[id as usize].is_dir()
                        && !old_delta.is_subtree_deleted(id)
                        && old_delta.path_to_added.contains_key(p.as_str())
                    {
                        continue;
                    }
                    Self::apply_remove_parts_hinted(new_base, staged_delta, Path::new(&p), None);
                }
            }
        }

        for le in &old_delta.added {
            if !le.alive {
                continue;
            }
            let keep = deepest_root_idx_for_str(&new_base.roots, &le.full_path)
                .is_some_and(|ri| preserved_set.contains(&new_base.roots[ri].path));
            if !keep {
                continue;
            }
            let p = Path::new(le.full_path.as_ref());
            let mut base_dir_id_raw = u32::MAX;
            let mut base_name_id_raw = u32::MAX;
            let mut shadows_base = false;
            if let Some(nbid) = Self::find_base_entry_id_hinted(new_base, p, None) {
                let rec = &new_base.entries()[nbid as usize];
                // A root is stored under its full path, which is not the name its live row goes by.
                if !crate::paths::is_abs_bytes(new_base.name_bytes_by_id(rec.name_id)) {
                    base_name_id_raw = rec.name_id;
                }
                let was_dir = rec.is_dir();
                if was_dir && !le.is_dir {
                    let sub_end = new_base
                        .subtree_end_of(nbid)
                        .min(new_ec as u32)
                        .max(nbid + 1);
                    staged_delta.mark_range_deleted(nbid, sub_end, new_ec);
                } else {
                    if le.is_dir && was_dir && !staged_delta.is_subtree_deleted(nbid) {
                        base_dir_id_raw = nbid;
                    }
                    staged_delta.mark_id_deleted(nbid, new_ec);
                    if !staged_delta.is_subtree_deleted(nbid) {
                        staged_delta.shadowed_base += 1;
                        shadows_base = true;
                    }
                }
            }
            let mut carried = le.clone();
            carried.base_dir_id_raw = base_dir_id_raw;
            carried.base_name_id_raw = AtomicNameId::new(base_name_id_raw);
            if shadows_base {
                carried.ext_raw |= EXT_FLAG_SHADOWS_BASE;
            } else {
                carried.ext_raw &= !EXT_FLAG_SHADOWS_BASE;
            }
            if carried.is_dir && (carried.ext_raw & EXT_FLAG_PARENT_MTIME_ONLY) != 0 {
                staged_delta.parent_mtime_only_dirs += 1;
            }
            let slot = staged_delta.added.len() as u32;
            staged_delta
                .path_to_added
                .insert(Arc::clone(&carried.full_path), slot);
            if carried.is_dir {
                staged_delta
                    .live_dirs
                    .insert(Arc::clone(&carried.full_path), slot);
            }
            if old_delta.has_lossy_paths && carried.full_path.contains('\u{FFFD}') {
                staged_delta.has_lossy_paths = true;
            }
            staged_delta.added.push(carried);
            staged_delta.alive_count += 1;
            staged_delta.live_events_total += 1;
        }
    }

    /// Cancel an active rebuild journal (e.g. if `scan_roots` errored out) and compact dead entries.
    /// Clears `self.relisted` strictly BEFORE acquiring `self.state` (`rebuild_journal -> relisted -> state`).
    pub fn abort_rebuild(&self) {
        let dirty = {
            let mut j = self.rebuild_journal.lock().unwrap();
            *j = None;
            self.relisted.lock().unwrap().clear();
            self.mutate_delta_cow(|_, delta| delta.compact_dead_added())
        };
        self.compact_wake_armed.store(true, Ordering::Release);
        self.maybe_wake_compact(dirty);
    }

    /// Mutate `self.state.delta` copy-on-write: snapshots `(Arc::clone(&st.base), Arc::clone(&st.delta))`
    /// and drops `self.state.read()` BEFORE deep-cloning `(*delta_arc).clone()` so readers/writers
    /// never stall across a multi-MB `BTreeMap` clone! When unshared (`strong_count == 1`), mutates in place.
    fn mutate_delta_cow(&self, f: impl FnOnce(&Arc<MmapIndex>, &mut DeltaOverlay)) -> usize {
        let shared = {
            let st = self.state.read().unwrap();
            (Arc::strong_count(&st.delta) > 1)
                .then(|| (Arc::clone(&st.base), Arc::clone(&st.delta)))
        };
        if let Some((base, delta_arc)) = shared {
            let mut next_delta = (*delta_arc).clone();
            drop(delta_arc);
            f(&base, &mut next_delta);
            let d = next_delta.dirty_count();
            let mut st = self.state.write().unwrap();
            st.delta = Arc::new(next_delta);
            return d;
        }

        // Unshared fast path; if a reader raced in after `state.read()` dropped, fall back to
        // cloning outside `state.write()` as well so `state` is never held across `DeltaOverlay::clone`.
        let raced_reader = {
            let mut st = self.state.write().unwrap();
            if Arc::strong_count(&st.delta) == 1 {
                let base = Arc::clone(&st.base);
                let delta = Arc::get_mut(&mut st.delta).expect("unique delta Arc");
                f(&base, delta);
                return delta.dirty_count();
            }
            (Arc::clone(&st.base), Arc::clone(&st.delta))
        };
        let (base, delta_arc) = raced_reader;
        let mut next_delta = (*delta_arc).clone();
        drop(delta_arc);
        f(&base, &mut next_delta);
        let d = next_delta.dirty_count();
        let mut st = self.state.write().unwrap();
        st.delta = Arc::new(next_delta);
        d
    }

    fn apply_single(&self, full_path: &Path, meta: Option<fs::Metadata>) {
        let pre_meta = meta.as_ref().map(PreStattedMeta::from_metadata);
        let dirty = {
            let mut j = self.rebuild_journal.lock().unwrap();
            if let Some(ref mut log) = *j {
                log.push((full_path.to_path_buf(), pre_meta.is_some(), pre_meta));
            }
            self.mutate_delta_cow(|base, delta| {
                if let Some(m) = pre_meta {
                    Self::apply_upsert_raw_hinted(
                        base,
                        delta,
                        full_path,
                        m.is_dir,
                        m.is_symlink,
                        m.size,
                        m.mtime_sec,
                        None,
                        false,
                    );
                } else {
                    Self::apply_remove_parts_hinted(base, delta, full_path, None);
                }
            })
        };
        self.maybe_wake_compact(dirty);
    }

    pub fn upsert_path(&self, full_path: &Path) {
        // Stat BEFORE taking any lock so slow filesystems never stall concurrent searches.
        let roots = &self.snapshot_base().roots;
        self.apply_single(full_path, crate::watcher::lstat_in_roots(full_path, roots));
    }

    pub fn remove_path(&self, full_path: &Path) {
        self.apply_single(full_path, None);
    }

    /// Apply a batch of `(path, is_upsert)` live watcher events in a SINGLE lock acquisition
    /// (statting all paths outside locks first to prevent per-event `Arc::make_mut` copy stalls!).
    pub fn apply_event_batch(&self, events: &[(PathBuf, bool)]) {
        if events.is_empty() {
            return;
        }
        let hinted: Vec<(PathBuf, bool, Option<u32>)> =
            events.iter().map(|(p, u)| (p.clone(), *u, None)).collect();
        self.apply_event_batch_hinted(None, &hinted);
    }

    /// Apply a batch of `(path, is_upsert, parent_base_dir_id)` live watcher events in one lock,
    /// using `parent_base_dir_id` (only when `Arc::ptr_eq` matches the active base) to skip
    /// root-to-parent path walks on 99.9% of events and carrying `Option<PreStattedMeta>` into
    /// `rebuild_journal` so final replay under lock avoids redundant `lstat` syscalls.
    pub fn apply_event_batch_hinted(
        &self,
        hint_base: Option<&Arc<MmapIndex>>,
        events: &[(PathBuf, bool, Option<u32>)],
    ) {
        if events.is_empty() {
            return;
        }
        let roots = &self.snapshot_base().roots;
        let prepared: Vec<(&Path, bool, Option<u32>, Option<PreStattedMeta>)> = events
            .iter()
            .map(|(p, is_upsert, parent_id)| {
                let meta = if *is_upsert {
                    crate::watcher::lstat_in_roots(p, roots)
                        .map(|m| PreStattedMeta::from_metadata(&m))
                } else {
                    None
                };
                (p.as_path(), *is_upsert, *parent_id, meta)
            })
            .collect();

        let mut j = self.rebuild_journal.lock().unwrap();
        if let Some(ref mut log) = *j {
            let prev_len = log.len();
            for &(p, is_upsert, _, meta) in &prepared {
                let ok_upsert = is_upsert && meta.is_some();
                log.push((
                    p.to_path_buf(),
                    ok_upsert,
                    if ok_upsert { meta } else { None },
                ));
            }
            if log.len() >= 65_536 && prev_len.leading_zeros() > log.len().leading_zeros() {
                *log = coalesce_rebuild_journal(std::mem::take(log));
            }
        } else {
            // Fast read-lock precheck: skip `state.write()` + COW clone completely when an entire
            // burst of streaming file writes (e.g. `.jsonl` appends within the same second) is unchanged!
            let all_unchanged = {
                let st = self.state.read().unwrap();
                prepared.iter().all(|&(p, is_upsert, _, meta)| {
                    let (true, Some(m), Some(s)) = (is_upsert, meta, p.to_str()) else {
                        return false;
                    };
                    st.delta.path_to_added.get(s).is_some_and(|&idx| {
                        let le = &st.delta.added[idx as usize];
                        le.alive
                            && le.is_dir == m.is_dir
                            && le.is_symlink == m.is_symlink
                            && le.size == m.size
                            && le.mtime_sec == m.mtime_sec
                    })
                })
            };
            if all_unchanged {
                return;
            }
        }
        let dirty = self.mutate_delta_cow(|base, delta| {
            let hints_valid = hint_base.is_some_and(|hb| Arc::ptr_eq(base, hb));
            for &(p, is_upsert, parent_id, meta) in &prepared {
                let pid = if hints_valid { parent_id } else { None };
                if is_upsert && let Some(m) = meta {
                    Self::apply_upsert_raw_hinted(
                        base,
                        delta,
                        p,
                        m.is_dir,
                        m.is_symlink,
                        m.size,
                        m.mtime_sec,
                        pid,
                        false,
                    );
                } else {
                    Self::apply_remove_parts_hinted(base, delta, p, pid);
                }
            }
        });
        drop(j);
        self.maybe_wake_compact(dirty);
    }

    /// Apply a batch of pre-statted `(path, PreStattedMeta)` upserts obtained relative to an open
    /// `O_NOFOLLOW | O_DIRECTORY` descriptor without re-statting paths through potentially swapped parents.
    pub fn apply_prestatted_upserts(&self, entries: &[(PathBuf, PreStattedMeta)]) {
        if entries.is_empty() {
            return;
        }
        let mut j = self.rebuild_journal.lock().unwrap();
        if let Some(ref mut log) = *j {
            let prev_len = log.len();
            for (p, _) in entries {
                log.push((p.clone(), true, None));
            }
            if log.len() >= 65_536 && prev_len.leading_zeros() > log.len().leading_zeros() {
                *log = coalesce_rebuild_journal(std::mem::take(log));
            }
        } else {
            let all_unchanged = {
                let st = self.state.read().unwrap();
                entries.iter().all(|(p, m)| {
                    let Some(s) = p.to_str() else {
                        return false;
                    };
                    st.delta.path_to_added.get(s).is_some_and(|&idx| {
                        let le = &st.delta.added[idx as usize];
                        le.alive
                            && le.is_dir == m.is_dir
                            && le.is_symlink == m.is_symlink
                            && le.size == m.size
                            && le.mtime_sec == m.mtime_sec
                    })
                })
            };
            if all_unchanged {
                return;
            }
        }
        let dirty = self.mutate_delta_cow(|base, delta| {
            for (p, m) in entries {
                Self::apply_upsert_raw_hinted(
                    base,
                    delta,
                    p,
                    m.is_dir,
                    m.is_symlink,
                    m.size,
                    m.mtime_sec,
                    None,
                    false,
                );
            }
        });
        drop(j);
        self.maybe_wake_compact(dirty);
    }

    fn apply_upsert_parts_hinted(
        base: &MmapIndex,
        delta: &mut DeltaOverlay,
        full_path: &Path,
        meta: &fs::Metadata,
        parent_dir_hint: Option<u32>,
        is_parent_refresh: bool,
    ) {
        let is_dir = meta.is_dir();
        let is_symlink = meta.file_type().is_symlink();
        let size = if is_dir { 0 } else { meta.len() };
        let mtime_sec = meta.mtime();
        Self::apply_upsert_raw_hinted(
            base,
            delta,
            full_path,
            is_dir,
            is_symlink,
            size,
            mtime_sec,
            parent_dir_hint,
            is_parent_refresh,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_upsert_raw_hinted(
        base: &MmapIndex,
        delta: &mut DeltaOverlay,
        full_path: &Path,
        is_dir: bool,
        is_symlink: bool,
        size: u64,
        mtime_sec: i64,
        parent_dir_hint: Option<u32>,
        is_parent_refresh: bool,
    ) {
        let clamped_mtime = mtime_sec.clamp(0, u32::MAX as i64) as u32;
        let full_path = &*crate::paths::index_path(full_path);
        let full_cow = full_path.to_string_lossy();

        // Zero-alloc fast path: repeated writes to an already-live file update `(size, mtime_sec)`
        // in place without allocating `Arc<str>`, looking up `base`, or invalidating topology caches!
        if let Some(&idx) = delta.path_to_added.get(full_cow.as_ref()) {
            let le = &mut delta.added[idx as usize];
            if le.alive && le.is_dir == is_dir && le.is_symlink == is_symlink {
                let col_changed = le.size != size || le.mtime_sec != mtime_sec;
                delta.live_events_total += 1;
                le.size = size;
                le.mtime_sec = mtime_sec;
                if !is_parent_refresh && is_dir && (le.ext_raw & EXT_FLAG_PARENT_MTIME_ONLY) != 0 {
                    le.ext_raw &= !EXT_FLAG_PARENT_MTIME_ONLY;
                    delta.parent_mtime_only_dirs = delta.parent_mtime_only_dirs.saturating_sub(1);
                }
                if col_changed {
                    delta.note_col_slot(idx as usize);
                }
                return;
            }
        }

        let ec = base.entry_count();
        let base_match = Self::find_base_entry_id_hinted(base, full_path, parent_dir_hint);
        delta.live_events_total += 1;

        let mut base_dir_id_raw = u32::MAX;
        let mut base_name_id_raw = u32::MAX;
        let mut replaced_dir_with_non_dir = false;
        if let Some(bid) = base_match {
            let rec = base.entries()[bid as usize];
            // A root is stored under its full path, which is not the name its live row goes by.
            if !crate::paths::is_abs_bytes(base.name_bytes_by_id(rec.name_id)) {
                base_name_id_raw = rec.name_id;
            }
            let was_dir = rec.is_dir();
            // The index already says exactly this (typical when replaying a rescan's journal): keeping
            // it out of the overlay is what stops one rescan from triggering the next.
            if was_dir == is_dir
                && rec.is_symlink() == is_symlink
                && clamped_mtime as i64 == base.mtime_of(bid)
                && (is_dir || base.size_of(bid) == size)
                && !delta.is_base_deleted(bid)
            {
                if !is_dir {
                    delta.retire_live_subtree_excluding_roots(&full_cow, &base.roots);
                }
                return;
            }
            if was_dir && !is_dir {
                // Base directory replaced by regular file/symlink: hide its entire old subtree!
                let sub_end = base.subtree_end_of(bid).min(ec as u32).max(bid + 1);
                delta.mark_range_deleted(bid, sub_end, ec);
                replaced_dir_with_non_dir = true;
            } else {
                if is_dir && was_dir && !delta.is_subtree_deleted(bid) {
                    base_dir_id_raw = bid;
                }
                delta.mark_id_deleted(bid, ec);
            }
        }

        let full_str: Arc<str> = Arc::from(full_cow.as_ref());
        let (parent_len_u32, name_off) = match full_str.rfind('/') {
            Some(0) => (0u32, if full_str.len() > 1 { 1u32 } else { 0u32 }),
            Some(pos) => (pos as u32, (pos + 1) as u32),
            None => (0u32, 0u32),
        };
        let parent_len = if parent_len_u32 < u16::MAX as u32 {
            parent_len_u32 as u16
        } else {
            u16::MAX
        };
        let name = &full_str[name_off as usize..];
        if base_name_id_raw == u32::MAX
            && let Ok(guard) = base.exact_name_memo.try_lock()
            && let Some(&nid) = guard.get(name.as_bytes())
            && nid < LIVE_NAME_CI_ONLY_BIT
        {
            base_name_id_raw = nid;
        }
        let is_hidden = name.starts_with('.');
        let (ext_len, ext_has_upper) = if is_dir {
            (0u8, false)
        } else {
            name.rsplit_once('.')
                .filter(|(stem, ext)| !stem.is_empty() && is_indexable_ext(ext.as_bytes()))
                .map(|(_, ext)| (ext.len() as u8, ext.bytes().any(|b| b.is_ascii_uppercase())))
                .unwrap_or((0u8, false))
        };
        let shadows_existing_base = base_match
            .is_some_and(|bid| !replaced_dir_with_non_dir && !delta.is_subtree_deleted(bid));
        let parent_mtime_only = is_parent_refresh && is_dir && shadows_existing_base;
        let ext_raw = (ext_len & 0x3F)
            | if ext_has_upper { 0x80 } else { 0 }
            | if parent_mtime_only {
                EXT_FLAG_PARENT_MTIME_ONLY
            } else {
                0
            }
            | if shadows_existing_base {
                EXT_FLAG_SHADOWS_BASE
            } else {
                0
            };
        let depth = crate::paths::slash_depth(&full_str).min(u8::MAX as usize) as u8;
        let name_sig = compute_live_name_sig(name.as_bytes());
        if !is_dir {
            delta.retire_live_subtree_excluding_roots(&full_str, &base.roots);
        }

        delta.has_lossy_paths |= full_path.to_str().is_none();
        let key = Arc::clone(&full_str);
        let entry = LiveEntry {
            full_path: full_str,
            name_sig,
            size,
            mtime_sec,
            base_dir_id_raw,
            base_name_id_raw: AtomicNameId::new(base_name_id_raw),
            parent_len,
            ext_raw,
            depth,
            is_dir,
            is_symlink,
            is_hidden,
            alive: true,
        };
        let (slot_idx, newly_alive) = if let Some(&idx) = delta.path_to_added.get(key.as_ref()) {
            let u = idx as usize;
            let was_alive = delta.added[u].alive;
            if !was_alive {
                delta.alive_count += 1;
            } else {
                if (delta.added[u].ext_raw & EXT_FLAG_SHADOWS_BASE) != 0 {
                    delta.shadowed_base = delta.shadowed_base.saturating_sub(1);
                }
                if delta.added[u].is_dir
                    && (delta.added[u].ext_raw & EXT_FLAG_PARENT_MTIME_ONLY) != 0
                {
                    delta.parent_mtime_only_dirs = delta.parent_mtime_only_dirs.saturating_sub(1);
                }
            }
            if shadows_existing_base {
                delta.shadowed_base += 1;
            }
            if parent_mtime_only {
                delta.parent_mtime_only_dirs += 1;
            }
            if delta.added[u].is_dir && !is_dir {
                delta.live_dirs.remove(key.as_ref());
            }
            delta.added[u] = entry;
            (idx, !was_alive)
        } else {
            if shadows_existing_base {
                delta.shadowed_base += 1;
            }
            if parent_mtime_only {
                delta.parent_mtime_only_dirs += 1;
            }
            let u = match delta.free_slots.pop() {
                Some(u) => {
                    delta.added[u] = entry;
                    u
                }
                None => {
                    let u = delta.added.len();
                    delta.added.push(entry);
                    u
                }
            };
            delta.path_to_added.insert(Arc::clone(&key), u as u32);
            delta.alive_count += 1;
            (u as u32, true)
        };
        delta.note_slot(slot_idx as usize);
        if newly_alive && key.as_ref() != "/" {
            if let Some(arc) = delta.kids.get_mut() {
                let p = delta.added[slot_idx as usize].parent_path();
                let m = Arc::make_mut(arc);
                if let Some(v) = m.get_mut(p) {
                    v.push(slot_idx);
                } else {
                    m.insert(p.into(), vec![slot_idx]);
                }
            }
            if let Some(arc) = delta.nonempty.get_mut() {
                let pid = parent_dir_hint
                    .or_else(|| base.resolve_dir_id(delta.added[slot_idx as usize].parent_path()));
                if let Some(id) = pid {
                    Arc::make_mut(arc).insert(id);
                }
            }
        }
        if is_dir {
            delta.live_dirs.insert(key, slot_idx);
        }
    }

    fn apply_remove_parts_hinted(
        base: &MmapIndex,
        delta: &mut DeltaOverlay,
        full_path: &Path,
        parent_dir_hint: Option<u32>,
    ) {
        // An indexed root owns its entries: its folder going away (an unplugged drive) deletes nothing.
        if base.roots.iter().any(|r| Path::new(&r.path) == full_path) {
            return;
        }
        let full_path = &*crate::paths::index_path(full_path);
        let full_cow = full_path.to_string_lossy();
        let full_str: &str = full_cow.as_ref();
        let ec = base.entry_count();
        let base_info =
            Self::find_base_entry_id_hinted(base, full_path, parent_dir_hint).map(|bid| {
                let rec = base.entries()[bid as usize];
                (bid, rec.is_dir(), base.subtree_end_of(bid))
            });
        delta.live_events_total += 1;
        if let Some((bid, is_dir, subtree_end)) = base_info {
            if is_dir {
                delta.mark_range_deleted(bid, subtree_end.min(ec as u32).max(bid + 1), ec);
            } else {
                delta.mark_id_deleted(bid, ec);
            }
        }
        if let Some(&idx) = delta.path_to_added.get(full_str) {
            delta.retire_live_slot(idx as usize);
        }
        delta.retire_live_subtree_excluding_roots(full_str, &base.roots);
    }

    /// Pending changes that only a rescan can fold into the index (dead temp-file slots are recycled in O(1)).
    pub fn delta_dirty_count(&self) -> usize {
        let st = self.state.read().unwrap();
        st.delta.dirty_count()
    }

    /// Pending changes belonging to online roots (excluding `offline_roots` whose deltas must wait until remount).
    pub fn delta_dirty_count_excluding(&self, offline_roots: &[String]) -> usize {
        let st = self.state.read().unwrap();
        if offline_roots.is_empty() {
            return st.delta.dirty_count();
        }
        st.delta.dirty_count_excluding_roots(
            &st.base.roots,
            st.base.entry_count() as u32,
            offline_roots,
        )
    }

    fn find_base_entry_id_hinted(
        base: &MmapIndex,
        full_path: &Path,
        parent_dir_hint: Option<u32>,
    ) -> Option<u32> {
        // An indexed root nested in another one (`/home` in `/`) is not a child entry of its parent.
        if let Some(r) = base.roots.iter().find(|r| Path::new(&r.path) == full_path) {
            return Some(r.entry_id);
        }
        let name = full_path.file_name()?.as_bytes();
        let dir_id = match parent_dir_hint {
            Some(pid)
                if (pid as usize) < base.entry_count() && base.entries()[pid as usize].is_dir() =>
            {
                pid
            }
            _ => {
                let parent = full_path.parent()?.as_os_str().as_bytes();
                base.resolve_dir_id_bytes(parent)?
            }
        };
        base.find_direct_child(dir_id, name)
    }

    /// Refresh metadata (`mtime` / `size`) on surviving watched parent directories after child
    /// create/delete/move events without ever deleting children if a directory disappeared mid-burst.
    pub fn refresh_surviving_dirs_metadata(&self, dirs: &[PathBuf]) {
        if dirs.is_empty() {
            return;
        }
        let roots = &self.snapshot_base().roots;
        let prepared: Vec<(&Path, fs::Metadata)> = dirs
            .iter()
            .filter_map(|p| {
                let m = crate::watcher::lstat_in_roots(p, roots)?;
                m.is_dir().then_some((p.as_path(), m))
            })
            .collect();
        if prepared.is_empty() {
            return;
        }

        let mut j = self.rebuild_journal.lock().unwrap();
        if let Some(ref mut log) = *j {
            let prev_len = log.len();
            for &(p, ref m) in &prepared {
                log.push((
                    p.to_path_buf(),
                    true,
                    Some(PreStattedMeta::from_metadata(m)),
                ));
            }
            if log.len() >= 65_536 && prev_len.leading_zeros() > log.len().leading_zeros() {
                *log = coalesce_rebuild_journal(std::mem::take(log));
            }
        } else {
            let all_unchanged = {
                let st = self.state.read().unwrap();
                prepared.iter().all(|&(p, ref m)| {
                    let Some(s) = p.to_str() else {
                        return false;
                    };
                    let mtime_sec = m.mtime();
                    if let Some(&idx) = st.delta.path_to_added.get(s) {
                        let le = &st.delta.added[idx as usize];
                        return le.alive
                            && le.is_dir
                            && !le.is_symlink
                            && le.mtime_sec == mtime_sec;
                    }
                    let clamped = mtime_sec.clamp(0, u32::MAX as i64) as u32;
                    Self::find_base_entry_id_hinted(&st.base, p, None).is_some_and(|bid| {
                        let rec = st.base.entries()[bid as usize];
                        rec.is_dir()
                            && !rec.is_symlink()
                            && clamped as i64 == st.base.mtime_of(bid)
                            && !st.delta.is_base_deleted(bid)
                    })
                })
            };
            if all_unchanged {
                return;
            }
        }

        let dirty = self.mutate_delta_cow(|base, delta| {
            for &(p, ref m) in &prepared {
                Self::apply_upsert_parts_hinted(base, delta, p, m, None, true);
            }
        });
        drop(j);
        self.maybe_wake_compact(dirty);
    }
}

#[derive(Clone, Copy)]
enum JournalOp {
    Deleted {
        seq: u32,
    },
    Upsert {
        seq: u32,
        meta: Option<PreStattedMeta>,
    },
    DeleteThenUpsert {
        del_seq: u32,
        up_seq: u32,
        meta: Option<PreStattedMeta>,
    },
}

/// Coalesce per-path journal events in arrival order (`C7`), preserving pre-statted metadata
/// from the latest upsert on each path so replay under lock avoids `lstat` syscalls:
/// - `(p, false, _)`   -> `Deleted`
/// - `(p, true, meta)` -> `DeleteThenUpsert` if prior state was `Deleted` or `DeleteThenUpsert`, else `Upsert`
pub(super) fn coalesce_rebuild_journal(batch: Vec<JournalEntry>) -> Vec<JournalEntry> {
    if batch.len() <= 1 {
        return batch;
    }
    let mut per_path: FxHashMap<PathBuf, JournalOp> =
        FxHashMap::with_capacity_and_hasher(batch.len().min(4_096), Default::default());
    for (idx, (path, is_upsert, meta)) in batch.into_iter().enumerate() {
        let seq = idx as u32;
        match per_path.get_mut(&path) {
            None => {
                let op = if is_upsert {
                    JournalOp::Upsert { seq, meta }
                } else {
                    JournalOp::Deleted { seq }
                };
                per_path.insert(path, op);
            }
            Some(state) => {
                *state = if !is_upsert {
                    JournalOp::Deleted { seq }
                } else {
                    match *state {
                        JournalOp::Deleted { seq: del_seq }
                        | JournalOp::DeleteThenUpsert { del_seq, .. } => {
                            JournalOp::DeleteThenUpsert {
                                del_seq,
                                up_seq: seq,
                                meta,
                            }
                        }
                        JournalOp::Upsert { .. } => JournalOp::Upsert { seq, meta },
                    }
                };
            }
        }
    }

    let mut ordered: Vec<(u32, PathBuf, bool, Option<PreStattedMeta>)> =
        Vec::with_capacity(per_path.len() + 8);
    for (path, op) in per_path {
        match op {
            JournalOp::Deleted { seq } => ordered.push((seq, path, false, None)),
            JournalOp::Upsert { seq, meta } => ordered.push((seq, path, true, meta)),
            JournalOp::DeleteThenUpsert {
                del_seq,
                up_seq,
                meta,
            } => {
                ordered.push((del_seq, path.clone(), false, None));
                ordered.push((up_seq, path, true, meta));
            }
        }
    }
    ordered.sort_unstable_by_key(|&(seq, _, _, _)| seq);
    ordered.into_iter().map(|(_, p, u, m)| (p, u, m)).collect()
}
