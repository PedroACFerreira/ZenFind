//! Portable directory mtime poller (`Poller`) and recursive event applier (`ChangeFeed`, `ChangeApplier`).

#[allow(unused_imports)]
use std::path::{Path, PathBuf};
#[allow(unused_imports)]
use std::sync::atomic::Ordering;
#[allow(unused_imports)]
use std::sync::{Arc, Mutex};
#[allow(unused_imports)]
use std::time::{Duration, Instant};

#[allow(unused_imports)]
use rustc_hash::FxHashMap;

#[allow(unused_imports)]
use crate::index::{LiveIndex, MmapIndex};
#[allow(unused_imports)]
use crate::paths::{MetadataExt, OsStrExt};
#[allow(unused_imports)]
use crate::scanner::is_excluded_path;

#[allow(unused_imports)]
use super::fs_ops::{
    gone_child_probe, lstat_in_roots, maybe_record_skipped_path, prestatted, vanished_children_by,
};
#[allow(unused_imports)]
use super::vouch::{clear_bit, subtree_dir_count};
#[allow(unused_imports)]
use super::{WatchState, WatchedSnapshot, is_watch_skipped_dir_name};

/// Shortest pause between two rounds of [`Poller`].
#[cfg(not(target_os = "linux"))]
pub(super) const POLL_GAP: Duration = Duration::from_secs(2);
/// How often a full rescan looks for what [`Poller`] cannot see.
#[cfg(any(not(target_os = "linux"), test))]
pub(super) const EDIT_RESCAN: Duration = Duration::from_secs(60 * 60);

/// Stands in for the kernel's reports: looks at the modification time of every indexed folder over and
/// over, and lists those where it changed. Anything created, deleted or renamed changes it. An edit
/// inside a file does not, so that shows only when its folder is listed for another reason, or after
/// the rescan this asks for every [`EDIT_RESCAN`].
#[cfg(any(not(target_os = "linux"), test))]
pub(super) struct Poller {
    pub(super) live: Arc<LiveIndex>,
    pub(super) st: Arc<WatchState>,
    /// The index the last round went by.
    base: Option<Arc<MmapIndex>>,
    /// Folders changed so close to their listing that another change in the same second would not show.
    pub(super) suspect: rustc_hash::FxHashSet<PathBuf>,
    /// Roots whose drive is away.
    pub(super) away: rustc_hash::FxHashSet<u32>,
    last_rescan: Instant,
}

#[cfg(any(not(target_os = "linux"), test))]
impl Poller {
    pub(super) fn new(live: Arc<LiveIndex>, st: Arc<WatchState>) -> Self {
        Self {
            live,
            st,
            base: None,
            suspect: Default::default(),
            away: Default::default(),
            last_rescan: Instant::now(),
        }
    }

    pub(super) fn stopping(&self) -> bool {
        self.st.stop.load(Ordering::Relaxed)
    }

    pub(super) fn run(&mut self, min_gap: Duration) {
        while !self.stopping() {
            if self.st.rearm.swap(false, Ordering::AcqRel) {
                self.st.refresh_root_scan_times(&self.live.snapshot_base());
            }
            let began = Instant::now();
            self.round();
            self.st.armed.store(true, Ordering::Release);
            if self.last_rescan.elapsed() >= EDIT_RESCAN {
                self.last_rescan = Instant::now();
                self.st.lose_track();
            }
            // Spend at most a twentieth of the time looking.
            let gap = (began.elapsed() * 20).max(min_gap);
            let asleep = self.st.sync_done.lock().unwrap();
            let _ = self.st.sync_cv.wait_timeout_while(asleep, gap, |_| {
                !self.stopping() && !self.st.rearm.load(Ordering::Acquire)
            });
        }
    }

    /// Look at every folder once, and list those that changed.
    pub(super) fn round(&mut self) {
        let mut changed: Vec<PathBuf> = Vec::new();
        let mut looked = 0usize;
        {
            let (base, delta) = self.live.snapshot_state();
            let new_base = !self.base.as_ref().is_some_and(|b| Arc::ptr_eq(b, &base));
            if new_base {
                self.suspect.clear();
                self.away.clear();
                self.last_rescan = Instant::now();
                self.base = Some(Arc::clone(&base));
            }
            let mut look = |path: &Path, known: i64, unsure: bool| {
                looked += 1;
                if let Ok(m) = std::fs::symlink_metadata(path)
                    && m.is_dir()
                    && (unsure
                        || m.mtime().clamp(0, u32::MAX as i64) != known.clamp(0, u32::MAX as i64)
                        || self.suspect.contains(path))
                {
                    changed.push(path.to_path_buf());
                }
            };
            let dirs = base.dirs();
            let mut path = Vec::with_capacity(256);
            let mut r = 0usize;
            while r < dirs.len() {
                if self.st.stop.load(Ordering::Relaxed) {
                    return;
                }
                let id = dirs[r].entry_id;
                base.reconstruct_path_bytes(id, &mut path);
                let root = base.roots.iter().find(|m| m.entry_id == id);
                if delta.is_subtree_deleted(id)
                    || self.st.is_user_watch_skipped(&path)
                    || root.is_some_and(|m| root_is_away(&base, m, &self.st, &mut self.away))
                {
                    r += subtree_dir_count(&base, id).max(1);
                    continue;
                }
                r += 1;
                let indexed = base.mtime_of(id);
                let name = String::from_utf8_lossy(&path);
                let known = match delta.path_to_added.get(name.as_ref()) {
                    Some(&i) => delta.added[i as usize].mtime_sec,
                    None => indexed,
                };
                let unsure = new_base && indexed >= self.st.scanned_sec_for_entry(&base, id) - 1;
                look(Path::new(std::ffi::OsStr::from_bytes(&path)), known, unsure);
            }
            for &i in delta.live_dirs.values() {
                let le = &delta.added[i as usize];
                if le.alive && le.base_dir_id().is_none() {
                    look(Path::new(le.full_path.as_ref()), le.mtime_sec, false);
                }
            }
        }
        self.st.watch_count.store(looked, Ordering::Relaxed);
        self.st.watchable_dirs.store(looked, Ordering::Relaxed);
        for dir in changed {
            self.relist(dir);
        }
    }

    /// Bring what the index says is in `dir` up to date, and everything below folders new to it.
    pub(super) fn relist(&mut self, dir: PathBuf) {
        let mut todo = vec![dir];
        while let Some(dir) = todo.pop() {
            if self.stopping() {
                return;
            }
            let began = crate::now_unix_sec();
            let roots = &self.live.snapshot_base().roots;
            let Some(before) = lstat_in_roots(&dir, roots).filter(|m| m.is_dir()) else {
                self.suspect.remove(&dir);
                continue;
            };
            self.live.note_listed(&dir);
            let Some((found, gone)) = self.list(&dir, &before, &mut todo) else {
                // Not ours to read: trying again is of no use until it changes.
                self.live.refresh_surviving_dirs_metadata(&[dir]);
                continue;
            };
            if found.is_empty() && !gone.is_empty() {
                // Unplugged since this round looked at the root.
                let base = self.live.snapshot_base();
                let root = base.roots.iter().find(|m| Path::new(&m.path) == dir);
                if root.is_some_and(|m| root_is_away(&base, m, &self.st, &mut self.away)) {
                    continue;
                }
            }
            self.live.apply_event_batch(&gone);
            self.live.apply_prestatted_upserts(&found);
            self.live
                .refresh_surviving_dirs_metadata(std::slice::from_ref(&dir));
            let settled = lstat_in_roots(&dir, roots).is_some_and(|after| {
                after.mtime() == before.mtime() && !(began - 1..=began + 2).contains(&after.mtime())
            });
            if settled {
                self.suspect.remove(&dir);
            } else {
                self.suspect.insert(dir);
            }
        }
    }

    /// `(entries to add or update, entries to delete)` for `dir`, whose folders new to the index go to
    /// `new_dirs`. `None` if `dir` cannot be read.
    #[allow(clippy::type_complexity)]
    fn list(
        &self,
        dir: &Path,
        meta: &std::fs::Metadata,
        new_dirs: &mut Vec<PathBuf>,
    ) -> Option<(
        Vec<(PathBuf, crate::index::PreStattedMeta)>,
        Vec<(PathBuf, bool)>,
    )> {
        let (base, delta) = self.live.snapshot_state();
        let mut listed = Vec::new();
        for entry in std::fs::read_dir(dir).ok()? {
            let entry = entry.ok()?;
            let name = entry.file_name();
            let path = crate::paths::index_path(&dir.join(&name)).into_owned();
            if crate::scanner::is_skipped_entry_name(name.as_bytes()) {
                maybe_record_skipped_path(
                    Some(&self.st.live_skipped_paths),
                    &path,
                    name.as_bytes(),
                );
                continue;
            }
            let lossy = path.to_string_lossy();
            if is_excluded_path(&lossy) || base.roots.iter().any(|r| r.path == lossy) {
                continue;
            }
            let Ok(m) = entry.metadata() else {
                continue;
            };
            if m.is_dir() && crate::scanner::is_other_drive(meta, &m, &path) {
                continue;
            }
            listed.push((path, prestatted(&m)));
        }
        let mut is_gone = gone_child_probe(dir, &self.live.snapshot_base().roots)?;
        let gone = vanished_children_by(dir, &listed, &self.live, |name| {
            // Where case is ignored, `foo` still answers after `mv foo Foo`.
            is_gone(name)
                || listed.iter().any(|(p, _)| {
                    p.file_name()
                        .is_some_and(|n| n.as_bytes().eq_ignore_ascii_case(name))
                })
        });
        // A folder that is indexed already is looked at by itself: updating its time from here would
        // hide that it changed.
        listed.retain(|(path, m)| {
            let known = m.is_dir
                && match delta.path_to_added.get(path.to_string_lossy().as_ref()) {
                    Some(&i) => delta.added[i as usize].is_dir,
                    None => base
                        .resolve_dir_id_bytes(path.as_os_str().as_bytes())
                        .is_some_and(|id| !delta.is_subtree_deleted(id)),
                };
            if m.is_dir && !known {
                new_dirs.push(path.clone());
            }
            !known
        });
        Some((listed, gone))
    }
}

/// Whether the drive of `root` is unplugged: the path is missing, or an empty folder is left in its
/// place. Reports it once.
#[cfg(any(not(target_os = "linux"), test))]
pub(super) fn root_is_away(
    base: &MmapIndex,
    root: &crate::format::RootMeta,
    st: &WatchState,
    away: &mut rustc_hash::FxHashSet<u32>,
) -> bool {
    let path = Path::new(&root.path);
    let dev = crate::scanner::stat_dev(path);
    let is_away = dev.is_none_or(|dev| {
        let parent_dev = path.parent().and_then(crate::scanner::stat_dev);
        crate::scanner::is_emptied_mount_stub(base, root, dev, parent_dev, false)
    });
    if !is_away {
        away.remove(&root.entry_id);
    } else if away.insert(root.entry_id) {
        st.mark_unmounted_root(path);
    }
    is_away
}

/// Reports changes anywhere below the index roots to a [`ChangeFeed`] until dropped.
#[cfg(any(windows, target_os = "macos", test))]
pub(super) trait ChangeSource: Send + 'static {
    /// Wait until every change made before this call was reported. `false` if that cannot be told.
    fn flush(&self) -> bool;
}

/// What was reported of one path, as bits. Reports only say where to look: what is on disk decides.
#[cfg(any(windows, target_os = "macos", test))]
pub(super) mod change {
    pub const EDITED: u8 = 1;
    /// Created here, or moved here.
    pub const NEW: u8 = 2;
    /// Deleted, or moved away.
    pub const GONE: u8 = 4;
    /// Something unknown happened directly inside this folder.
    pub const LIST: u8 = 8;
    /// Changes anywhere below this folder went unreported, or its drive came or went.
    pub const LOST: u8 = 16;
}

/// Changes on their way from a [`ChangeSource`] to the [`ChangeApplier`].
#[cfg(any(windows, target_os = "macos", test))]
pub(super) struct ChangeFeed {
    pub(super) st: Arc<WatchState>,
    /// `None` once there were too many.
    pub(super) queue: Mutex<Option<Vec<(PathBuf, u8)>>>,
}

#[cfg(any(windows, target_os = "macos", test))]
impl ChangeFeed {
    const MOST: usize = 1 << 18;

    pub(super) fn report(&self, changes: impl IntoIterator<Item = (PathBuf, u8)>) {
        {
            let mut queue = self.queue.lock().unwrap();
            for change in changes {
                let Some(q) = queue.as_mut() else { break };
                if q.len() >= Self::MOST {
                    *queue = None;
                } else if q.last() != Some(&change) {
                    q.push(change);
                }
            }
        }
        self.st.wake();
    }

    pub(super) fn is_empty(&self) -> bool {
        self.queue
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(Vec::is_empty)
    }
}

/// Brings the index in line with the disk wherever a [`ChangeSource`] reports something.
#[cfg(any(windows, target_os = "macos", test))]
pub(super) struct ChangeApplier<S> {
    poller: Poller,
    feed: Arc<ChangeFeed>,
    source: S,
    /// Paths only written to, looked at together every [`Self::EDIT_GAP`].
    edited: std::collections::BTreeMap<PathBuf, u8>,
    edits_applied: Option<Instant>,
    /// Folders inside build/cache folders to list again every [`Self::CACHE_GAP`].
    caches: rustc_hash::FxHashSet<PathBuf>,
    caches_listed: Option<Instant>,
}

#[cfg(any(windows, target_os = "macos", test))]
impl<S: ChangeSource> ChangeApplier<S> {
    const EDIT_GAP: Duration = Duration::from_millis(200);
    const MOST_EDITED: usize = 4_096;
    const CACHE_GAP: Duration = Duration::from_secs(2);
    const MOST_CACHES: usize = 1_024;

    pub(super) fn new(poller: Poller, feed: Arc<ChangeFeed>, source: S) -> Self {
        Self {
            poller,
            feed,
            source,
            edited: Default::default(),
            edits_applied: None,
            caches: Default::default(),
            caches_listed: None,
        }
    }

    pub(super) fn run(&mut self, fresh_scan: bool) {
        let st = Arc::clone(&self.poller.st);
        if fresh_scan {
            // What changed between the scan and the first report.
            self.poller.round();
        }
        self.publish_watched();
        st.armed.store(true, Ordering::Release);
        while !self.poller.stopping() {
            if st.rearm.load(Ordering::Acquire) {
                st.refresh_root_scan_times(&self.poller.live.snapshot_base());
                self.publish_watched();
                st.rearm.store(false, Ordering::Release);
            }
            let ticket = st.sync_req.load(Ordering::Acquire);
            let asked = ticket > *st.sync_done.lock().unwrap();
            let flushed = asked && self.source.flush();
            let changes = self.feed.queue.lock().unwrap().replace(Vec::new());
            let had_queue = changes.is_some();
            if !had_queue {
                st.lose_track();
            }
            self.apply(changes.unwrap_or_default(), asked);
            if flushed && had_queue {
                st.ack_sync(ticket);
            } else if asked {
                st.sync_cv.notify_all();
            }
            let nap = self.nap();
            let asleep = st.sync_done.lock().unwrap();
            let _ = st.sync_cv.wait_timeout_while(asleep, nap, |_| {
                !self.poller.stopping()
                    && !st.rearm.load(Ordering::Acquire)
                    && st.sync_req.load(Ordering::Acquire) == ticket
                    && self.feed.is_empty()
            });
        }
    }

    /// How long nothing is due.
    fn nap(&self) -> Duration {
        let left = |waiting: bool, last: Option<Instant>, gap: Duration| {
            let left = last.map_or(Duration::ZERO, |t| gap.saturating_sub(t.elapsed()));
            if waiting { left } else { Duration::MAX }
        };
        left(!self.edited.is_empty(), self.edits_applied, Self::EDIT_GAP)
            .min(left(
                !self.caches.is_empty(),
                self.caches_listed,
                Self::CACHE_GAP,
            ))
            .min(Duration::from_secs(60 * 60))
    }

    /// Tell [`LiveWatcher::vouch_for`] and the status output which folders are covered.
    fn publish_watched(&self) {
        let st = &self.poller.st;
        let base = self.poller.live.snapshot_base();
        let dirs = base.dirs();
        let mut bits = vec![!0u64; dirs.len().div_ceil(64)];
        let (mut path, mut skipped, mut r) = (Vec::with_capacity(256), 0usize, 0usize);
        let user_skips = st.has_user_watch_skips.load(Ordering::Acquire);
        while r < dirs.len() {
            let id = dirs[r].entry_id;
            let mut skip =
                base.parent_id_of(id) != u32::MAX && is_watch_skipped_dir_name(base.name_bytes(id));
            if !skip && user_skips {
                base.reconstruct_path_bytes(id, &mut path);
                skip = st.is_user_watch_skipped(&path);
            }
            let n = if skip {
                subtree_dir_count(&base, id).max(1)
            } else {
                1
            };
            if skip {
                (r..r + n).for_each(|i| clear_bit(&mut bits, i));
                skipped += n;
            }
            r += n;
        }
        let watched = dirs.len().saturating_sub(skipped);
        st.watch_count.store(watched, Ordering::Relaxed);
        st.watchable_dirs.store(watched, Ordering::Relaxed);
        st.skipped_dirs.store(skipped, Ordering::Relaxed);
        if let Ok(mut snap) = st.watched_snap.write() {
            *snap = Some(WatchedSnapshot {
                base,
                dir_bits: bits,
                extra_dirs: Default::default(),
            });
        }
    }

    fn is_indexed_dir(&self, path: &Path) -> bool {
        let (base, delta) = self.poller.live.snapshot_state();
        match delta.path_to_added.get(path.to_string_lossy().as_ref()) {
            Some(&i) => delta.added[i as usize].is_dir,
            None => base
                .resolve_dir_id_bytes(path.as_os_str().as_bytes())
                .is_some_and(|id| !delta.is_subtree_deleted(id)),
        }
    }

    /// `now` leaves nothing for later: someone waits for the index to be up to date.
    fn apply(&mut self, changes: Vec<(PathBuf, u8)>, now: bool) {
        // In path order, so a folder comes right before everything below it.
        let mut due = std::collections::BTreeMap::new();
        for (path, what) in changes {
            let later = what == change::EDITED;
            let to = if later { &mut self.edited } else { &mut due };
            *to.entry(path).or_insert(0) |= what;
        }
        let is_due =
            |last: Option<Instant>, gap: Duration| last.is_none_or(|last| last.elapsed() >= gap);
        if !self.edited.is_empty()
            && (now
                || self.edited.len() >= Self::MOST_EDITED
                || is_due(self.edits_applied, Self::EDIT_GAP))
        {
            for (path, what) in std::mem::take(&mut self.edited) {
                *due.entry(path).or_insert(0) |= what;
            }
            self.edits_applied = Some(Instant::now());
        }
        if !self.caches.is_empty() && is_due(self.caches_listed, Self::CACHE_GAP) {
            for dir in std::mem::take(&mut self.caches) {
                *due.entry(dir).or_insert(0) |= change::LIST;
            }
            self.caches_listed = Some(Instant::now());
        }
        if !due.is_empty() {
            self.look_at(due);
        }
    }

    fn look_at(&mut self, due: std::collections::BTreeMap<PathBuf, u8>) {
        let live = Arc::clone(&self.poller.live);
        let st = Arc::clone(&self.poller.st);
        let base = live.snapshot_base();
        let away: Vec<bool> = base
            .roots
            .iter()
            .map(|root| {
                let away = &mut self.poller.away;
                let touched = due.keys().any(|p| p.starts_with(&root.path));
                touched && root_is_away(&base, root, &st, away)
            })
            .collect();
        let mut gone: Vec<(PathBuf, bool)> = Vec::new();
        let mut found = Vec::new();
        // Folders whose own time changed, folders to list, and folders to take in whole.
        let mut touched = std::collections::BTreeSet::new();
        let mut to_list = std::collections::BTreeSet::new();
        let mut new_dirs: Vec<PathBuf> = Vec::new();
        let mut names: FxHashMap<PathBuf, Option<rustc_hash::FxHashSet<std::ffi::OsString>>> =
            FxHashMap::default();
        for (path, what) in due {
            let bytes = path.as_os_str().as_bytes();
            let Some((root, _)) = base
                .roots
                .iter()
                .zip(&away)
                .filter(|(r, _)| crate::paths::bytes_is_under_root(bytes, r.path.as_bytes()))
                .max_by_key(|(r, _)| r.path.len())
                .filter(|(_, away)| !**away)
            else {
                continue;
            };
            if new_dirs.last().is_some_and(|d| path.starts_with(d)) {
                continue;
            }
            if what & change::LOST != 0 {
                st.mark_dirty_subtree(&path);
                continue;
            }
            let is_root = bytes == root.path.as_bytes();
            let lossy = path.to_string_lossy();
            if is_excluded_path(&lossy) {
                if let Some(name) = path.file_name() {
                    maybe_record_skipped_path(Some(&st.live_skipped_paths), &path, name.as_bytes());
                }
                continue;
            }
            let parent = path.parent().filter(|_| !is_root).map(Path::to_path_buf);
            if let Some(dir) = &parent {
                let dir_bytes = dir.as_os_str().as_bytes();
                if what & change::LIST == 0 && st.is_skipped_below(dir_bytes, root.path.len()) {
                    if what != change::EDITED
                        && !st.is_user_watch_skipped(dir_bytes)
                        && self.caches.len() < Self::MOST_CACHES
                    {
                        self.caches.insert(dir.clone());
                    }
                    continue;
                }
                // Inside a folder not in the index: new with it, or on a drive that is not indexed.
                // Listing the closest indexed folder tells which.
                if !self.is_indexed_dir(dir) {
                    let known = dir.ancestors().find(|a| self.is_indexed_dir(a));
                    to_list.extend(known.map(Path::to_path_buf));
                    continue;
                }
            }
            if what & change::LIST != 0 {
                if self.is_indexed_dir(&path) {
                    to_list.insert(path.clone());
                } else {
                    to_list.extend(parent.clone());
                }
            }
            // Where case is ignored, `foo` still answers after `mv foo Foo`.
            let mut is_listed = || {
                let (Some(dir), Some(name)) = (&parent, path.file_name()) else {
                    return true;
                };
                names
                    .entry(dir.clone())
                    .or_insert_with(|| {
                        let listing = std::fs::read_dir(dir).ok()?;
                        Some(listing.flatten().map(|e| e.file_name()).collect())
                    })
                    .as_ref()
                    .is_none_or(|names| names.contains(name))
            };
            let meta = lstat_in_roots(&path, &base.roots)
                .filter(|_| what & change::GONE == 0 || is_listed());
            if what & (change::NEW | change::GONE) != 0 || meta.is_none() {
                touched.extend(parent.clone());
            }
            let Some(meta) = meta else {
                // A root that is not there is not gone: its drive is.
                if !is_root {
                    gone.push((path, false));
                }
                continue;
            };
            if !meta.is_dir() {
                found.push((path, prestatted(&meta)));
            } else if is_root || (self.is_indexed_dir(&path) && what & change::GONE == 0) {
                if what & change::NEW != 0 {
                    to_list.insert(path);
                } else {
                    touched.insert(path);
                }
            } else {
                // New here, or put in the place of another one.
                if what & change::GONE != 0 {
                    gone.push((path.clone(), false));
                }
                found.push((path.clone(), prestatted(&meta)));
                new_dirs.push(path);
            }
        }
        live.apply_event_batch(&gone);
        live.apply_prestatted_upserts(&found);
        let touched: Vec<PathBuf> = touched.into_iter().collect();
        live.refresh_surviving_dirs_metadata(&touched);
        for dir in new_dirs.into_iter().chain(to_list) {
            self.poller.relist(dir);
        }
        self.poller.suspect.clear();
    }
}
