//! Two-tier real-time filesystem watcher for ZenFind.
//!
//! - **Tier 1 (`fanotify` Whole-Filesystem Mark):** When running with `CAP_SYS_ADMIN`
//!   (system daemon mode), places a **single watch per mounted drive** using
//!   `FAN_MARK_FILESYSTEM | FAN_REPORT_DFID_NAME` — covering tens of millions of files
//!   with almost zero kernel memory and instant startup.
//! - **Tier 2 (Unprivileged User `inotify`):** When running as a regular user without
//!   root, automatically arms `inotify` watches across priority user directories (capped at
//!   half of `max_user_watches`), updating dynamically on directory moves and creates.
//!
//! Neither tier sees changes made before it was armed or after a kernel queue overflow. The watcher
//! never hides that: it raises `needs_reconcile` and the daemon answers with a journaled rescan.

use std::collections::VecDeque;
use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rayon::prelude::*;
use rustc_hash::FxHashMap;

use crate::format_count;
use crate::index::{LiveIndex, MmapIndex};
use crate::scanner::{has_unindexed_below, is_excluded_path};

/// Hard ceiling on default user-mode watches (each pins roughly 1 KiB of kernel memory).
const DEFAULT_MAX_WATCHES: usize = 1_500_000;
/// Folders walked inline for one created / moved-in directory before a full reconcile takes over.
const SUBTREE_DIR_BUDGET: usize = 2_048;
/// Longest a freshness check may spend looking at unwatched folders before giving up: past this,
/// letting the caller walk the disk itself is cheaper.
const VERIFY_BUDGET: Duration = Duration::from_millis(100);
/// Longest a freshness check waits for the watcher thread to apply already queued events.
const SYNC_TIMEOUT: Duration = Duration::from_millis(250);

/// Fields after `active` default when absent, so older and newer clients and daemons interoperate.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct WatcherInfo {
    pub mode: String,
    /// Kernel watches held: one per folder for `inotify`, one per drive for `fanotify`.
    pub watch_count: usize,
    pub active: bool,
    /// Folders individually watched by `inotify` (0 for `fanotify`, which covers whole drives).
    #[serde(default)]
    pub watched_dirs: usize,
    /// Most folders `inotify` may watch (0 = no per-folder limit).
    #[serde(default)]
    pub watch_cap: usize,
    /// Some folders are NOT watched because `watch_cap` or the kernel's own limit was reached.
    #[serde(default)]
    pub watch_cap_hit: bool,
    /// Watches are still being placed, so coverage is not complete yet.
    #[serde(default)]
    pub arming: bool,
    /// Changes may have been missed and a catch-up rescan is pending.
    #[serde(default)]
    pub needs_reconcile: bool,
    /// Non-ignored project/user folders eligible for `inotify` watches.
    #[serde(default)]
    pub watchable_dirs: usize,
    /// Heavy build/cache/VCS/Trash folders intentionally skipped by `inotify`.
    #[serde(default)]
    pub skipped_dirs: usize,
}

impl WatcherInfo {
    /// Plain-language live coverage for status output (`dir_count` = folders in the index).
    pub fn coverage(&self, dir_count: u64) -> String {
        if !self.active {
            return "not watching (changes appear after the next rescan)".into();
        }
        let mut out = if self.mode.starts_with("fanotify") {
            format!("whole drives ({} watches)", self.watch_count)
        } else if self.skipped_dirs > 0 && self.watchable_dirs > 0 {
            format!(
                "{} of {} folders watched live ({} build/cache skipped)",
                format_count(self.watch_count as u64),
                format_count(self.watchable_dirs as u64),
                format_count(self.skipped_dirs as u64)
            )
        } else {
            format!(
                "{} of {} folders watched live",
                format_count(self.watch_count as u64),
                format_count(dir_count)
            )
        };
        if self.watch_cap_hit {
            out.push_str(&format!(
                ", LIMIT of {} REACHED: changes in the rest appear after the next rescan",
                format_count(self.watch_cap as u64)
            ));
        }
        if self.arming {
            out.push_str(", still adding folders");
        }
        if self.needs_reconcile {
            out.push_str(", catch-up rescan pending");
        }
        out
    }
}

/// Compact snapshot of directories currently holding live `inotify` watches.
struct WatchedSnapshot {
    base: Arc<MmapIndex>,
    dir_bits: Vec<u64>,
    extra_dirs: rustc_hash::FxHashSet<Box<Path>>,
}

/// Flags and counters shared between a watcher thread and its `LiveWatcher` handle.
struct WatchState {
    stop: AtomicBool,
    active: AtomicBool,
    armed: AtomicBool,
    rearm: AtomicBool,
    needs_reconcile: AtomicBool,
    /// Changes went unseen and nothing says where, so no answer can be vouched for. Known gaps (a new
    /// folder that got no watch) only raise `needs_reconcile`: `is_dir_live_watched` sees them itself.
    blind: AtomicBool,
    /// The rescan answering `blind` is running: until it lands the index is still stale.
    catching_up: AtomicBool,
    cap_hit: AtomicBool,
    /// Every index root is covered by a whole-drive watch.
    all_drives: bool,
    /// Tickets of `LiveWatcher::sync`: requested, and applied by the watcher thread.
    sync_req: AtomicU64,
    sync_done: Mutex<u64>,
    sync_cv: Condvar,
    watch_count: AtomicUsize,
    watch_cap: AtomicUsize,
    watchable_dirs: AtomicUsize,
    skipped_dirs: AtomicUsize,
    /// `eventfd` used to wake sleeping `poll(-1)` watcher loops instantly on `rearm()` or `stop()`.
    wake_fd: i32,
    watched_snap: std::sync::RwLock<Option<WatchedSnapshot>>,
    /// Unindexed entries (`.snapshots`, `timeshift-btrfs`, `.zfn.tmp.*`) observed live after scan.
    live_skipped_paths: Mutex<Vec<String>>,
}

impl WatchState {
    fn new(needs_reconcile: bool, all_drives: bool) -> Self {
        Self {
            stop: AtomicBool::new(false),
            active: AtomicBool::new(true),
            armed: AtomicBool::new(false),
            rearm: AtomicBool::new(false),
            needs_reconcile: AtomicBool::new(needs_reconcile),
            blind: AtomicBool::new(needs_reconcile),
            catching_up: AtomicBool::new(false),
            cap_hit: AtomicBool::new(false),
            all_drives,
            sync_req: AtomicU64::new(0),
            sync_done: Mutex::new(0),
            sync_cv: Condvar::new(),
            watch_count: AtomicUsize::new(0),
            watch_cap: AtomicUsize::new(0),
            watchable_dirs: AtomicUsize::new(0),
            skipped_dirs: AtomicUsize::new(0),
            wake_fd: unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) },
            watched_snap: std::sync::RwLock::new(None),
            live_skipped_paths: Mutex::new(Vec::new()),
        }
    }

    fn lose_track(&self) {
        self.blind.store(true, Ordering::Release);
        self.needs_reconcile.store(true, Ordering::Release);
    }

    /// Every event queued before `ticket` was issued is now in the index.
    fn ack_sync(&self, ticket: u64) {
        let mut done = self.sync_done.lock().unwrap();
        if ticket > *done {
            *done = ticket;
            self.sync_cv.notify_all();
        }
    }

    fn wake(&self) {
        if self.wake_fd >= 0 {
            let val: u64 = 1;
            unsafe {
                let _ = libc::write(
                    self.wake_fd,
                    (&val as *const u64).cast::<libc::c_void>(),
                    std::mem::size_of::<u64>(),
                );
            }
        }
    }

    fn drain_wake(&self) {
        if self.wake_fd >= 0 {
            let mut val: u64 = 0;
            unsafe {
                let _ = libc::read(
                    self.wake_fd,
                    (&mut val as *mut u64).cast::<libc::c_void>(),
                    std::mem::size_of::<u64>(),
                );
            }
        }
    }
}

impl Drop for WatchState {
    fn drop(&mut self) {
        if self.wake_fd >= 0 {
            unsafe { libc::close(self.wake_fd) };
        }
    }
}

pub struct LiveWatcher {
    st: Arc<WatchState>,
    handle: Option<thread::JoinHandle<()>>,
    mode: String,
    whole_drive: bool,
}

impl LiveWatcher {
    /// Start the best available real-time watcher for `roots`:
    /// tries `fanotify` whole-filesystem marks first, falls back to user-mode `inotify`.
    ///
    /// `fresh_scan` says the index was scanned moments ago: `inotify` then compares each folder with
    /// the index as its watch lands, which closes the gap. Otherwise (and always for `fanotify`) the
    /// watcher starts with `needs_reconcile` set, since changes made while nobody watched went unseen.
    pub fn start(roots: Vec<PathBuf>, live: Arc<LiveIndex>, fresh_scan: bool) -> Self {
        // Tier 1: Try `fanotify` whole-filesystem watch (1 watch per mount!).
        if let Ok((fan_fd, armed)) = init_fanotify_for_mounts(&roots) {
            let mode = if armed == roots.len() {
                "fanotify (whole-drive)".to_string()
            } else {
                format!("fanotify ({armed} of {} drives)", roots.len())
            };
            let st = WatchState::new(true, armed == roots.len());
            let watcher = Self::spawn("zenfind-fanotify", mode, true, st, move |st| {
                st.watch_count.store(armed, Ordering::Relaxed);
                st.armed.store(true, Ordering::Release);
                run_fanotify_loop(fan_fd, live, st);
            });
            if watcher.handle.is_none() {
                unsafe { libc::close(fan_fd) };
            }
            return watcher;
        }

        // Tier 2: Unprivileged user-mode `inotify` watcher.
        let max_sys = std::fs::read_to_string("/proc/sys/fs/inotify/max_user_watches")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(65_536);
        let requested = std::env::var("ZENFIND_MAX_WATCHES").ok();
        let cap = user_watch_cap(max_sys, requested.as_deref());
        Self::start_inotify(roots, live, cap, fresh_scan)
    }

    fn start_inotify(
        roots: Vec<PathBuf>,
        live: Arc<LiveIndex>,
        cap: usize,
        fresh_scan: bool,
    ) -> Self {
        Self::spawn(
            "zenfind-inotify",
            "inotify (user-mode)".into(),
            false,
            WatchState::new(!fresh_scan, false),
            move |st| {
                if let Some(mut ino) = Inotify::new(live, Arc::clone(st), cap) {
                    ino.run(&roots, fresh_scan);
                }
            },
        )
    }

    fn spawn(
        name: &str,
        mode: String,
        whole_drive: bool,
        st: WatchState,
        body: impl FnOnce(&Arc<WatchState>) + Send + 'static,
    ) -> Self {
        struct ActiveDropGuard(Arc<WatchState>);
        impl Drop for ActiveDropGuard {
            fn drop(&mut self) {
                self.0.active.store(false, Ordering::Release);
            }
        }
        let st = Arc::new(st);
        let st_c = Arc::clone(&st);
        let handle = thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                let _guard = ActiveDropGuard(Arc::clone(&st_c));
                body(&st_c);
            })
            .ok();
        if handle.is_none() {
            st.active.store(false, Ordering::Release);
        }
        Self {
            st,
            handle,
            mode,
            whole_drive,
        }
    }

    /// Zero-allocation status tuple `(needs_reconcile, armed, cap_hit)` for the 1 Hz daemon loop.
    #[inline]
    pub fn status_flags(&self) -> (bool, bool, bool) {
        (
            self.needs_reconcile(),
            self.is_armed(),
            self.st.cap_hit.load(Ordering::Relaxed),
        )
    }

    pub fn info(&self) -> WatcherInfo {
        let watch_count = self.st.watch_count.load(Ordering::Relaxed);
        WatcherInfo {
            mode: self.mode.clone(),
            watch_count,
            active: self.st.active.load(Ordering::Acquire) && !self.st.stop.load(Ordering::Relaxed),
            watched_dirs: if self.whole_drive { 0 } else { watch_count },
            watch_cap: self.st.watch_cap.load(Ordering::Relaxed),
            watch_cap_hit: self.st.cap_hit.load(Ordering::Relaxed),
            arming: !self.is_armed(),
            needs_reconcile: self.needs_reconcile() || self.st.catching_up.load(Ordering::Acquire),
            watchable_dirs: self.st.watchable_dirs.load(Ordering::Relaxed),
            skipped_dirs: self.st.skipped_dirs.load(Ordering::Relaxed),
        }
    }

    /// `true` once no arming pass is running or queued (or the watcher is dead and never will arm).
    pub fn is_armed(&self) -> bool {
        !self.st.active.load(Ordering::Acquire)
            || (self.st.armed.load(Ordering::Acquire) && !self.st.rearm.load(Ordering::Acquire))
    }

    /// Call once a finished rescan is live: whatever it had to catch up on is indexed now. Tops up
    /// `inotify` watches without dropping the ones already held, so folders the rescan discovered
    /// become live with no blind window.
    pub fn rearm(&self) {
        if let Ok(mut g) = self.st.live_skipped_paths.lock() {
            g.retain(|p| std::fs::symlink_metadata(p).is_ok());
        }
        if !self.whole_drive {
            self.st.rearm.store(true, Ordering::Release);
            self.st.wake();
        }
        self.st.catching_up.store(false, Ordering::Release);
    }

    /// Events may have been missed: a rescan is needed before the index is trustworthy again.
    pub fn needs_reconcile(&self) -> bool {
        self.st.needs_reconcile.load(Ordering::Acquire)
    }

    pub fn request_reconcile(&self) {
        self.st.needs_reconcile.store(true, Ordering::Release);
    }

    /// Clear the flag. Call BEFORE the rescan starts, so an overflow during it queues another one.
    pub fn clear_reconcile(&self) {
        // Raised before the other goes down, so no reader sees both clear.
        if self.st.blind.load(Ordering::Acquire) {
            self.st.catching_up.store(true, Ordering::Release);
            self.st.blind.store(false, Ordering::Release);
        }
        self.st.needs_reconcile.store(false, Ordering::Release);
    }

    /// Wait until every filesystem change made before this call is in the index.
    fn sync(&self) -> bool {
        let ticket = self.st.sync_req.fetch_add(1, Ordering::AcqRel) + 1;
        self.st.wake();
        let done = self.st.sync_done.lock().unwrap();
        let (done, _) = self
            .st
            .sync_cv
            .wait_timeout_while(done, SYNC_TIMEOUT, |d| *d < ticket)
            .unwrap();
        *done >= ticket
    }

    pub fn stop(&mut self) {
        self.st.stop.store(true, Ordering::Relaxed);
        self.st.wake();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }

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
        let trusted = || {
            self.st.active.load(Ordering::Acquire)
                && !self.st.stop.load(Ordering::Relaxed)
                && self.is_armed()
                && !self.st.blind.load(Ordering::Acquire)
                && !self.st.catching_up.load(Ordering::Acquire)
        };
        let canon = canon_dir.to_str()?;
        if !trusted() || is_excluded_path(canon) || has_unindexed_below(canon) {
            return None;
        }
        let dir_meta = std::fs::symlink_metadata(canon_dir).ok()?;
        // Queued events may themselves reveal a gap, so look at the flags again afterwards.
        if !dir_meta.is_dir() || !self.sync() || !trusted() {
            return None;
        }
        let (base, delta) = live.snapshot_state();
        let below = |p: &str, dir: &str| -> Option<usize> {
            let dir = dir.trim_end_matches('/');
            let rest = p.strip_prefix(dir)?;
            (rest.is_empty() || rest.starts_with('/')).then_some(dir.len())
        };
        let root = base
            .roots
            .iter()
            .filter(|r| below(canon, &r.path).is_some())
            .max_by_key(|r| r.path.len())?;
        let root_live_dev = std::fs::symlink_metadata(&root.path).ok()?.dev();
        if dir_meta.dev() != root_live_dev {
            return None;
        }
        // Any nested `.snapshots`, `timeshift-btrfs`, or `.zfn.tmp.*` below `canon` makes the index
        // incomplete for `find`/`fd` unless that entry has already been removed.
        if base
            .roots
            .iter()
            .flat_map(|r| &r.skipped_paths)
            .any(|sp| below(sp, canon).is_some() && std::fs::symlink_metadata(sp).is_ok())
        {
            return None;
        }
        if let Ok(live_sp) = self.st.live_skipped_paths.lock()
            && live_sp
                .iter()
                .any(|sp| below(sp, canon).is_some() && std::fs::symlink_metadata(sp).is_ok())
        {
            return None;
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
                return None;
            }
        }
        if self.whole_drive {
            return self.st.all_drives.then(Vec::new);
        }

        let root_id_opt = base
            .resolve_dir_id(canon)
            .filter(|&id| !delta.is_subtree_deleted(id));
        let rank_end = |id: u32| base.dir_rank_inclusive(base.subtree_end_of(id) - 1);
        let root_ranks = root_id_opt.map(|rid| (dir_rank(&base, rid), rank_end(rid)));

        // Copy only the tiny `dir_bits` word slice covering `canon` and check live `extra_dirs`
        // so `watched_snap` read lock is dropped in microseconds!
        let mut in_the_way: Vec<Unvouched> = Vec::new();
        let mut canon_known = false;
        let (word_base, local_bits): (usize, Vec<u64>) = {
            let guard = self.st.watched_snap.read().ok()?;
            let snap = guard.as_ref().filter(|s| Arc::ptr_eq(&s.base, &base))?;
            let watched = |id: u32| bit(&snap.dir_bits, dir_rank(&base, id));
            let check_live_dir = |idx: u32, canon_known: &mut bool, out: &mut Vec<Unvouched>| {
                let le = &delta.added[idx as usize];
                let path = le.full_path.as_ref();
                if le.base_dir_id().is_none()
                    && let Some(skip) = below(path, canon)
                {
                    *canon_known |= path == canon;
                    if let Some(m) = max_depth {
                        let rel_depth = path[skip..].bytes().filter(|&b| b == b'/').count();
                        if rel_depth >= m {
                            return;
                        }
                    }
                    if snap.extra_dirs.contains(Path::new(path))
                        || base.resolve_dir_id(path).is_some_and(watched)
                    {
                        return;
                    }
                    if !may(Path::new(path), libc::R_OK | libc::X_OK) {
                        out.push(Unvouched::closed(path));
                    } else if !exempt.filters(path, skip) {
                        out.push(Unvouched::unseen(path, skip));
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
            return canon_known.then_some(in_the_way);
        };
        let entries = base.entries();
        let depth_cap: Option<u8> = max_depth
            .and_then(|m| (entries[root_id as usize].depth as usize).checked_add(m))
            .and_then(|d| (d < 255).then_some(d as u8));
        let (mut r, end) = root_ranks.unwrap();
        let can_collapse_ignored = exempt.collapse_ignored && exempt.filtered.is_empty();
        let mut ignored_end = 0u32;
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
            if can_collapse_ignored
                && id != root_id
                && id >= ignored_end
                && crate::search::is_ignored_dir_name(base.name_bytes(id))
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
        let started = Instant::now();
        let skip = canon.trim_end_matches('/').len();
        let from_scan: Option<Vec<Vec<Unvouched>>> = unwatched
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
                        return None;
                    }
                    base.reconstruct_path_bytes(id, &mut path);
                    let name = String::from_utf8_lossy(&path);
                    let blocked =
                        match folder_state(&path, base.mtime_of(id), base.header.built_unix_sec) {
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
                                Unvouched::unseen(&name, skip)
                            }
                        };
                    if name.contains('\u{fffd}') {
                        return None;
                    }
                    local.push(blocked);
                }
                Some(local)
            })
            .collect();
        for batch in from_scan? {
            in_the_way.extend(batch);
        }
        in_the_way.sort_unstable();
        in_the_way.dedup();
        Some(in_the_way)
    }
}

/// A folder the index cannot answer for.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Unvouched {
    pub path: String,
    /// Its permissions keep this user out, so a tool walking the disk stops there too.
    pub closed: bool,
}

impl Unvouched {
    fn closed(path: &str) -> Self {
        Self {
            path: path.to_string(),
            closed: true,
        }
    }

    /// Names the outermost build/cache folder around `path` when there is one, as those go unwatched
    /// whole. `root_len` is the length of the searched folder.
    fn unseen(path: &str, root_len: usize) -> Self {
        let heavy = |p: &&str| {
            let name = p.rsplit('/').next().unwrap_or(p);
            crate::search::is_ignored_dir_name(name.as_bytes())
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
    /// True when the caller never drops a folder via `-path`/`-false` without walking it.
    pub collapse_ignored: bool,
}

impl Exempt {
    fn filters(&self, path: &str, root_len: usize) -> bool {
        !self.filtered.is_empty()
            && ancestors_below(path, root_len).any(|p| {
                self.filtered.contains(p)
                    || self.filtered.contains(p.rsplit('/').next().unwrap_or(p))
            })
    }
}

enum FolderState {
    /// Untouched since before the scan began (a change within the scan's own second would not show in
    /// the timestamps). The change time also gives away new permissions and restored timestamps.
    Unchanged,
    /// There, but this user may not list it or look inside.
    Unreadable,
    Unknown,
}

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
    if !mine && !may(p, libc::R_OK | libc::X_OK) {
        return FolderState::Unreadable;
    }
    if m.mtime() == indexed_mtime && m.mtime().max(m.ctime()) < scan_started {
        FolderState::Unchanged
    } else {
        FolderState::Unknown
    }
}

fn may(path: &Path, mode: i32) -> bool {
    CString::new(path.as_os_str().as_bytes())
        .is_ok_and(|c| unsafe { libc::access(c.as_ptr(), mode) } == 0)
}

impl Drop for LiveWatcher {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Default to half the per-user kernel limit, leaving the rest for IDEs and other apps.
fn user_watch_cap(max_sys: usize, requested: Option<&str>) -> usize {
    match requested.and_then(|v| v.trim().parse::<usize>().ok()) {
        Some(n) => n.clamp(1, max_sys.max(1)),
        None => (max_sys / 2).clamp(4_096, DEFAULT_MAX_WATCHES),
    }
}

fn maybe_record_skipped_path(
    live_skipped: Option<&Mutex<Vec<String>>>,
    path: &Path,
    name_bytes: &[u8],
) {
    if (name_bytes == b".snapshots"
        || name_bytes == b"timeshift-btrfs"
        || crate::scanner::is_zenfind_temp_name(name_bytes))
        && let Some(mtx) = live_skipped
        && let Ok(mut guard) = mtx.lock()
    {
        let cp = path.to_string_lossy().into_owned();
        if guard.len() < 4_096 && !guard.iter().any(|p| p == &cp) {
            guard.push(cp);
        }
    }
}

fn upsert_children_mode(
    dir: &Path,
    live: &LiveIndex,
    walk_ignored: bool,
    live_skipped: Option<&Mutex<Vec<String>>>,
    mut on_subdir: impl FnMut(PathBuf),
) -> bool {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return false;
    };
    let mut skipped_ignored = false;
    for ent in rd.flatten() {
        let ep = ent.path();
        let fname = ent.file_name();
        if is_excluded_path(&ep.to_string_lossy()) {
            maybe_record_skipped_path(live_skipped, &ep, fname.as_bytes());
            continue;
        }
        live.upsert_path(&ep);
        if ent
            .file_type()
            .is_ok_and(|ft| ft.is_dir() && !ft.is_symlink())
        {
            if !walk_ignored && crate::search::is_ignored_dir_name(fname.as_bytes()) {
                skipped_ignored = true;
            } else {
                on_subdir(ep);
            }
        }
    }
    skipped_ignored
}

/// Upsert every non-excluded child of `dir`, passing real non-ignored subfolders to `on_subdir`.
/// Returns `true` if any ignored-name directory (e.g. `node_modules`, `.git`, `target`) was skipped
/// so the caller can schedule a reconcile for its contents without wasting watches on it.
fn upsert_children(
    dir: &Path,
    live: &LiveIndex,
    live_skipped: Option<&Mutex<Vec<String>>>,
    on_subdir: impl FnMut(PathBuf),
) -> bool {
    upsert_children_mode(dir, live, false, live_skipped, on_subdir)
}

/// Bounded symlink-safe recursive upsert for moved-in / newly created directories. `on_dir` runs
/// before each folder is listed. Returns `false` if the budget ran out or any ignored-name folder
/// was skipped (caller should schedule a reconcile).
fn upsert_subtree_bounded(
    root_dir: PathBuf,
    live: &LiveIndex,
    live_skipped: Option<&Mutex<Vec<String>>>,
    on_dir: impl FnMut(&Path),
) -> bool {
    upsert_subtree_bounded_with(
        root_dir,
        live,
        false,
        SUBTREE_DIR_BUDGET,
        live_skipped,
        on_dir,
    )
}

fn upsert_subtree_bounded_with(
    root_dir: PathBuf,
    live: &LiveIndex,
    walk_ignored: bool,
    budget: usize,
    live_skipped: Option<&Mutex<Vec<String>>>,
    mut on_dir: impl FnMut(&Path),
) -> bool {
    let mut subq = VecDeque::from([root_dir]);
    let mut skipped_ignored = false;
    for _ in 0..budget {
        let Some(d) = subq.pop_front() else {
            return !skipped_ignored;
        };
        on_dir(&d);
        if upsert_children_mode(&d, live, walk_ignored, live_skipped, |sub| {
            subq.push_back(sub)
        }) {
            skipped_ignored = true;
        }
    }
    subq.is_empty() && !skipped_ignored
}

/// Check if an on-disk directory subtree has at most `limit` directories without mutating `live`.
fn subtree_fits_budget(root_dir: &Path, limit: usize) -> bool {
    let mut subq = VecDeque::from([root_dir.to_path_buf()]);
    let mut seen = 0usize;
    while let Some(d) = subq.pop_front() {
        seen += 1;
        if seen > limit {
            return false;
        }
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for ent in rd.flatten() {
            if ent
                .file_type()
                .is_ok_and(|ft| ft.is_dir() && !ft.is_symlink())
            {
                if crate::search::is_ignored_dir_name(ent.file_name().as_bytes()) {
                    return false;
                }
                let ep = ent.path();
                if !is_excluded_path(&ep.to_string_lossy()) {
                    subq.push_back(ep);
                }
            }
        }
    }
    true
}

// ---------- Tier 1: `fanotify` Whole-Filesystem Watcher ----------

const FAN_CLASS_NOTIF: libc::c_uint = 0x0000_0000;
const FAN_CLOEXEC: libc::c_uint = 0x0000_0001;
const FAN_NONBLOCK: libc::c_uint = 0x0000_0002;
const FAN_REPORT_FID: libc::c_uint = 0x0000_0200;
const FAN_REPORT_DIR_FID: libc::c_uint = 0x0000_0400;
const FAN_REPORT_NAME: libc::c_uint = 0x0000_0800;
const FAN_REPORT_DFID_NAME: libc::c_uint = FAN_REPORT_DIR_FID | FAN_REPORT_NAME;

const FAN_MARK_ADD: libc::c_uint = 0x0000_0001;
const FAN_MARK_FILESYSTEM: libc::c_uint = 0x0000_0100;

const FAN_ATTRIB: u64 = 0x0000_0004;
const FAN_CLOSE_WRITE: u64 = 0x0000_0008;
const FAN_MOVED_FROM: u64 = 0x0000_0040;
const FAN_MOVED_TO: u64 = 0x0000_0080;
const FAN_CREATE: u64 = 0x0000_0100;
const FAN_DELETE: u64 = 0x0000_0200;
const FAN_Q_OVERFLOW: u64 = 0x0000_4000;
const FAN_ONDIR: u64 = 0x4000_0000;

const FAN_EVENT_INFO_TYPE_DFID_NAME: u8 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
struct FanotifyEventMetadata {
    event_len: u32,
    vers: u8,
    reserved: u8,
    metadata_len: u16,
    mask: u64,
    fd: i32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FanotifyEventInfoHeader {
    info_type: u8,
    pad: u8,
    len: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FileHandleHeader {
    handle_bytes: u32,
    handle_type: i32,
}

/// Returns the `fanotify` descriptor and how many of `roots` it actually covers.
fn init_fanotify_for_mounts(roots: &[PathBuf]) -> io::Result<(i32, usize)> {
    let flags =
        FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK | FAN_REPORT_FID | FAN_REPORT_DFID_NAME;
    let fd = unsafe {
        libc::fanotify_init(
            flags,
            (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let mask = FAN_CREATE
        | FAN_DELETE
        | FAN_MOVED_FROM
        | FAN_MOVED_TO
        | FAN_ATTRIB
        | FAN_CLOSE_WRITE
        | FAN_ONDIR;

    let mut armed = 0usize;
    let mut failed = Vec::new();
    for root in roots {
        let Ok(cpath) = CString::new(root.as_os_str().as_bytes()) else {
            continue;
        };
        let rc = unsafe {
            libc::fanotify_mark(
                fd,
                FAN_MARK_ADD | FAN_MARK_FILESYSTEM,
                mask,
                libc::AT_FDCWD,
                cpath.as_ptr(),
            )
        };
        if rc == 0 {
            armed += 1;
        } else {
            failed.push((root, io::Error::last_os_error()));
        }
    }

    if armed == 0 {
        unsafe { libc::close(fd) };
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "no fanotify filesystem marks could be armed",
        ));
    }

    // Only worth reporting here: with zero marks the caller falls back to `inotify` instead.
    for (root, e) in failed {
        eprintln!(
            "[zenfindd] warning: cannot watch {} live: {e}",
            root.display()
        );
    }
    Ok((fd, armed))
}

fn is_under_any_root(path: &str, roots: &[String]) -> bool {
    roots.iter().any(|r| {
        r == "/"
            || path == r
            || (path.starts_with(r.as_str()) && path.as_bytes().get(r.len()) == Some(&b'/'))
    })
}

fn run_fanotify_loop(fan_fd: i32, live: Arc<LiveIndex>, st: &WatchState) {
    // Open one directory fd + its `f_fsid` per root, then immediately drop `MmapIndex` so compaction can free it!
    let (mount_fds, root_prefixes): (Vec<(i32, [u8; 8])>, Vec<String>) = {
        let base = live.snapshot_base();
        let prefixes: Vec<String> = base
            .roots
            .iter()
            .map(|r| {
                if r.path == "/" {
                    "/".to_string()
                } else {
                    r.path.trim_end_matches('/').to_string()
                }
            })
            .collect();
        let fds = base
            .roots
            .iter()
            .filter_map(|r| {
                let c = CString::new(r.path.as_bytes()).ok()?;
                let fd = unsafe {
                    libc::open(
                        c.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    return None;
                }
                let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
                let fsid = if unsafe { libc::fstatfs(fd, &mut sfs) } == 0 {
                    unsafe { std::mem::transmute::<libc::fsid_t, [u8; 8]>(sfs.f_fsid) }
                } else {
                    [0u8; 8]
                };
                Some((fd, fsid))
            })
            .collect();
        (fds, prefixes)
    };

    let mut handle_cache: FxHashMap<Vec<u8>, PathBuf> = FxHashMap::default();
    let mut buf = vec![0u8; 64 * 1024];

    while !st.stop.load(Ordering::Relaxed) {
        let mut pfds = [fan_fd, st.wake_fd].map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        if unsafe { libc::poll(pfds.as_mut_ptr(), 2, 250) } <= 0 {
            continue;
        }
        if (pfds[1].revents & libc::POLLIN) != 0 {
            st.drain_wake();
        }
        let ticket = st.sync_req.load(Ordering::Acquire);
        let nread = unsafe { libc::read(fan_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if nread <= 0 {
            // Queue empty: everything up to the ticket has been applied. Otherwise come back for it.
            st.ack_sync(ticket);
            continue;
        }
        if ticket > *st.sync_done.lock().unwrap() {
            st.wake();
        }
        let nread = nread as usize;
        let mut off = 0usize;
        while off + std::mem::size_of::<FanotifyEventMetadata>() <= nread {
            let meta = unsafe {
                std::ptr::read_unaligned(buf.as_ptr().add(off) as *const FanotifyEventMetadata)
            };
            if meta.event_len == 0 || off + (meta.event_len as usize) > nread {
                break;
            }
            let ev_end = off + meta.event_len as usize;
            if (meta.mask & FAN_Q_OVERFLOW) != 0 {
                eprintln!(
                    "[zenfindd] warning: fanotify event queue overflowed — scheduling rescan"
                );
                st.lose_track();
                off = ev_end;
                continue;
            }
            let mut info_off = off + meta.metadata_len as usize;

            while info_off + 4 <= ev_end {
                let ihdr = unsafe {
                    std::ptr::read_unaligned(
                        buf.as_ptr().add(info_off) as *const FanotifyEventInfoHeader
                    )
                };
                if ihdr.len == 0 || info_off + (ihdr.len as usize) > ev_end {
                    break;
                }
                if ihdr.info_type == FAN_EVENT_INFO_TYPE_DFID_NAME {
                    let fh_start = info_off + 12;
                    if fh_start + 8 <= info_off + (ihdr.len as usize) {
                        let fh_hdr = unsafe {
                            std::ptr::read_unaligned(
                                buf.as_ptr().add(fh_start) as *const FileHandleHeader
                            )
                        };
                        let fh_total = 8 + fh_hdr.handle_bytes as usize;
                        let name_start = fh_start + fh_total;
                        let info_end = info_off + ihdr.len as usize;
                        if name_start < info_end {
                            let event_fsid: [u8; 8] = buf[info_off + 4..info_off + 12]
                                .try_into()
                                .unwrap_or([0u8; 8]);
                            // `fh_key` starts at `info_off + 4`, so it includes `event_fsid` + handle bytes!
                            let fh_key = &buf[info_off + 4..name_start];
                            let name_slice = &buf[name_start..info_end];
                            let nul = memchr::memchr(0, name_slice).unwrap_or(name_slice.len());
                            let name_bytes = &name_slice[..nul];
                            if !name_bytes.is_empty()
                                && let Some(dir_path) = resolve_dir_handle(
                                    fh_key,
                                    &event_fsid,
                                    &buf[fh_start..name_start],
                                    &mount_fds,
                                    &mut handle_cache,
                                )
                            {
                                let child = if name_bytes == b"." {
                                    dir_path.clone()
                                } else {
                                    dir_path.join(std::ffi::OsStr::from_bytes(name_bytes))
                                };
                                let is_dir_ev = (meta.mask & FAN_ONDIR) != 0;
                                // Invalidate handle cache BEFORE exclusion check so stale handles never linger!
                                if is_dir_ev && (meta.mask & (FAN_DELETE | FAN_MOVED_FROM)) != 0 {
                                    invalidate_handle_prefix(&mut handle_cache, &child);
                                }
                                let child_str = child.to_string_lossy();
                                if is_under_any_root(&child_str, &root_prefixes) {
                                    if is_excluded_path(&child_str) {
                                        if (meta.mask & (FAN_CREATE | FAN_MOVED_TO)) != 0 {
                                            maybe_record_skipped_path(
                                                Some(&st.live_skipped_paths),
                                                &child,
                                                name_bytes,
                                            );
                                        }
                                    } else {
                                        // Decoupled checks handle coalesced `FAN_DELETE | FAN_CREATE` cleanly!
                                        if (meta.mask & (FAN_DELETE | FAN_MOVED_FROM)) != 0 {
                                            live.remove_path(&child);
                                        }
                                        if (meta.mask
                                            & (FAN_CREATE
                                                | FAN_MOVED_TO
                                                | FAN_CLOSE_WRITE
                                                | FAN_ATTRIB))
                                            != 0
                                        {
                                            live.upsert_path(&child);
                                            if is_dir_ev
                                                && name_bytes != b"."
                                                && (meta.mask & (FAN_CREATE | FAN_MOVED_TO)) != 0
                                                && !upsert_subtree_bounded_with(
                                                    child,
                                                    &live,
                                                    true,
                                                    SUBTREE_DIR_BUDGET,
                                                    Some(&st.live_skipped_paths),
                                                    |_| {},
                                                )
                                            {
                                                st.lose_track();
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                info_off += ihdr.len as usize;
            }
            off = ev_end;
        }
    }

    for (fd, _) in mount_fds {
        unsafe { libc::close(fd) };
    }
    unsafe { libc::close(fan_fd) };
}

fn invalidate_handle_prefix(cache: &mut FxHashMap<Vec<u8>, PathBuf>, removed: &Path) {
    cache.retain(|_, p| !p.starts_with(removed));
}

fn try_open_handle_on_mount(mfd: i32, raw_fh: &[u8]) -> Option<PathBuf> {
    let dir_fd = unsafe {
        libc::syscall(
            libc::SYS_open_by_handle_at,
            mfd,
            raw_fh.as_ptr(),
            libc::O_RDONLY | libc::O_PATH | libc::O_CLOEXEC,
        ) as i32
    };
    if dir_fd < 0 {
        return None;
    }
    let mut fd_st: libc::stat = unsafe { std::mem::zeroed() };
    let fd_ok = unsafe { libc::fstat(dir_fd, &mut fd_st) == 0 };
    let link = std::fs::read_link(format!("/proc/self/fd/{dir_fd}")).ok();
    unsafe { libc::close(dir_fd) };

    let p = link?;
    if p.as_os_str().as_bytes().ends_with(b" (deleted)") {
        return None;
    }
    // On multi-subvolume Btrfs, verify `(st_dev, st_ino)` of the resolved path matches `dir_fd`
    // so a handle from `/home` opened via `/` (`subvol=root`) never caches a wrong `/user/...` path!
    if fd_ok && let Ok(cpath) = CString::new(p.as_os_str().as_bytes()) {
        let mut p_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::lstat(cpath.as_ptr(), &mut p_st) } != 0
            || p_st.st_dev != fd_st.st_dev
            || p_st.st_ino != fd_st.st_ino
        {
            return None;
        }
    }
    Some(p)
}

fn resolve_dir_handle(
    cache_key: &[u8],
    event_fsid: &[u8; 8],
    raw_fh: &[u8],
    mount_fds: &[(i32, [u8; 8])],
    cache: &mut FxHashMap<Vec<u8>, PathBuf>,
) -> Option<PathBuf> {
    if let Some(p) = cache.get(cache_key) {
        return Some(p.clone());
    }
    if cache.len() > 32_768 {
        cache.clear();
        cache.shrink_to(32_768);
    }
    // Pass 1: try mount(s) whose `f_fsid` matches the fanotify event's `fsid` first.
    for &(mfd, fsid) in mount_fds {
        if fsid == *event_fsid
            && let Some(p) = try_open_handle_on_mount(mfd, raw_fh)
        {
            cache.insert(cache_key.to_vec(), p.clone());
            return Some(p);
        }
    }
    // Pass 2: fallback for nested subvolumes/bind mounts with differing fsid.
    for &(mfd, fsid) in mount_fds {
        if fsid != *event_fsid
            && let Some(p) = try_open_handle_on_mount(mfd, raw_fh)
        {
            cache.insert(cache_key.to_vec(), p.clone());
            return Some(p);
        }
    }
    None
}

// ---------- Tier 2: Unprivileged User-Mode `inotify` Watcher ----------

const INOTIFY_MASK: u32 = libc::IN_CREATE
    | libc::IN_DELETE
    | libc::IN_MOVED_FROM
    | libc::IN_MOVED_TO
    | libc::IN_CLOSE_WRITE
    | libc::IN_ATTRIB;

const WD_EMPTY: u32 = u32::MAX;
const WD_EXTRA_BIT: u32 = 1 << 31;

struct Inotify {
    fd: i32,
    live: Arc<LiveIndex>,
    st: Arc<WatchState>,
    /// Configured ceiling; `cap` drops below it when the kernel refuses more watches.
    limit: usize,
    cap: usize,
    watched: usize,
    /// Snapshot whose `entry_id`s are stored in `wd_to_slot` (remapped in RAM on `rearm`).
    watched_base: Arc<MmapIndex>,
    /// Set on `IN_Q_OVERFLOW` so the next `rearm` checks every held watch against its path.
    lost_events: bool,
    /// Compact 4-byte-per-watch table: `WD_EMPTY`, base `entry_id`, or `WD_EXTRA_BIT | extra_idx`.
    /// Uses ~0.5 MiB at 120k watches and ~6 MiB at 1.5M watches (vs ~160 MiB storing `Box<Path>`!).
    wd_to_slot: Vec<u32>,
    /// Side table ONLY for live directories created after `watched_base` was built.
    extra_paths: Vec<Option<Box<Path>>>,
    extra_free: Vec<u32>,
    buf: Vec<u8>,
}

impl Drop for Inotify {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

impl Inotify {
    fn new(live: Arc<LiveIndex>, st: Arc<WatchState>, limit: usize) -> Option<Self> {
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            eprintln!(
                "[zenfindd] warning: live watching unavailable: {}",
                io::Error::last_os_error()
            );
            return None;
        }
        st.watch_cap.store(limit, Ordering::Relaxed);
        let watched_base = live.snapshot_base();
        Some(Self {
            fd,
            live,
            st,
            limit,
            cap: limit,
            watched: 0,
            watched_base,
            lost_events: false,
            wd_to_slot: Vec::new(),
            extra_paths: Vec::new(),
            extra_free: Vec::new(),
            buf: vec![0u8; 64 * 1024],
        })
    }

    fn run(&mut self, roots: &[PathBuf], fresh_scan: bool) {
        self.arm(roots, fresh_scan);
        self.st.armed.store(true, Ordering::Release);
        while !self.stopping() {
            if self.st.rearm.load(Ordering::Acquire) {
                // `armed` goes down before `rearm` is consumed so `is_armed()` never flickers true.
                self.st.armed.store(false, Ordering::Release);
                self.st.rearm.store(false, Ordering::Release);
                self.arm(roots, true);
                self.st.armed.store(true, Ordering::Release);
            }
            let wait_ms = if self.st.wake_fd >= 0 { -1 } else { 250 };
            self.drain_events(wait_ms);
        }
    }

    fn stopping(&self) -> bool {
        self.st.stop.load(Ordering::Relaxed)
    }

    fn set_watched(&mut self, n: usize) {
        self.watched = n;
        self.st.watch_count.store(n, Ordering::Relaxed);
    }

    /// Slots kept free for live-created folders: 5% of the cap (`cap >= 10`), so new directories
    /// stay watched even when the total folder count exceeds the kernel watch cap.
    fn reserve(&self) -> usize {
        if self.cap >= 10 {
            (self.cap / 20).max(1)
        } else {
            0
        }
    }

    /// `planned` counts the folders this pass wants, NOT the watches already held: a re-arm starts
    /// with every slot of the budget in use and must still walk the tree.
    fn has_arm_room(&self, planned: usize) -> bool {
        self.has_room(planned + self.reserve())
    }

    /// `true` if another folder may be watched; otherwise records that coverage is partial.
    fn has_room(&self, planned: usize) -> bool {
        if planned < self.cap {
            return true;
        }
        self.st.cap_hit.store(true, Ordering::Relaxed);
        false
    }

    fn alloc_extra(&mut self, path: &Path) -> u32 {
        let boxed: Box<Path> = path.into();
        if let Ok(mut guard) = self.st.watched_snap.write()
            && let Some(snap) = guard.as_mut()
        {
            snap.extra_dirs.insert(boxed.clone());
        }
        if let Some(idx) = self.extra_free.pop() {
            self.extra_paths[idx as usize] = Some(boxed);
            WD_EXTRA_BIT | idx
        } else {
            let idx = self.extra_paths.len() as u32;
            self.extra_paths.push(Some(boxed));
            WD_EXTRA_BIT | idx
        }
    }

    fn release_slot(&mut self, slot: u32) {
        if slot == WD_EMPTY {
            return;
        }
        if (slot & WD_EXTRA_BIT) != 0 {
            let idx = (slot & !WD_EXTRA_BIT) as usize;
            if let Some(entry) = self.extra_paths.get_mut(idx)
                && let Some(removed) = entry.take()
            {
                if let Ok(mut guard) = self.st.watched_snap.write()
                    && let Some(snap) = guard.as_mut()
                {
                    snap.extra_dirs.remove(&removed);
                }
                self.extra_free.push(idx as u32);
            }
        } else {
            self.publish_watched(slot, slot + 1, false);
        }
    }

    /// Record in the shared snapshot whether the base folders with ids in `lo..hi` are watched.
    fn publish_watched(&self, lo: u32, hi: u32, on: bool) {
        if lo >= hi {
            return;
        }
        let r_lo = dir_rank(&self.watched_base, lo);
        let r_hi = self.watched_base.dir_rank_inclusive(hi - 1);
        if r_lo >= r_hi {
            return;
        }
        if let Ok(mut guard) = self.st.watched_snap.write()
            && let Some(snap) = guard.as_mut()
            && Arc::ptr_eq(&snap.base, &self.watched_base)
        {
            let mut r = r_lo;
            while r < r_hi && r >> 6 < snap.dir_bits.len() {
                if (r & 63) == 0 && r + 64 <= r_hi {
                    snap.dir_bits[r >> 6] = if on { u64::MAX } else { 0 };
                    r += 64;
                } else {
                    let mask = 1u64 << (r & 63);
                    if on {
                        snap.dir_bits[r >> 6] |= mask;
                    } else {
                        snap.dir_bits[r >> 6] &= !mask;
                    }
                    r += 1;
                }
            }
        }
    }

    /// Build a single-pass `O(D_old + D_new)` DFS mapping from `old_base` directory rank to
    /// `new_base` entry ID using the invariant that child directories are sorted by `cmp_ascii_ci`.
    fn merge_dir_ids(old_base: &MmapIndex, new_base: &MmapIndex) -> Vec<u32> {
        let old_dir_count = old_base.dirs().len();
        let mut old_to_new = vec![u32::MAX; old_dir_count];
        let old_entries = old_base.entries();
        let new_entries = new_base.entries();
        let old_n = old_entries.len() as u32;
        let new_n = new_entries.len() as u32;
        let mut stack: Vec<(u32, u32)> = Vec::with_capacity(64);

        for old_root in &old_base.roots {
            let new_root_id = new_base
                .roots
                .iter()
                .find(|r| r.path == old_root.path)
                .map(|r| r.entry_id)
                .or_else(|| new_base.resolve_dir_id(&old_root.path));
            if let Some(nid) = new_root_id
                && (old_root.entry_id as usize) < old_entries.len()
                && (nid as usize) < new_entries.len()
            {
                stack.push((old_root.entry_id, nid));
            }
        }

        let mut old_ties: Vec<u32> = Vec::new();
        let mut new_ties: Vec<u32> = Vec::new();
        while let Some((oid, nid)) = stack.pop() {
            let orank = old_base.dir_rank_inclusive(oid).saturating_sub(1);
            if orank < old_dir_count {
                old_to_new[orank] = nid;
            }
            let oend = old_base.subtree_end_of(oid).min(old_n);
            let nend = new_base.subtree_end_of(nid).min(new_n);
            let mut oc = old_base.first_subdir_child(oid, oend);
            let mut nc = new_base.first_subdir_child(nid, nend);

            while oc < oend && nc < nend {
                let oname = old_base.name_bytes(oc);
                let nname = new_base.name_bytes(nc);
                match crate::index::cmp_ascii_ci(oname, nname) {
                    std::cmp::Ordering::Less => {
                        oc = old_base.subtree_end_of(oc).max(oc + 1);
                    }
                    std::cmp::Ordering::Greater => {
                        nc = new_base.subtree_end_of(nc).max(nc + 1);
                    }
                    std::cmp::Ordering::Equal => {
                        let onext = old_base.subtree_end_of(oc).max(oc + 1);
                        let nnext = new_base.subtree_end_of(nc).max(nc + 1);
                        let o_more = onext < oend
                            && crate::index::cmp_ascii_ci(old_base.name_bytes(onext), oname)
                                == std::cmp::Ordering::Equal;
                        let n_more = nnext < nend
                            && crate::index::cmp_ascii_ci(new_base.name_bytes(nnext), nname)
                                == std::cmp::Ordering::Equal;
                        if !o_more && !n_more {
                            if oname == nname {
                                stack.push((oc, nc));
                            }
                            oc = onext;
                            nc = nnext;
                        } else {
                            // Rare case-only sibling collision (e.g. `Foo` and `foo`): match exact bytes.
                            old_ties.clear();
                            new_ties.clear();
                            old_ties.push(oc);
                            oc = onext;
                            while oc < oend
                                && crate::index::cmp_ascii_ci(old_base.name_bytes(oc), oname)
                                    == std::cmp::Ordering::Equal
                            {
                                old_ties.push(oc);
                                oc = old_base.subtree_end_of(oc).max(oc + 1);
                            }
                            new_ties.push(nc);
                            nc = nnext;
                            while nc < nend
                                && crate::index::cmp_ascii_ci(new_base.name_bytes(nc), nname)
                                    == std::cmp::Ordering::Equal
                            {
                                new_ties.push(nc);
                                nc = new_base.subtree_end_of(nc).max(nc + 1);
                            }
                            for &o_t in &old_ties {
                                let ob = old_base.name_bytes(o_t);
                                if let Some(&n_t) =
                                    new_ties.iter().find(|&&x| new_base.name_bytes(x) == ob)
                                {
                                    stack.push((o_t, n_t));
                                }
                            }
                        }
                    }
                }
            }
        }
        old_to_new
    }

    /// Remap all active watches from the old `watched_base` onto `new_base` in `O(D_old + D_new)`
    /// via one DFS merge walk (avoiding 1.5M root-to-leaf lookups!), and return a bitset of
    /// `new_base` directory ranks already watched so `rearm` skips redundant `inotify_add_watch` calls.
    fn remap_watches_to_base(&mut self, new_base: Arc<MmapIndex>) -> Vec<u64> {
        let new_dir_count = new_base.dirs().len();
        let mut watched_bits = vec![0u64; new_dir_count.div_ceil(64)];
        if Arc::ptr_eq(&self.watched_base, &new_base) {
            for &slot in &self.wd_to_slot {
                if slot != WD_EMPTY && (slot & WD_EXTRA_BIT) == 0 {
                    let rank = self.watched_base.dir_rank_inclusive(slot).saturating_sub(1);
                    if rank < new_dir_count {
                        watched_bits[rank >> 6] |= 1u64 << (rank & 63);
                    }
                }
            }
            return watched_bits;
        }

        let old_base = std::mem::replace(&mut self.watched_base, new_base);
        old_base.release_pages();
        let old_to_new = Self::merge_dir_ids(&old_base, &self.watched_base);
        old_base.release_pages();
        let old_extra = std::mem::take(&mut self.extra_paths);
        self.extra_free.clear();
        let mut pbuf = Vec::with_capacity(256);

        for slot in &mut self.wd_to_slot {
            let cur = *slot;
            if cur == WD_EMPTY {
                continue;
            }
            if (cur & WD_EXTRA_BIT) != 0 {
                let idx = (cur & !WD_EXTRA_BIT) as usize;
                let Some(p) = old_extra.get(idx).and_then(|o| o.as_deref()) else {
                    *slot = WD_EMPTY;
                    continue;
                };
                if let Some(new_id) = self
                    .watched_base
                    .resolve_dir_id_bytes(p.as_os_str().as_bytes())
                {
                    *slot = new_id;
                    let rank = self
                        .watched_base
                        .dir_rank_inclusive(new_id)
                        .saturating_sub(1);
                    if rank < new_dir_count {
                        watched_bits[rank >> 6] |= 1u64 << (rank & 63);
                    }
                } else {
                    let nidx = self.extra_paths.len() as u32;
                    self.extra_paths.push(Some(p.into()));
                    *slot = WD_EXTRA_BIT | nidx;
                }
            } else {
                let orank = old_base.dir_rank_inclusive(cur).saturating_sub(1);
                let mapped = old_to_new.get(orank).copied().unwrap_or(u32::MAX);
                if mapped != u32::MAX {
                    *slot = mapped;
                    let rank = self
                        .watched_base
                        .dir_rank_inclusive(mapped)
                        .saturating_sub(1);
                    if rank < new_dir_count {
                        watched_bits[rank >> 6] |= 1u64 << (rank & 63);
                    }
                } else {
                    old_base.reconstruct_path_bytes(cur, &mut pbuf);
                    if let Some(new_id) = self.watched_base.resolve_dir_id_bytes(&pbuf) {
                        *slot = new_id;
                        let rank = self
                            .watched_base
                            .dir_rank_inclusive(new_id)
                            .saturating_sub(1);
                        if rank < new_dir_count {
                            watched_bits[rank >> 6] |= 1u64 << (rank & 63);
                        }
                    } else {
                        let p = Path::new(std::ffi::OsStr::from_bytes(&pbuf));
                        let nidx = self.extra_paths.len() as u32;
                        self.extra_paths.push(Some(p.into()));
                        *slot = WD_EXTRA_BIT | nidx;
                    }
                }
            }
        }
        drop(old_to_new);
        drop(old_extra);
        if !Arc::ptr_eq(&old_base, &self.watched_base) {
            old_base.release_pages();
        }
        drop(old_base);
        self.extra_paths.shrink_to_fit();
        watched_bits
    }

    /// Watch `path`, storing its 4-byte `base_dir_id` directly when known (zero heap alloc!).
    /// Returns `Some((is_new, wd))` on success.
    fn add_watch(&mut self, path: &Path, base_dir_id: Option<u32>) -> Option<(bool, i32)> {
        // `/.` makes the kernel refuse a folder we may list but not enter: its entries cannot be examined,
        // and tools walking the disk report errors there, so it must not count as watched.
        let bytes = path.as_os_str().as_bytes();
        if bytes.contains(&0) {
            return None;
        }
        let wd = if bytes.len() + 3 <= 4096 {
            let mut stack_buf = [0u8; 4096];
            stack_buf[..bytes.len()].copy_from_slice(bytes);
            stack_buf[bytes.len()..bytes.len() + 3].copy_from_slice(b"/.\0");
            unsafe { libc::inotify_add_watch(self.fd, stack_buf.as_ptr().cast(), INOTIFY_MASK) }
        } else {
            let mut heap_buf = Vec::with_capacity(bytes.len() + 3);
            heap_buf.extend_from_slice(bytes);
            heap_buf.extend_from_slice(b"/.");
            let cpath = CString::new(heap_buf).ok()?;
            unsafe { libc::inotify_add_watch(self.fd, cpath.as_ptr(), INOTIFY_MASK) }
        };
        if wd < 0 {
            // ENOSPC: other apps already use the rest of the per-user limit, so stop asking.
            if io::Error::last_os_error().raw_os_error() == Some(libc::ENOSPC) {
                if !self.st.cap_hit.swap(true, Ordering::Relaxed) {
                    eprintln!(
                        "[zenfindd] warning: kernel watch limit reached after {} folders",
                        self.watched
                    );
                }
                self.cap = self.watched;
                self.st.watch_cap.store(self.cap, Ordering::Relaxed);
            }
            return None;
        }
        let idx = wd as usize;
        if idx >= self.wd_to_slot.len() {
            self.wd_to_slot.resize(idx + 1, WD_EMPTY);
        }
        let resolved_id = base_dir_id.or_else(|| {
            self.watched_base
                .resolve_dir_id_bytes(path.as_os_str().as_bytes())
        });
        // Release first: re-adding a held watch must not erase the coverage it is about to publish.
        let prev = std::mem::replace(&mut self.wd_to_slot[idx], WD_EMPTY);
        self.release_slot(prev);
        self.wd_to_slot[idx] = match resolved_id {
            Some(id) if id < WD_EXTRA_BIT => {
                self.publish_watched(id, id + 1, true);
                id
            }
            _ => self.alloc_extra(path),
        };
        let is_new = prev == WD_EMPTY;
        if is_new {
            self.set_watched(self.watched + 1);
        }
        Some((is_new, wd))
    }

    fn drop_watch(&mut self, wd: usize) {
        unsafe { libc::inotify_rm_watch(self.fd, wd as i32) };
        let slot = std::mem::replace(&mut self.wd_to_slot[wd], WD_EMPTY);
        if slot != WD_EMPTY {
            self.release_slot(slot);
            self.set_watched(self.watched - 1);
        }
    }

    /// After lost events a held watch may sit on a folder that was deleted, moved or replaced.
    /// Re-adding its path returns the same wd only if nothing changed; otherwise drop the old one.
    fn revalidate_watches(&mut self) {
        let base = Arc::clone(&self.watched_base);
        let mut pbuf = Vec::with_capacity(256);
        for wd in 0..self.wd_to_slot.len() {
            if self.stopping() {
                return;
            }
            let slot = self.wd_to_slot[wd];
            if slot == WD_EMPTY {
                continue;
            }
            let base_id = (slot & WD_EXTRA_BIT == 0).then_some(slot);
            if let Some(id) = base_id {
                base.reconstruct_path_bytes(id, &mut pbuf);
            } else if let Some(p) = &self.extra_paths[(slot & !WD_EXTRA_BIT) as usize] {
                pbuf.clear();
                pbuf.extend_from_slice(p.as_os_str().as_bytes());
            }
            let path = Path::new(std::ffi::OsStr::from_bytes(&pbuf));
            let got = self.add_watch(path, base_id);
            if got.is_none_or(|(_, w)| w as usize != wd) {
                self.drop_watch(wd);
            }
            if let (Some((true, _)), Some(id)) = (got, base_id) {
                self.catch_up(path, &base, id);
            }
            if wd.is_multiple_of(256) {
                self.drain_events(0);
            }
        }
    }

    /// A folder may have changed between being scanned and its watch landing: bring its entries up to
    /// date, including names that vanished and new subfolders with everything inside them.
    fn catch_up(&mut self, path: &Path, base: &MmapIndex, dir_id: u32) {
        let indexed = base.mtime_of(dir_id);
        // The change time gives away a folder that was closed to us during the scan and opened since.
        let same = |m: std::fs::Metadata| {
            m.mtime() == indexed && indexed.max(m.ctime()) < base.header.built_unix_sec
        };
        if std::fs::symlink_metadata(path).is_ok_and(same) {
            return;
        }
        let end = base.subtree_end_of(dir_id).min(base.entry_count() as u32);
        let mut child = dir_id + 1;
        while child < end {
            let p = path.join(std::ffi::OsStr::from_bytes(base.name_bytes(child)));
            if std::fs::symlink_metadata(&p).is_err() {
                self.live.remove_path(&p);
            }
            child = base.subtree_end_of(child).max(child + 1);
        }
        let mut new_dirs = Vec::new();
        upsert_children(path, &self.live, Some(&self.st.live_skipped_paths), |sub| {
            let known = sub
                .file_name()
                .and_then(|n| base.find_direct_child(dir_id, n.as_bytes()));
            if !known.is_some_and(|id| base.entries()[id as usize].is_dir()) {
                new_dirs.push(sub);
            }
        });
        for dir in new_dirs {
            self.watch_new_subtree(dir);
        }
    }

    /// Index and watch a folder that appeared after the scan, with everything inside it.
    fn watch_new_subtree(&mut self, dir: PathBuf) {
        let live = Arc::clone(&self.live);
        let skipped = Arc::clone(&self.st);
        let mut refused_watch = false;
        let complete = upsert_subtree_bounded(dir, &live, Some(&skipped.live_skipped_paths), |d| {
            // A kernel refusal lowers `cap` to what is held, so look for room again after a failure.
            if !self.has_room(self.watched)
                || (self.add_watch(d, None).is_none() && !self.has_room(self.watched))
            {
                refused_watch = true;
            }
        });
        if !complete || refused_watch {
            self.st.needs_reconcile.store(true, Ordering::Release);
        }
    }

    /// Folders created live keep their watch across rescans, so the reserve would fill for good.
    /// Give back half of it, oldest first, from folders this pass did not ask for.
    fn refill_reserve(&mut self, base: &MmapIndex, wanted: &[u64]) {
        let keep = self.cap.saturating_sub(self.reserve() / 2);
        for wd in 0..self.wd_to_slot.len() {
            if self.watched <= keep {
                break;
            }
            let slot = self.wd_to_slot[wd];
            if slot != WD_EMPTY && slot & WD_EXTRA_BIT == 0 && !bit(wanted, dir_rank(base, slot)) {
                self.drop_watch(wd);
            }
        }
    }

    /// Place watches from the memory-mapped index (zero `read_dir` disk I/O!), falling back to a
    /// BFS `read_dir` only for roots not yet in the index. Re-adding a held watch is a no-op in the
    /// kernel, so `rearming` passes only add what is missing.
    ///
    /// Events are drained while arming: with a million folders to cover, the kernel queue would
    /// otherwise overflow before the first read.
    fn arm(&mut self, roots: &[PathBuf], rearming: bool) {
        let lost = std::mem::take(&mut self.lost_events);
        self.cap = self.limit;
        self.st.watch_cap.store(self.cap, Ordering::Relaxed);
        self.st.cap_hit.store(false, Ordering::Relaxed);

        let base = self.live.snapshot_base();
        let mut watched_bits = self.remap_watches_to_base(Arc::clone(&base));
        if lost {
            self.revalidate_watches();
            watched_bits = self.remap_watches_to_base(Arc::clone(&base));
        }
        self.drain_events(0);
        let entries = base.entries();
        let mut dir_queue: VecDeque<PathBuf> = VecDeque::new();
        let mut id_queue: VecDeque<u32> = VecDeque::new();
        let mut wanted = vec![0u64; base.dirs().len().div_ceil(64)];

        // Strictly tiered priority order so large archive mounts never starve `$HOME` in BFS:
        // Tier 1: priority `$HOME` workspaces -> Tier 2: rest of `$HOME` -> Tier 3: other mounts -> Tier 4: `/`.
        let mut seed_tiers: VecDeque<Vec<PathBuf>> = VecDeque::new();
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
            && roots.iter().any(|r| home.starts_with(r))
        {
            let prio: Vec<PathBuf> = [
                "Desktop",
                "Documents",
                "Downloads",
                "Projects",
                "Pictures",
                "Videos",
            ]
            .into_iter()
            .map(|sub| home.join(sub))
            .collect();
            seed_tiers.push_back(prio);
            seed_tiers.push_back(vec![home]);
        }
        let other_mounts: Vec<PathBuf> = roots
            .iter()
            .filter(|r| *r != Path::new("/"))
            .cloned()
            .collect();
        if !other_mounts.is_empty() {
            seed_tiers.push_back(other_mounts);
        }
        if let Some(sys) = roots.iter().find(|r| *r == Path::new("/")).cloned() {
            seed_tiers.push_back(vec![sys]);
        }
        if let Some(first_tier) = seed_tiers.pop_front() {
            for p in first_tier {
                enqueue_seed(&base, p, &mut wanted, &mut id_queue, &mut dir_queue);
            }
        }

        let mut path_buf = Vec::with_capacity(256);
        let mut visited = 0usize;
        let mut skipped_dirs = 0usize;
        while !self.stopping() {
            let Some(dir_id) = id_queue.pop_front() else {
                let Some(next_tier) = seed_tiers.pop_front() else {
                    break;
                };
                for p in next_tier {
                    enqueue_seed(&base, p, &mut wanted, &mut id_queue, &mut dir_queue);
                }
                continue;
            };
            if !self.has_arm_room(visited) {
                break;
            }
            if !bit(&watched_bits, dir_rank(&base, dir_id)) {
                if !self.has_room(self.watched) {
                    break;
                }
                base.reconstruct_path_bytes(dir_id, &mut path_buf);
                let lossy = String::from_utf8_lossy(&path_buf);
                if is_excluded_path(&lossy)
                    || memchr::memmem::find(&path_buf, b"/.local/share/Trash").is_some()
                {
                    let sub_end = base.subtree_end_of(dir_id).min(entries.len() as u32);
                    skipped_dirs += base
                        .dir_rank_inclusive(sub_end.saturating_sub(1))
                        .saturating_sub(dir_rank(&base, dir_id));
                    continue;
                }
                let path = Path::new(std::ffi::OsStr::from_bytes(&path_buf));
                let Some((is_new, _)) = self.add_watch(path, Some(dir_id)) else {
                    continue;
                };
                if rearming && is_new {
                    self.catch_up(path, &base, dir_id);
                }
            }
            visited += 1;
            if visited.is_multiple_of(256) {
                self.drain_events(0);
            }

            let end = base.subtree_end_of(dir_id).min(entries.len() as u32);
            let mut child = base.first_subdir_child(dir_id, end);
            while child < end {
                let rec = &entries[child as usize];
                let c_end = base.subtree_end_of(child).max(child + 1);
                if rec.is_dir() && !rec.is_symlink() {
                    if crate::search::is_ignored_dir_name(base.name_bytes(child)) {
                        skipped_dirs += base
                            .dir_rank_inclusive(c_end.min(entries.len() as u32).saturating_sub(1))
                            .saturating_sub(dir_rank(&base, child));
                    } else {
                        if !self.has_arm_room(visited + id_queue.len()) {
                            break;
                        }
                        if set_bit(&mut wanted, dir_rank(&base, child)) {
                            id_queue.push_back(child);
                        }
                    }
                }
                child = c_end;
            }
        }

        let mut seeded: rustc_hash::FxHashSet<PathBuf> = rustc_hash::FxHashSet::default();
        while !self.stopping()
            && let Some(dir) = dir_queue.pop_front()
        {
            if !self.has_arm_room(visited) {
                break;
            }
            if is_excluded_path(&dir.to_string_lossy()) || !seeded.insert(dir.clone()) {
                continue;
            }
            if self.add_watch(&dir, None).is_none() {
                continue;
            }
            visited += 1;
            if visited.is_multiple_of(256) {
                self.drain_events(0);
            }
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                if entry
                    .file_type()
                    .is_ok_and(|ft| ft.is_dir() && !ft.is_symlink())
                    && !crate::search::is_ignored_dir_name(entry.file_name().as_bytes())
                {
                    if !self.has_arm_room(visited + dir_queue.len()) {
                        break;
                    }
                    dir_queue.push_back(entry.path());
                }
            }
        }

        self.refill_reserve(&base, &wanted);

        let dirs = base.dirs();
        let dir_count = dirs.len();
        self.st.skipped_dirs.store(skipped_dirs, Ordering::Relaxed);
        self.st
            .watchable_dirs
            .store(dir_count.saturating_sub(skipped_dirs), Ordering::Relaxed);
        let word_count = dir_count.div_ceil(64);
        let mut snap_bits = vec![0u64; word_count];
        for &slot in &self.wd_to_slot {
            if slot != WD_EMPTY && (slot & WD_EXTRA_BIT) == 0 {
                let r = base.dir_rank_inclusive(slot).saturating_sub(1);
                if r < dir_count {
                    snap_bits[r >> 6] |= 1u64 << (r & 63);
                }
            }
        }
        let extra_dirs = self.extra_paths.iter().flatten().cloned().collect();
        if let Ok(mut guard) = self.st.watched_snap.write() {
            *guard = Some(WatchedSnapshot {
                base: Arc::clone(&base),
                dir_bits: snap_bits,
                extra_dirs,
            });
        }

        // Drop the ~800 MiB of index PTEs faulted during `arm()` — kernel page cache stays warm!
        base.release_pages();
        drop(base);
        self.wd_to_slot.shrink_to_fit();
        #[cfg(target_env = "gnu")]
        unsafe {
            libc::malloc_trim(0);
        }
    }

    /// Wait up to `timeout_ms` for events (waking instantly on `wake_fd`), coalesce burst writes,
    /// deduplicate repeated upserts, and apply in a single hinted batch.
    fn drain_events(&mut self, timeout_ms: i32) {
        let mut pfds = [
            libc::pollfd {
                fd: self.fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.st.wake_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let nfds: libc::nfds_t = if self.st.wake_fd >= 0 { 2 } else { 1 };
        if unsafe { libc::poll(pfds.as_mut_ptr(), nfds, timeout_ms) } <= 0 {
            return;
        }
        if nfds == 2 && (pfds[1].revents & libc::POLLIN) != 0 {
            self.st.drain_wake();
        }

        let mut buf = std::mem::take(&mut self.buf);
        let hdr_size = std::mem::size_of::<libc::inotify_event>();
        let mut batch: Vec<(PathBuf, bool, Option<u32>)> = Vec::new();
        let mut new_dirs: Vec<PathBuf> = Vec::new();
        let mut new_ignored_dirs: Vec<PathBuf> = Vec::new();
        let mut parent_buf = Vec::with_capacity(256);
        let mut coalesced_wait = false;
        let mut ticket = 0;

        loop {
            let asked = self.st.sync_req.load(Ordering::Acquire);
            let nread =
                unsafe { libc::read(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if nread > 0 {
                let nread = nread as usize;
                let mut off = 0usize;
                while off + hdr_size <= nread {
                    let ev = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(off) as *const libc::inotify_event)
                    };
                    let name_start = off + hdr_size;
                    let name_end = (name_start + ev.len as usize).min(nread);
                    off = name_end;
                    let raw_name = &buf[name_start..name_end];
                    let nul = memchr::memchr(0, raw_name).unwrap_or(raw_name.len());
                    self.collect_event(
                        ev.wd,
                        ev.mask,
                        &raw_name[..nul],
                        &mut parent_buf,
                        &mut batch,
                        &mut new_dirs,
                        &mut new_ignored_dirs,
                    );
                }
                if batch.len() >= 4_096 {
                    break;
                }
                continue;
            }
            // Queue empty: once this batch is applied, so is everything that preceded the ticket.
            let waiter = asked > *self.st.sync_done.lock().unwrap();
            ticket = asked;
            // Brief 20 ms coalescing pause after a non-empty read when running in steady-state
            // (`timeout_ms != 0`) so rapid repeated writes to the same file collapse into 1 stat!
            // A query waiting in `sync` ends the pause at once.
            if timeout_ms != 0
                && !coalesced_wait
                && !waiter
                && !batch.is_empty()
                && !self.stopping()
            {
                coalesced_wait = true;
                if unsafe { libc::poll(pfds.as_mut_ptr(), nfds, 20) } > 0 {
                    if (pfds[1].revents & libc::POLLIN) != 0 {
                        self.st.drain_wake();
                    }
                    continue;
                }
            }
            break;
        }
        self.buf = buf;

        if !batch.is_empty() {
            // Deduplicate repeated upserts/deletes on the same path while preserving delete->upsert
            // ordering whenever a path was both deleted and recreated in the same burst.
            if batch.len() > 1 {
                let mut seen: FxHashMap<PathBuf, (u32, bool, bool, Option<u32>)> =
                    FxHashMap::with_capacity_and_hasher(batch.len(), Default::default());
                let mut seq = 0u32;
                for (p, is_upsert, pid) in batch.drain(..) {
                    match seen.entry(p) {
                        std::collections::hash_map::Entry::Occupied(mut o) => {
                            let st = o.get_mut();
                            if is_upsert {
                                st.2 = true;
                            } else {
                                st.1 = true;
                                st.2 = false;
                            }
                            if pid.is_some() {
                                st.3 = pid;
                            }
                        }
                        std::collections::hash_map::Entry::Vacant(v) => {
                            v.insert((seq, !is_upsert, is_upsert, pid));
                            seq += 1;
                        }
                    }
                }
                let mut ordered: Vec<(u32, PathBuf, bool, bool, Option<u32>)> = seen
                    .into_iter()
                    .map(|(p, (ord, saw_del, final_upsert, pid))| {
                        (ord, p, saw_del, final_upsert, pid)
                    })
                    .collect();
                ordered.sort_unstable_by_key(|e| e.0);
                for (_, p, saw_del, final_upsert, pid) in ordered {
                    if saw_del && final_upsert {
                        batch.push((p.clone(), false, pid));
                        batch.push((p, true, pid));
                    } else {
                        batch.push((p, final_upsert, pid));
                    }
                }
            }
            self.live
                .apply_event_batch_hinted(Some(&self.watched_base), &batch);
        }
        if !new_dirs.is_empty() {
            if new_dirs.len() > 1 {
                new_dirs.sort_unstable();
                new_dirs.dedup();
            }
            for dir in new_dirs {
                self.watch_new_subtree(dir);
            }
        }
        if !new_ignored_dirs.is_empty() {
            if new_ignored_dirs.len() > 1 {
                new_ignored_dirs.sort_unstable();
                new_ignored_dirs.dedup();
            }
            let live = Arc::clone(&self.live);
            let mut needs_rec = false;
            for dir in new_ignored_dirs {
                if !upsert_subtree_bounded_with(
                    dir,
                    &live,
                    true,
                    256,
                    Some(&self.st.live_skipped_paths),
                    |_| {},
                ) {
                    needs_rec = true;
                }
            }
            if needs_rec {
                self.st.needs_reconcile.store(true, Ordering::Release);
            }
        }
        self.st.ack_sync(ticket);
        // A full batch stops before the queue is empty: come straight back for whoever is waiting.
        if self.st.sync_req.load(Ordering::Acquire) > ticket {
            self.st.wake();
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_event(
        &mut self,
        wd: i32,
        mask: u32,
        name: &[u8],
        parent_buf: &mut Vec<u8>,
        batch: &mut Vec<(PathBuf, bool, Option<u32>)>,
        new_dirs: &mut Vec<PathBuf>,
        new_ignored_dirs: &mut Vec<PathBuf>,
    ) {
        if (mask & libc::IN_Q_OVERFLOW) != 0 {
            self.lost_events = true;
            eprintln!("[zenfindd] warning: inotify event queue overflowed — scheduling rescan");
            self.st.lose_track();
            return;
        }
        if (mask & libc::IN_UNMOUNT) != 0 {
            self.st.lose_track();
        }
        if wd < 0 {
            return;
        }
        if (mask & libc::IN_IGNORED) != 0 {
            if let Some(slot_ref) = self.wd_to_slot.get_mut(wd as usize) {
                let prev = std::mem::replace(slot_ref, WD_EMPTY);
                if prev != WD_EMPTY {
                    self.release_slot(prev);
                    self.set_watched(self.watched - 1);
                }
            }
            return;
        }
        let Some(&slot) = self.wd_to_slot.get(wd as usize) else {
            return;
        };
        if slot == WD_EMPTY || name.is_empty() {
            return;
        }
        let (parent, parent_base_id): (&Path, Option<u32>) = if (slot & WD_EXTRA_BIT) != 0 {
            let idx = (slot & !WD_EXTRA_BIT) as usize;
            let Some(p) = self.extra_paths.get(idx).and_then(|o| o.as_deref()) else {
                return;
            };
            (p, None)
        } else {
            self.watched_base.reconstruct_path_bytes(slot, parent_buf);
            (
                Path::new(std::ffi::OsStr::from_bytes(parent_buf)),
                Some(slot),
            )
        };

        let child_path = parent.join(std::ffi::OsStr::from_bytes(name));
        if is_excluded_path(&child_path.to_string_lossy()) {
            if (mask & (libc::IN_CREATE | libc::IN_MOVED_TO)) != 0
                && (name == b".snapshots"
                    || name == b"timeshift-btrfs"
                    || crate::scanner::is_zenfind_temp_name(name))
                && let Ok(mut guard) = self.st.live_skipped_paths.lock()
            {
                let cp = child_path.to_string_lossy().into_owned();
                if guard.len() < 4_096 && !guard.iter().any(|p| p == &cp) {
                    guard.push(cp);
                }
            }
            return;
        }
        let is_dir = (mask & libc::IN_ISDIR) != 0;

        // On directory move-out, tear down stale child watches so renamed paths never corrupt `wd_to_slot`.
        if is_dir && (mask & libc::IN_MOVED_FROM) != 0 {
            self.drop_watches_under(&child_path, parent_base_id, name);
        }

        // On delete / move-out, remove old base subtree FIRST so rapid delete+recreate never resurrects ghosts!
        if (mask & (libc::IN_DELETE | libc::IN_MOVED_FROM)) != 0 {
            batch.push((child_path.clone(), false, parent_base_id));
        }
        if (mask & (libc::IN_CREATE | libc::IN_MOVED_TO | libc::IN_CLOSE_WRITE | libc::IN_ATTRIB))
            != 0
        {
            batch.push((child_path.clone(), true, parent_base_id));
        }

        // A `chmod` / `touch` may close a watched folder to us, or open one that could not be watched before.
        if is_dir
            && (mask & libc::IN_ATTRIB) != 0
            && (mask & (libc::IN_CREATE | libc::IN_MOVED_TO)) == 0
            && !crate::search::is_ignored_dir_name(name)
        {
            let watched = self.is_watched(&child_path, parent_base_id, name);
            if watched && !may(&child_path, libc::R_OK | libc::X_OK) {
                self.drop_watches_under(&child_path, parent_base_id, name);
            } else if !watched
                && self.watched < self.cap
                && may(&child_path, libc::R_OK | libc::X_OK)
            {
                // NEVER delete an indexed base subtree unless the entire on-disk subtree
                // fits comfortably within `SUBTREE_DIR_BUDGET`! Otherwise preserve the base entries,
                // watch the directory, and schedule a catch-up reconcile.
                let base_fits = parent_base_id
                    .and_then(|pid| self.watched_base.find_direct_child(pid, name))
                    .is_none_or(|cid| {
                        let end = self.watched_base.subtree_end_of(cid);
                        let sub_dirs = self
                            .watched_base
                            .dir_rank_inclusive(end.saturating_sub(1))
                            .saturating_sub(dir_rank(&self.watched_base, cid));
                        sub_dirs <= SUBTREE_DIR_BUDGET / 2
                    });
                if base_fits && subtree_fits_budget(&child_path, SUBTREE_DIR_BUDGET / 2) {
                    batch.push((child_path.clone(), false, parent_base_id));
                    batch.push((child_path.clone(), true, parent_base_id));
                    new_dirs.push(child_path);
                } else {
                    let _ = self.add_watch(&child_path, None);
                    self.st.lose_track();
                }
                return;
            }
        }

        if is_dir && (mask & (libc::IN_CREATE | libc::IN_MOVED_TO)) != 0 {
            if crate::search::is_ignored_dir_name(name) {
                // newly created or moved-in ignored folders (`node_modules`, `target`, `.git`)
                // are walked up to a bounded budget without consuming `inotify` watches, plus reconciled.
                new_ignored_dirs.push(child_path);
            } else {
                new_dirs.push(child_path);
            }
        }
    }

    fn is_watched(&self, dir: &Path, parent_base_id: Option<u32>, name: &[u8]) -> bool {
        let Ok(guard) = self.st.watched_snap.read() else {
            return false;
        };
        let Some(snap) = guard.as_ref() else {
            return false;
        };
        let id = parent_base_id.and_then(|pid| self.watched_base.find_direct_child(pid, name));
        snap.extra_dirs.contains(dir)
            || id.is_some_and(|id| {
                Arc::ptr_eq(&snap.base, &self.watched_base)
                    && bit(&snap.dir_bits, dir_rank(&snap.base, id))
            })
    }

    /// Tear down active watches under `dir` using an `O(1)` DFS subtree range check
    /// (`base_id <= slot < subtree_end`) for base watches — zero `reconstruct_path` calls and
    /// zero `name_arena` page faults (turns 272 ms per rename into <0.3 ms!).
    fn drop_watches_under(&mut self, dir: &Path, parent_base_id: Option<u32>, child_name: &[u8]) {
        let prefix = dir.as_os_str().as_bytes();
        let base_range: Option<(u32, u32)> = parent_base_id
            .and_then(|pid| self.watched_base.find_direct_child(pid, child_name))
            .or_else(|| self.watched_base.resolve_dir_id_bytes(prefix))
            .map(|id| (id, self.watched_base.subtree_end_of(id)));

        let mut to_release: Vec<u32> = Vec::new();
        let mut dropped = 0usize;
        if base_range.is_some() || !self.extra_paths.is_empty() {
            for (wd, slot_ref) in self.wd_to_slot.iter_mut().enumerate() {
                let slot = *slot_ref;
                if slot == WD_EMPTY {
                    continue;
                }
                let under = if (slot & WD_EXTRA_BIT) == 0 {
                    base_range.is_some_and(|(lo, hi)| slot >= lo && slot < hi)
                } else {
                    self.extra_paths
                        .get((slot & !WD_EXTRA_BIT) as usize)
                        .and_then(|o| o.as_deref())
                        .is_some_and(|p| {
                            p.as_os_str()
                                .as_bytes()
                                .strip_prefix(prefix)
                                .is_some_and(|rest| rest.is_empty() || rest[0] == b'/')
                        })
                };
                if under {
                    unsafe { libc::inotify_rm_watch(self.fd, wd as i32) };
                    *slot_ref = WD_EMPTY;
                    if (slot & WD_EXTRA_BIT) != 0 {
                        to_release.push(slot);
                    }
                    dropped += 1;
                }
            }
        }
        for s in to_release {
            self.release_slot(s);
        }
        if let Some((lo, hi)) = base_range {
            self.publish_watched(lo, hi, false);
        }
        self.set_watched(self.watched - dropped);
    }
}

fn dir_rank(base: &MmapIndex, dir_id: u32) -> usize {
    base.dir_rank_inclusive(dir_id).saturating_sub(1)
}

fn bit(bits: &[u64], i: usize) -> bool {
    bits.get(i >> 6).is_some_and(|w| w >> (i & 63) & 1 != 0)
}

/// Returns `true` if the bit was clear.
fn set_bit(bits: &mut [u64], i: usize) -> bool {
    let was = bit(bits, i);
    if let Some(w) = bits.get_mut(i >> 6) {
        *w |= 1u64 << (i & 63);
    }
    !was
}

fn enqueue_seed(
    base: &MmapIndex,
    path: PathBuf,
    wanted: &mut [u64],
    id_queue: &mut VecDeque<u32>,
    dir_queue: &mut VecDeque<PathBuf>,
) {
    if let Some(dir_id) = base.resolve_dir_id(&path.to_string_lossy()) {
        if set_bit(wanted, dir_rank(base, dir_id)) {
            id_queue.push_back(dir_id);
        }
    } else if path.is_dir() {
        dir_queue.push_back(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::Duration;
    use std::time::Instant;

    fn scratch(tag: &str) -> PathBuf {
        let base = std::env::var_os("TMPDIR").map_or_else(
            || PathBuf::from(std::env::var_os("HOME").unwrap()).join(".cache/scratch"),
            PathBuf::from,
        );
        let dir = base.join(format!("zenfind-watch-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("root")).unwrap();
        dir
    }

    fn index(dir: &Path) -> MmapIndex {
        let scanned = crate::scanner::scan_roots(&[dir.join("root")], &[], None).unwrap();
        crate::index::build_and_write_index(scanned, &dir.join("w.zfn")).unwrap()
    }

    fn wait_until(what: &str, cond: impl Fn() -> bool) {
        let t0 = Instant::now();
        while !cond() {
            assert!(t0.elapsed() < Duration::from_secs(20), "timed out: {what}");
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn finds(live: &LiveIndex, name: &str) -> bool {
        let q = crate::query::ParsedQuery::parse(name);
        crate::search::execute_live_search(live, &q, &Default::default()).total_matches > 0
    }

    #[test]
    fn default_cap_is_half_the_kernel_limit_and_overridable() {
        assert_eq!(user_watch_cap(4_194_304, None), 1_500_000);
        assert_eq!(user_watch_cap(524_288, None), 262_144);
        assert_eq!(user_watch_cap(4_194_304, Some("3000000")), 3_000_000);
        assert_eq!(user_watch_cap(65_536, Some("3000000")), 65_536);
        assert_eq!(user_watch_cap(65_536, Some("junk")), 32_768);
    }

    #[test]
    fn older_daemon_status_without_coverage_fields_still_parses() {
        let old = r#"{"mode":"inotify (user-mode)","watch_count":120000,"active":true}"#;
        let w: WatcherInfo = serde_json::from_str(old).unwrap();
        assert!(!w.watch_cap_hit);
        assert_eq!(
            w.coverage(5_017_076),
            "120,000 of 5,017,076 folders watched live"
        );
    }

    #[test]
    fn capped_watcher_reports_partial_coverage() {
        let dir = scratch("cap");
        for i in 0..20 {
            fs::create_dir_all(dir.join(format!("root/d{i}"))).unwrap();
        }
        let live = Arc::new(LiveIndex::new(index(&dir)));

        let capped =
            LiveWatcher::start_inotify(vec![dir.join("root")], Arc::clone(&live), 5, false);
        wait_until("capped arm", || capped.is_armed());
        let info = capped.info();
        assert_eq!((info.watched_dirs, info.watch_cap), (5, 5));
        assert!(info.watch_cap_hit);
        assert!(info.coverage(21).contains("LIMIT of 5 REACHED"));

        let full =
            LiveWatcher::start_inotify(vec![dir.join("root")], Arc::clone(&live), 100, false);
        wait_until("full arm", || full.is_armed());
        let info = full.info();
        assert_eq!(info.watched_dirs, 21); // root + 20
        assert!(!info.watch_cap_hit);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rearm_adds_folders_found_by_a_rescan_and_keeps_existing_watches() {
        let dir = scratch("rearm");
        let root = dir.join("root");
        fs::create_dir_all(root.join("old")).unwrap();
        let live = Arc::new(LiveIndex::new(index(&dir)));
        // Created while nothing was watching, as if the daemon had been stopped.
        fs::create_dir_all(root.join("offline/deep")).unwrap();

        let w = LiveWatcher::start_inotify(vec![root.clone()], Arc::clone(&live), 100, false);
        assert!(w.needs_reconcile());
        wait_until("arm", || w.is_armed());
        assert_eq!(w.info().watched_dirs, 2);

        w.clear_reconcile();
        live.begin_rebuild();
        live.finish_rebuild(index(&dir));
        // Lands after the rescan but before the new folder is watched.
        fs::write(root.join("offline/deep/gap_file.txt"), "x").unwrap();
        w.rearm();
        wait_until("rearm", || w.is_armed());
        assert_eq!(w.info().watched_dirs, 4);
        // The scan may or may not share a timestamp second with `gap_file`, so prove live events.
        fs::write(root.join("offline/deep/live_new.txt"), "x").unwrap();
        fs::write(root.join("old/live_old.txt"), "x").unwrap();
        wait_until("live events", || {
            finds(&live, "live_new.txt") && finds(&live, "live_old.txt")
        });
        assert!(!w.needs_reconcile());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn folder_opened_between_the_scan_and_its_watch_is_read_again() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("opened");
        let shut = dir.join("root/shut");
        fs::create_dir_all(&shut).unwrap();
        fs::write(shut.join("inside.txt"), "x").unwrap();
        let chmod = |mode| fs::set_permissions(&shut, fs::Permissions::from_mode(mode)).unwrap();
        chmod(0o000);
        thread::sleep(Duration::from_millis(1_100));
        let live = Arc::new(LiveIndex::new(index(&dir)));
        chmod(0o755);

        let roots = vec![dir.join("root")];
        let w = LiveWatcher::start_inotify(roots, Arc::clone(&live), 100, true);
        wait_until("arm", || w.is_armed());
        assert!(finds(&live, "inside.txt"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn overflow_and_oversized_subtrees_request_a_reconcile() {
        let dir = scratch("reconcile");
        let root = dir.join("root");
        let live = Arc::new(LiveIndex::new(index(&dir)));

        let w = LiveWatcher::start_inotify(vec![root.clone()], Arc::clone(&live), 100_000, false);
        wait_until("arm", || w.is_armed());
        w.clear_reconcile();
        for i in 0..SUBTREE_DIR_BUDGET + 50 {
            fs::create_dir_all(dir.join(format!("big/d{i}"))).unwrap();
        }
        fs::create_dir(dir.join("small")).unwrap();
        fs::rename(dir.join("small"), root.join("small")).unwrap();
        wait_until("small move", || finds(&live, "small"));
        assert!(!w.needs_reconcile());
        fs::rename(dir.join("big"), root.join("big")).unwrap();
        wait_until("big move", || w.needs_reconcile());
        // That gap has a known place, so the rest of the tree can still be vouched for.
        assert!(!w.st.blind.load(Ordering::Acquire));
        assert!(w.vouch_for(&root, &live, &Exempt::default()).is_none());

        w.clear_reconcile();
        let mut ino = Inotify::new(live, Arc::clone(&w.st), 10).unwrap();
        let (mut pbuf, mut batch, mut dirs, mut ig_dirs) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        ino.collect_event(
            -1,
            libc::IN_Q_OVERFLOW,
            b"",
            &mut pbuf,
            &mut batch,
            &mut dirs,
            &mut ig_dirs,
        );
        assert!(w.needs_reconcile());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_dir_ids_matches_exact_paths_across_adds_deletes_renames_and_case_ties() {
        let dir = scratch("merge_dirs");
        let root = dir.join("root");
        for rel in [
            "alpha/keep",
            "alpha/remove_me/nested",
            "beta/rename_src/child",
            "Foo/sub_upper",
            "foo/sub_lower",
            "zeta/leaf",
        ] {
            fs::create_dir_all(root.join(rel)).unwrap();
        }
        let old_idx = index(&dir);

        // Mutate the tree: delete, add, rename, and keep case-colliding siblings.
        fs::remove_dir_all(root.join("alpha/remove_me")).unwrap();
        fs::rename(root.join("beta/rename_src"), root.join("beta/rename_dst")).unwrap();
        fs::create_dir_all(root.join("alpha/added/deep")).unwrap();
        fs::create_dir_all(root.join("FOO/sub_caps")).unwrap();
        fs::remove_dir_all(root.join("foo/sub_lower")).unwrap();
        let new_idx = index(&dir);

        let mapped = Inotify::merge_dir_ids(&old_idx, &new_idx);
        let mut pbuf = String::new();
        for (rank, d) in old_idx.dirs().iter().enumerate() {
            old_idx.reconstruct_path(d.entry_id, &mut pbuf);
            let expected = new_idx.resolve_dir_id_bytes(pbuf.as_bytes());
            let got = (mapped[rank] != u32::MAX).then_some(mapped[rank]);
            assert_eq!(got, expected, "mismatch for path {pbuf}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn overflow_at_cap_revalidates_swapped_folders_and_refills_reserve() {
        let state = || Arc::new(WatchState::new(false, false));
        let kernel_watches = |fd: i32| {
            fs::read_to_string(format!("/proc/self/fdinfo/{fd}"))
                .unwrap()
                .lines()
                .filter(|l| l.starts_with("inotify wd:"))
                .count()
        };
        let is_watched = |ino: &mut Inotify, live: &LiveIndex, d: &Path, tag: &str| {
            let f = format!(
                "probe_{tag}_{}.txt",
                d.file_name().unwrap().to_string_lossy()
            );
            fs::write(d.join(&f), "x").unwrap();
            thread::sleep(Duration::from_millis(12));
            ino.drain_events(0);
            finds(live, &f)
        };

        let dir = scratch("r3cap");
        let root = dir.join("root");
        for i in 0..160 {
            fs::create_dir_all(root.join(format!("d{i:03}"))).unwrap();
        }
        let live = Arc::new(LiveIndex::new(index(&dir)));
        let cap = 100usize; // 5% reserve = 5, initial budget = 95
        let mut ino = Inotify::new(Arc::clone(&live), state(), cap).unwrap();
        ino.arm(std::slice::from_ref(&root), false);
        assert_eq!((ino.watched, kernel_watches(ino.fd)), (95, 95));

        // Simulate lost events across swap + recreate + delete at watch cap.
        fs::remove_dir(root.join("d000")).unwrap();
        fs::create_dir(root.join("d000")).unwrap();
        fs::rename(root.join("d001"), root.join("tmp_swap")).unwrap();
        fs::rename(root.join("d002"), root.join("d001")).unwrap();
        fs::rename(root.join("tmp_swap"), root.join("d002")).unwrap();
        fs::remove_dir(root.join("d010")).unwrap();
        let mut drain_buf = vec![0u8; 1 << 15];
        while unsafe { libc::read(ino.fd, drain_buf.as_mut_ptr().cast(), drain_buf.len()) } > 0 {}
        ino.lost_events = true;
        live.begin_rebuild();
        live.finish_rebuild(index(&dir));
        ino.arm(std::slice::from_ref(&root), true);
        assert_eq!(ino.watched, kernel_watches(ino.fd));
        assert!(ino.watched >= 95 && ino.watched <= cap);
        for sub in ["d000", "d001", "d002", "d003"] {
            assert!(
                is_watched(&mut ino, &live, &root.join(sub), "post"),
                "unwatched {sub}"
            );
        }

        // Verify reserve refills across 4 live-folder creation + rescan cycles at cap.
        for round in 0..4 {
            let n = root.join(format!("d000/r{round}"));
            for j in 0..4 {
                fs::create_dir_all(n.join(format!("s{j}"))).unwrap();
            }
            thread::sleep(Duration::from_millis(12));
            ino.drain_events(0);
            ino.drain_events(0);
            assert!(is_watched(&mut ino, &live, &n, &format!("rd{round}")));
            live.begin_rebuild();
            live.finish_rebuild(index(&dir));
            ino.arm(std::slice::from_ref(&root), true);
            assert!(ino.watched <= cap);
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
