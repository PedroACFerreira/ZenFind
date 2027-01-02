//! Two-tier real-time filesystem watcher for ZenFind.
//!
//! - **Tier 1 (`fanotify` Whole-Filesystem Mark):** When running with `CAP_SYS_ADMIN`
//!   (system daemon mode), places a **single watch per mounted drive** using
//!   `FAN_MARK_FILESYSTEM | FAN_REPORT_DFID_NAME` — covering tens of millions of files
//!   with almost zero kernel memory and instant startup.
//! - **Tier 2 (Unprivileged User `inotify`):** When running as a regular user without
//!   root, automatically arms `inotify` watches across priority user directories (capped at
//!   half of `max_user_watches`), updating dynamically on directory moves and creates.
//! - **Windows and macOS:** one recursive watch per index root (`ReadDirectoryChangesW`, `FSEvents`).
//! - Anywhere else, and where those cannot be used: polling.
//!
//! None of them sees changes made before it was armed or after a kernel queue overflow. The watcher
//! never hides that: it raises `needs_reconcile` and the daemon answers with a journaled rescan.

mod fs_ops;
#[cfg(target_os = "linux")]
mod linux_backend;
mod poller;
mod vouch;

#[cfg(windows)]
#[path = "../watcher_win.rs"]
mod win_watch;

#[cfg(target_os = "macos")]
#[path = "../watcher_macos.rs"]
mod macos_watch;

#[cfg(test)]
mod tests;

#[allow(unused_imports)]
use std::collections::VecDeque;
#[allow(unused_imports)]
use std::ffi::CString;
#[allow(unused_imports)]
use std::io;
#[allow(unused_imports)]
use std::path::{Path, PathBuf};
#[allow(unused_imports)]
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
#[allow(unused_imports)]
use std::sync::{Arc, Condvar, Mutex};
#[allow(unused_imports)]
use std::thread;
#[allow(unused_imports)]
use std::time::{Duration, Instant};

#[allow(unused_imports)]
use rustc_hash::FxHashMap;

#[allow(unused_imports)]
use crate::format_count;
#[allow(unused_imports)]
use crate::index::{LiveIndex, MmapIndex};
#[allow(unused_imports)]
use crate::paths::{MetadataExt, OsStrExt};
#[allow(unused_imports)]
use crate::scanner::{has_unindexed_below, is_excluded_path};

#[cfg(any(test, not(target_os = "linux")))]
#[allow(unused_imports)]
pub(crate) use fs_ops::lstat_below_root;
#[cfg(target_os = "linux")]
#[allow(unused_imports)]
pub(crate) use fs_ops::safe_lstat_nofollow;
pub(crate) use fs_ops::{gone_child_probe, lstat_in_roots};

#[allow(unused_imports)]
use fs_ops::{maybe_record_skipped_path, nested_root_at, prestatted, vanished_children_by};
#[cfg(target_os = "linux")]
use linux_backend::{Inotify, init_fanotify_for_mounts, run_fanotify_loop};
#[cfg(not(target_os = "linux"))]
use poller::POLL_GAP;
#[cfg(any(windows, target_os = "macos", test))]
#[allow(unused_imports)]
use poller::{ChangeApplier, ChangeFeed, ChangeSource, change};
#[cfg(any(not(target_os = "linux"), test))]
#[allow(unused_imports)]
use poller::{EDIT_RESCAN, Poller, root_is_away};

pub use vouch::{Exempt, Unvouched, VouchError};
#[allow(unused_imports)]
use vouch::{bit, clear_bit, dir_rank, set_bit, subtree_dir_count};

/// Hard ceiling on automatic user-mode watches (~528 MiB pinned RAM at 92 B/watch on >128 GiB hosts).
pub const DEFAULT_MAX_WATCHES: usize = 6_000_000;

/// Directory leaf names that remain 100% indexed & searchable by default, but are skipped from
/// per-folder `inotify` watching (heavy build/cache/VCS dirs plus static backup/snapshot/Trash stores).
#[inline]
pub fn is_watch_skipped_dir_name(name: &[u8]) -> bool {
    crate::search::is_ignored_dir_name(name)
        || matches!(
            name,
            b"restic-repo"
                | b".snapshots"
                | b"timeshift-btrfs"
                | b"lost+found"
                | b".Trash"
                | b"HomeRecoveryStaging"
                | b"HomeRecoveryReview"
                | b"home_stage2_ro"
        )
        || name.starts_with(b"cmake-build-")
        || name.starts_with(b".Trash-")
        || name.starts_with(b"RootOffload_")
}

/// Folders walked inline for one created / moved-in directory before a full reconcile takes over.
pub(super) const SUBTREE_DIR_BUDGET: usize = 2_048;
/// Folders found by the background walk that get their watch between two reads of the event queue.
pub(super) const QUEUED_WATCH_SLICE: usize = 256;
/// Longest a freshness check may spend looking at unwatched folders before giving up: past this,
/// letting the caller walk the disk itself is cheaper.
pub(super) const VERIFY_BUDGET: Duration = Duration::from_millis(100);
/// Longest a freshness check waits for the watcher thread to apply already queued events. Unit and
/// integration tests (compiled with `debug_assertions`) check what `sync` promises, however busy
/// the shared CI runner is, while release builds keep tight interactive budgets.
pub(super) const SYNC_TIMEOUT: Duration =
    Duration::from_millis(if cfg!(any(test, debug_assertions)) {
        5_000
    } else if cfg!(target_os = "macos") {
        250
    } else {
        100
    });

/// Fields after `active` default when absent, so older and newer clients and daemons interoperate.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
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
    /// Changes may have been missed and a catch-up rescan is pending or in flight.
    #[serde(default)]
    pub needs_reconcile: bool,
    /// Non-ignored project/user folders eligible for `inotify` watches.
    #[serde(default)]
    pub watchable_dirs: usize,
    /// Heavy build/cache/VCS/Trash folders intentionally skipped by `inotify`.
    #[serde(default)]
    pub skipped_dirs: usize,
    /// Origin of `watch_cap` (`"auto"`, `"max"`, `"env"`, or user-configured spec like `"2.5m"`).
    #[serde(default)]
    pub watch_limit_source: String,
    /// Host kernel `fs.inotify.max_user_watches` ceiling (`0` if unknown).
    #[serde(default)]
    pub kernel_max_watches: usize,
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
            let denom = self.watchable_dirs.max(self.watch_count) as u64;
            format!(
                "{} of {} folders watched live ({} build/cache skipped)",
                format_count(self.watch_count as u64),
                format_count(denom),
                format_count(self.skipped_dirs as u64)
            )
        } else {
            let denom = dir_count.max(self.watch_count as u64);
            format!(
                "{} of {} folders watched live",
                format_count(self.watch_count as u64),
                format_count(denom)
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
pub(super) struct WatchedSnapshot {
    pub(super) base: Arc<MmapIndex>,
    pub(super) dir_bits: Vec<u64>,
    pub(super) extra_dirs: rustc_hash::FxHashSet<Arc<Path>>,
}

/// Per-ignored-subtree walk cap (`<= 64` folders, `<= 512` files) so active `cargo`/`cmake` build
/// storms index the top `target/` or `build/` folder without crawling 100k transient `.o`/`.rlib` artifacts.
#[cfg(target_os = "linux")]
pub(super) const IGNORED_SUBTREE_MAX_DIRS: usize = 64;
#[cfg(target_os = "linux")]
pub(super) const IGNORED_SUBTREE_MAX_FILES: usize = 512;

#[derive(Default)]
pub(super) struct IgnoredSubtreeBudget {
    dirs: AtomicUsize,
    files: AtomicUsize,
}

impl IgnoredSubtreeBudget {
    #[cfg(target_os = "linux")]
    #[inline]
    pub(super) fn try_claim_dir(&self) -> bool {
        self.dirs.load(Ordering::Relaxed) < IGNORED_SUBTREE_MAX_DIRS
            && self.dirs.fetch_add(1, Ordering::Relaxed) < IGNORED_SUBTREE_MAX_DIRS
    }

    #[cfg(target_os = "linux")]
    #[inline]
    pub(super) fn try_claim_file(&self) -> bool {
        self.files.load(Ordering::Relaxed) < IGNORED_SUBTREE_MAX_FILES
            && self.files.fetch_add(1, Ordering::Relaxed) < IGNORED_SUBTREE_MAX_FILES
    }

    #[cfg(target_os = "linux")]
    #[inline]
    pub(super) fn can_descend(&self) -> bool {
        self.dirs.load(Ordering::Relaxed) < IGNORED_SUBTREE_MAX_DIRS
            && self.files.load(Ordering::Relaxed) < IGNORED_SUBTREE_MAX_FILES
    }
}

/// `(dir_to_walk, dirty_root_if_watched, ignored_budget)`: `Some(root)` queues `inotify` watches
/// for non-ignored folders; `Some(budget)` bounds ignored build/cache subtrees to `64` dirs / `512` files.
pub(super) type WalkDir = (
    PathBuf,
    Option<Arc<Path>>,
    Option<Arc<IgnoredSubtreeBudget>>,
);

#[derive(Default)]
pub(super) struct IgnoredWalkState {
    pub(super) queue: VecDeque<WalkDir>,
    pub(super) active_token: u64,
    pub(super) next_token: u64,
}

/// Flags and counters shared between a watcher thread and its `LiveWatcher` handle.
pub(super) struct WatchState {
    pub(super) stop: AtomicBool,
    pub(super) active: AtomicBool,
    pub(super) armed: AtomicBool,
    pub(super) rearm: AtomicBool,
    pub(super) needs_reconcile: AtomicBool,
    /// Changes went unseen and nothing says where, so no answer can be vouched for. Known gaps (a new
    /// folder that got no watch) go to `dirty_subtrees` instead, which also tells the daemon what to rescan.
    pub(super) blind: AtomicBool,
    /// The rescan answering `blind` is running: until it lands the index is still stale.
    pub(super) catching_up: AtomicBool,
    pub(super) cap_hit: AtomicBool,
    /// Every index root is covered by a whole-drive watch.
    pub(super) all_drives: bool,
    /// Tickets of `LiveWatcher::sync`: requested, and applied by the watcher thread.
    pub(super) sync_req: AtomicU64,
    pub(super) sync_done: Mutex<u64>,
    pub(super) sync_cv: Condvar,
    pub(super) watch_count: AtomicUsize,
    pub(super) watch_cap: AtomicUsize,
    pub(super) configured_limit: AtomicUsize,
    pub(super) kernel_max_watches: usize,
    pub(super) limit_source: Mutex<String>,
    pub(super) watchable_dirs: AtomicUsize,
    pub(super) skipped_dirs: AtomicUsize,
    /// `eventfd` used to wake sleeping `poll(-1)` watcher loops instantly on `rearm()` or `stop()`.
    /// Without one (-1) the thread sleeps on `sync_cv`.
    pub(super) wake_fd: i32,
    /// Optional daemon main-loop `eventfd` woken whenever `needs_reconcile` is raised.
    pub(super) daemon_wake_fd: AtomicU64,
    pub(super) watched_snap: std::sync::RwLock<Option<WatchedSnapshot>>,
    /// Unindexed entries (`.snapshots`, `timeshift-btrfs`, `.zfn.tmp.*`) observed live after scan.
    pub(super) live_skipped_paths: Mutex<Vec<String>>,
    /// Specific subtrees whose descendants exceeded inline walk budgets; only queries overlapping
    /// these prefixes fall back until the next catch-up rescan (zero global blackout!).
    pub(super) dirty_subtrees: Mutex<Vec<String>>,
    /// Subtrees currently being caught up by an in-flight rescan; cleared on `rearm()`.
    pub(super) catching_up_subtrees: Mutex<Vec<String>>,
    /// Slow/removable roots whose startup recrawl was deferred on a 30s graceful restart lease:
    /// refuses `zf-shim` / `plocate` vouching without triggering an immediate disk crawl until
    /// periodic rescan or explicit `zf --reindex` verifies them.
    pub(super) unverified_roots: Mutex<Vec<String>>,
    /// Indexed roots (or nested mount subtrees) observed via `IN_UNMOUNT` awaiting selective reconcile.
    pub(super) unmounted_roots: Mutex<Vec<String>>,
    /// Fast atomic flag guarding `user_watch_skips` lock on hot paths.
    pub(super) has_user_watch_skips: AtomicBool,
    /// Pauses background ignored-subtree walks during unattended zero-query build storms.
    pub(super) pause_ignored_walks: AtomicBool,
    /// Normalized user-configured `skip_watch` prefixes (`bytes_is_under_root` matching).
    pub(super) user_watch_skips: std::sync::RwLock<Vec<Vec<u8>>>,
    /// Persistent queue + generation token drained by at most 1 `zenfind-ign-walk` thread
    /// so newly created `node_modules` / `target` / oversized subtrees are never silently dropped!
    pub(super) ignored_walk: Mutex<IgnoredWalkState>,
    /// Folders the background walk wants watched, each with `(dir, listed_sec, dirty_root)`. Only the
    /// `inotify` thread can place watches, so it takes them from here.
    pub(super) unwatched_dirs: Mutex<VecDeque<(PathBuf, i64, Arc<Path>)>>,
    /// Canonical root paths covered by this watcher instance.
    pub(super) watched_roots: Vec<String>,
    /// Per-root `(path, scanned_unix_sec)` snapshot so `folder_state` and `catch_up` compare
    /// against each root's own scan timestamp instead of the global `.zfn` rebuild time.
    pub(super) root_scan_times: std::sync::RwLock<Vec<(String, i64)>>,
}

#[inline]
pub(super) fn bytes_matches_user_watch_skip(path: &[u8], skips: &[Vec<u8>]) -> bool {
    if skips.is_empty() {
        return false;
    }
    let trimmed = if path.len() > 1 && path.ends_with(b"/") {
        &path[..path.len() - 1]
    } else {
        path
    };
    skips
        .iter()
        .any(|skip| crate::paths::bytes_is_under_root(trimmed, skip))
}

#[inline]
pub(super) fn bytes_slash_depth(norm_abs: &[u8]) -> usize {
    if norm_abs == b"/" {
        0
    } else {
        let trimmed = if norm_abs.len() > 1 && norm_abs.ends_with(b"/") {
            &norm_abs[..norm_abs.len() - 1]
        } else {
            norm_abs
        };
        trimmed.iter().filter(|&&b| b == b'/').count()
    }
}

pub(super) fn normalize_subtree_prefix(path: &Path) -> String {
    let canon = crate::paths::canonicalize(path);
    crate::paths::index_string(canon.as_deref().unwrap_or(path))
}

pub(super) fn insert_dedup_subtree(list: &mut Vec<String>, dir: String) -> bool {
    if list
        .iter()
        .any(|existing| crate::paths::str_is_under_dir(&dir, existing))
    {
        return true;
    }
    list.retain(|existing| !crate::paths::str_is_under_dir(existing, &dir));
    if list.len() >= 1_024 {
        return false;
    }
    list.push(dir);
    true
}

pub(super) fn extract_root_scan_times(base: &MmapIndex) -> Vec<(String, i64)> {
    base.roots
        .iter()
        .map(|r| {
            let ts = if r.scanned_unix_sec > 0 {
                r.scanned_unix_sec
            } else {
                base.header().built_unix_sec
            };
            (r.path.clone(), ts)
        })
        .collect()
}

impl WatchState {
    pub(super) fn new(
        needs_reconcile: bool,
        all_drives: bool,
        configured_limit: usize,
        kernel_max_watches: usize,
        limit_source: String,
        watched_roots: Vec<String>,
        initial_scan_times: Vec<(String, i64)>,
    ) -> Self {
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
            watch_cap: AtomicUsize::new(configured_limit),
            configured_limit: AtomicUsize::new(configured_limit),
            kernel_max_watches,
            limit_source: Mutex::new(limit_source),
            watchable_dirs: AtomicUsize::new(0),
            skipped_dirs: AtomicUsize::new(0),
            #[cfg(target_os = "linux")]
            wake_fd: crate::open_wake_fd(),
            #[cfg(not(target_os = "linux"))]
            wake_fd: -1,
            daemon_wake_fd: AtomicU64::new(u64::MAX),
            watched_snap: std::sync::RwLock::new(None),
            live_skipped_paths: Mutex::new(Vec::new()),
            dirty_subtrees: Mutex::new(Vec::new()),
            catching_up_subtrees: Mutex::new(Vec::new()),
            unverified_roots: Mutex::new(Vec::new()),
            unmounted_roots: Mutex::new(Vec::new()),
            has_user_watch_skips: AtomicBool::new(false),
            pause_ignored_walks: AtomicBool::new(false),
            user_watch_skips: std::sync::RwLock::new(Vec::new()),
            ignored_walk: Mutex::new(IgnoredWalkState::default()),
            unwatched_dirs: Mutex::new(Vec::new().into()),
            watched_roots,
            root_scan_times: std::sync::RwLock::new(initial_scan_times),
        }
    }

    pub(super) fn refresh_root_scan_times(&self, base: &MmapIndex) {
        if let Ok(mut guard) = self.root_scan_times.write() {
            *guard = extract_root_scan_times(base);
        }
    }

    #[inline]
    pub(super) fn scanned_sec_for_root(&self, root_path: &str, fallback_sec: i64) -> i64 {
        if let Ok(guard) = self.root_scan_times.read()
            && let Some((_, ts)) = guard.iter().find(|(p, _)| p == root_path)
            && *ts > 0
        {
            return *ts;
        }
        fallback_sec
    }

    #[inline]
    pub(super) fn scanned_sec_for_entry(&self, base: &MmapIndex, entry_id: u32) -> i64 {
        let pos = base.roots.partition_point(|r| r.entry_id <= entry_id);
        if let Some(r) = pos.checked_sub(1).and_then(|i| base.roots.get(i)) {
            if r.scanned_unix_sec > 0 {
                return r.scanned_unix_sec;
            }
            return self.scanned_sec_for_root(&r.path, base.header().built_unix_sec);
        }
        base.header().built_unix_sec
    }

    pub(super) fn notify_daemon(&self) {
        let raw = self.daemon_wake_fd.load(Ordering::Relaxed);
        if raw != u64::MAX {
            crate::signal_wake_fd(raw as i32);
        }
    }

    pub(super) fn request_reconcile(&self) {
        self.needs_reconcile.store(true, Ordering::Release);
        self.notify_daemon();
    }

    pub(super) fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire) && !self.stop.load(Ordering::Relaxed)
    }

    pub(super) fn lose_track(&self) {
        let was_blind = self.blind.swap(true, Ordering::AcqRel);
        let was_reconcile = self.needs_reconcile.swap(true, Ordering::AcqRel);
        if !was_blind || !was_reconcile {
            self.notify_daemon();
        }
    }

    /// Mark only `dir` as needing catch-up without blinding unrelated folders across the machine.
    pub(super) fn mark_dirty_subtree(&self, dir: &Path) {
        let prefix = normalize_subtree_prefix(dir);
        let ok = self
            .dirty_subtrees
            .lock()
            .map(|mut g| insert_dedup_subtree(&mut g, prefix))
            .unwrap_or(false);
        if ok {
            self.request_reconcile();
        } else {
            self.lose_track();
        }
    }

    /// Record a specific unmounted root (or nested mount subtree) for selective reconcile without
    /// blinding unrelated mounted drives.
    pub(super) fn mark_unmounted_root(&self, root: &Path) {
        let prefix = normalize_subtree_prefix(root);
        if let Ok(mut g) = self.unmounted_roots.lock()
            && !g.contains(&prefix)
        {
            g.push(prefix);
        }
        self.mark_dirty_subtree(root);
    }

    pub(super) fn set_user_watch_skips(&self, skips: &[Vec<u8>]) {
        if let Ok(mut g) = self.user_watch_skips.write() {
            g.clear();
            g.extend_from_slice(skips);
        }
        self.has_user_watch_skips
            .store(!skips.is_empty(), Ordering::Release);
    }

    #[inline]
    pub(super) fn is_user_watch_skipped(&self, path: &[u8]) -> bool {
        if !self.has_user_watch_skips.load(Ordering::Acquire) {
            return false;
        }
        self.user_watch_skips
            .read()
            .is_ok_and(|g| bytes_matches_user_watch_skip(path, &g))
    }

    /// Whether changes inside the folder `dir` go unreported: it, or one between it and its index root
    /// (whose path is `root_len` long), is a build/cache or `skip_watch` folder.
    #[allow(dead_code)]
    pub(super) fn is_skipped_below(&self, dir: &[u8], root_len: usize) -> bool {
        dir.get(root_len..).is_some_and(|rel| {
            rel.split(|&b| b == b'/')
                .any(|name| !name.is_empty() && is_watch_skipped_dir_name(name))
        }) || self.is_user_watch_skipped(dir)
    }

    pub(super) fn user_watch_skips_snapshot(&self) -> Vec<Vec<u8>> {
        if !self.has_user_watch_skips.load(Ordering::Acquire) {
            return Vec::new();
        }
        self.user_watch_skips
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Hand `dir` (already listed at `listed_sec` by the background walk) to the `inotify` thread
    /// while the cap has room; otherwise record `cap_hit` and mark `dirty_root` for catch-up rescan.
    #[cfg(target_os = "linux")]
    pub(super) fn queue_watch_at(&self, dir: &Path, listed_sec: i64, dirty_root: &Arc<Path>) {
        let Ok(mut q) = self.unwatched_dirs.lock() else {
            self.mark_dirty_subtree(dirty_root);
            return;
        };
        let taken = self.watch_count.load(Ordering::Relaxed) + q.len();
        if taken >= self.watch_cap.load(Ordering::Relaxed) {
            self.cap_hit.store(true, Ordering::Relaxed);
            drop(q);
            self.mark_dirty_subtree(dirty_root);
            return;
        }
        q.push_back((dir.to_path_buf(), listed_sec, Arc::clone(dirty_root)));
        if q.len() == 1 {
            self.wake();
        }
    }

    /// Every event queued before `ticket` was issued is now in the index.
    pub(super) fn ack_sync(&self, ticket: u64) {
        let mut done = self.sync_done.lock().unwrap();
        if ticket > *done {
            *done = ticket;
            self.sync_cv.notify_all();
        }
    }

    pub(super) fn wake(&self) {
        if self.wake_fd >= 0 {
            crate::signal_wake_fd(self.wake_fd);
        } else {
            // Whoever is about to sleep holds the lock until it does, so it cannot miss this.
            let _asleep = self.sync_done.lock().unwrap();
            self.sync_cv.notify_all();
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn poll_readable(&self, fd: i32, timeout_ms: i32) -> bool {
        let mut pfds = [fd, self.wake_fd].map(|f| libc::pollfd {
            fd: f,
            events: libc::POLLIN,
            revents: 0,
        });
        let nfds: libc::nfds_t = if self.wake_fd >= 0 { 2 } else { 1 };
        if unsafe { libc::poll(pfds.as_mut_ptr(), nfds, timeout_ms) } <= 0 {
            return false;
        }
        if nfds == 2 && (pfds[1].revents & libc::POLLIN) != 0 {
            crate::drain_wake_fd(self.wake_fd);
        }
        true
    }
}

impl Drop for WatchState {
    fn drop(&mut self) {
        crate::close_wake_fd(self.wake_fd);
    }
}

/// Where a watcher learns of changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatcherMode {
    Fanotify,
    Inotify,
    ReadDirectoryChangesW,
    FsEvents,
    Polling,
}

impl WatcherMode {
    /// Whether "nothing is waiting to be applied" can be told. Polling always lags behind.
    pub fn can_sync(self) -> bool {
        self != Self::Polling
    }

    /// Whether the index may stand in for a walk of the disk. On Windows nobody asks: the shims, which
    /// would, hand over there.
    pub fn is_vouchable(self) -> bool {
        cfg!(unix) && self.can_sync()
    }
}

pub struct LiveWatcher {
    pub(super) st: Arc<WatchState>,
    pub(super) handle: Option<thread::JoinHandle<()>>,
    pub(super) mode: String,
    pub(super) kind: WatcherMode,
}

impl LiveWatcher {
    /// Start the best available real-time watcher for `roots`:
    /// tries `fanotify` whole-filesystem marks first, falls back to user-mode `inotify`.
    ///
    /// `fresh_scan` says the index was scanned moments ago: `inotify` then compares each folder with
    /// the index as its watch lands, which closes the gap. Otherwise (and always for `fanotify`) the
    /// watcher starts with `needs_reconcile` set, since changes made while nobody watched went unseen.
    pub fn start(roots: Vec<PathBuf>, live: Arc<LiveIndex>, fresh_scan: bool) -> Self {
        Self::start_with_saved(roots, live, fresh_scan, false)
    }

    /// Start the best available real-time watcher, optionally honoring `~/.config/zenfind/daemon.tsv`.
    pub fn start_with_saved(
        roots: Vec<PathBuf>,
        live: Arc<LiveIndex>,
        fresh_scan: bool,
        use_saved_config: bool,
    ) -> Self {
        #[cfg(target_os = "linux")]
        return Self::start_kernel_watcher(roots, live, fresh_scan, use_saved_config);
        #[cfg(windows)]
        if let Some(w) = Self::start_recursive(
            WatcherMode::ReadDirectoryChangesW,
            &roots,
            &live,
            fresh_scan,
            use_saved_config,
            win_watch::Watch::open,
        ) {
            return w;
        }
        #[cfg(target_os = "macos")]
        if let Some(w) = Self::start_recursive(
            WatcherMode::FsEvents,
            &roots,
            &live,
            fresh_scan,
            use_saved_config,
            macos_watch::Watch::open,
        ) {
            return w;
        }
        #[cfg(not(target_os = "linux"))]
        Self::start_polling(roots, live, fresh_scan, use_saved_config, POLL_GAP)
    }

    /// Watch every root with one recursive watch, which `open` places. `None` if it cannot.
    #[cfg(any(windows, target_os = "macos", test))]
    fn start_recursive<S: ChangeSource>(
        kind: WatcherMode,
        roots: &[PathBuf],
        live: &Arc<LiveIndex>,
        fresh_scan: bool,
        use_saved_config: bool,
        open: impl FnOnce(&[PathBuf], Arc<ChangeFeed>) -> Option<S>,
    ) -> Option<Self> {
        let st = Arc::new(Self::state_without_wake_fd(
            roots,
            live,
            fresh_scan,
            use_saved_config,
        ));
        let feed = Arc::new(ChangeFeed {
            st: Arc::clone(&st),
            queue: Mutex::new(Some(Vec::new())),
        });
        let source = open(roots, Arc::clone(&feed))?;
        let live = Arc::clone(live);
        Some(Self::spawn(
            "zenfind-watch",
            format!("{kind:?}"),
            kind,
            st,
            move |st| {
                let poller = Poller::new(live, Arc::clone(st));
                ChangeApplier::new(poller, feed, source).run(fresh_scan);
            },
        ))
    }

    #[cfg(any(not(target_os = "linux"), test))]
    fn state_without_wake_fd(
        roots: &[PathBuf],
        live: &LiveIndex,
        fresh_scan: bool,
        use_saved_config: bool,
    ) -> WatchState {
        let watched_roots = roots.iter().map(|p| normalize_subtree_prefix(p)).collect();
        let scan_times = extract_root_scan_times(&live.snapshot_base());
        let mut st = WatchState::new(
            !fresh_scan,
            false,
            0,
            0,
            String::new(),
            watched_roots,
            scan_times,
        );
        crate::close_wake_fd(std::mem::replace(&mut st.wake_fd, -1));
        if use_saved_config {
            let skips = crate::paths::load_saved_watch_skips();
            let skips: Vec<Vec<u8>> = skips.into_iter().map(String::into_bytes).collect();
            st.set_user_watch_skips(&skips);
        }
        st
    }

    /// Look for changed folders over and over, where the kernel's own reports are not used.
    #[cfg(any(not(target_os = "linux"), test))]
    fn start_polling(
        roots: Vec<PathBuf>,
        live: Arc<LiveIndex>,
        fresh_scan: bool,
        use_saved_config: bool,
        min_gap: Duration,
    ) -> Self {
        let st = Self::state_without_wake_fd(&roots, &live, fresh_scan, use_saved_config);
        Self::spawn(
            "zenfind-poll",
            "polling".into(),
            WatcherMode::Polling,
            st,
            move |st| {
                Poller::new(live, Arc::clone(st)).run(min_gap);
            },
        )
    }

    #[cfg(target_os = "linux")]
    fn start_kernel_watcher(
        roots: Vec<PathBuf>,
        live: Arc<LiveIndex>,
        fresh_scan: bool,
        use_saved_config: bool,
    ) -> Self {
        let max_sys = read_kernel_max_watches();
        let watched_roots: Vec<String> =
            roots.iter().map(|p| normalize_subtree_prefix(p)).collect();
        let initial_scan_times = extract_root_scan_times(&live.snapshot_base());
        // Tier 1: Try `fanotify` whole-filesystem watch (1 watch per mount!).
        if let Ok((fan_fd, armed)) = init_fanotify_for_mounts(&roots) {
            let mode = if armed == roots.len() {
                "fanotify (whole-drive)".to_string()
            } else {
                format!("fanotify ({armed} of {} drives)", roots.len())
            };
            let st = WatchState::new(
                true,
                armed == roots.len(),
                0,
                max_sys,
                "whole-drive".into(),
                watched_roots,
                initial_scan_times,
            );
            let watcher = Self::spawn(
                "zenfind-fanotify",
                mode,
                WatcherMode::Fanotify,
                st,
                move |st| {
                    st.watch_count.store(armed, Ordering::Relaxed);
                    st.armed.store(true, Ordering::Release);
                    run_fanotify_loop(fan_fd, live, st);
                },
            );
            if watcher.handle.is_none() {
                unsafe { libc::close(fan_fd) };
            }
            return watcher;
        }

        // Tier 2: Unprivileged user-mode `inotify` watcher (RAM-aware default + user/env override).
        let (spec, source) = if use_saved_config
            && let Some(saved) = crate::paths::load_saved_watch_limit()
            && let Ok(parsed) = parse_watch_limit_spec(&saved)
        {
            (parsed, canonical_watch_limit_label(parsed, &saved))
        } else if let Ok(env_raw) = std::env::var("ZENFIND_MAX_WATCHES")
            && let Ok(parsed) = parse_watch_limit_spec(&env_raw)
        {
            (parsed, "env".to_string())
        } else {
            (WatchLimitSpec::Auto, "auto".to_string())
        };
        let cap = resolve_watch_cap(max_sys, crate::system_ram_mib(), spec);
        Self::start_inotify_with_meta(
            roots,
            live,
            cap,
            max_sys,
            source,
            fresh_scan,
            use_saved_config,
        )
    }

    #[cfg(target_os = "linux")]
    #[doc(hidden)]
    pub fn start_inotify(
        roots: Vec<PathBuf>,
        live: Arc<LiveIndex>,
        cap: usize,
        fresh_scan: bool,
    ) -> Self {
        Self::start_inotify_with_meta(
            roots,
            live,
            cap,
            read_kernel_max_watches(),
            "custom".into(),
            fresh_scan,
            false,
        )
    }

    #[cfg(target_os = "linux")]
    fn start_inotify_with_meta(
        roots: Vec<PathBuf>,
        live: Arc<LiveIndex>,
        cap: usize,
        max_sys: usize,
        source: String,
        fresh_scan: bool,
        use_saved_config: bool,
    ) -> Self {
        let watched_roots: Vec<String> =
            roots.iter().map(|p| normalize_subtree_prefix(p)).collect();
        let initial_scan_times = extract_root_scan_times(&live.snapshot_base());
        Self::spawn(
            "zenfind-inotify",
            "inotify (user-mode)".into(),
            WatcherMode::Inotify,
            WatchState::new(
                !fresh_scan,
                false,
                cap,
                max_sys,
                source,
                watched_roots,
                initial_scan_times,
            ),
            move |st| {
                if let Some(mut ino) = Inotify::new(live, Arc::clone(st), cap, use_saved_config) {
                    ino.run(&roots, fresh_scan);
                }
            },
        )
    }

    fn spawn(
        name: &str,
        mode: String,
        kind: WatcherMode,
        st: impl Into<Arc<WatchState>>,
        body: impl FnOnce(&Arc<WatchState>) + Send + 'static,
    ) -> Self {
        struct ActiveDropGuard(Arc<WatchState>);
        impl Drop for ActiveDropGuard {
            fn drop(&mut self) {
                self.0.active.store(false, Ordering::Release);
                // Nobody will answer whoever is still waiting in `sync`.
                let _waiting = self.0.sync_done.lock();
                self.0.sync_cv.notify_all();
            }
        }
        let st: Arc<WatchState> = st.into();
        let st_c = Arc::clone(&st);
        let handle = thread::Builder::new()
            .name(name.into())
            .stack_size(512 * 1024)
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
            kind,
        }
    }

    /// Attach an optional daemon `eventfd` so reconcile requests wake sleeping `poll(-1)` immediately.
    pub fn set_daemon_wake_fd(&self, fd: i32) {
        if fd >= 0 {
            self.st.daemon_wake_fd.store(fd as u64, Ordering::Relaxed);
        }
    }

    /// Dynamically update the live folder-watch limit (`auto`, `max`, or explicit count) and rearm in place!
    /// Returns `(effective_cap, kernel_max_watches, clamped_by_kernel)`.
    pub fn apply_watch_limit_spec(&self, raw_spec: &str) -> Result<(usize, usize, bool), String> {
        let spec = parse_watch_limit_spec(raw_spec)?;
        let max_sys = self.st.kernel_max_watches.max(read_kernel_max_watches());
        let eff = resolve_watch_cap(max_sys, crate::system_ram_mib(), spec);
        let clamped_by_kernel = matches!(spec, WatchLimitSpec::Count(n) if n > max_sys);
        let label = canonical_watch_limit_label(spec, raw_spec);
        self.st.configured_limit.store(eff, Ordering::Release);
        if self.kind == WatcherMode::Inotify {
            self.st.watch_cap.store(eff, Ordering::Relaxed);
        }
        if cfg!(target_os = "linux")
            && let Ok(mut src) = self.st.limit_source.lock()
        {
            *src = label;
        }
        self.rearm();
        Ok((eff, max_sys, clamped_by_kernel))
    }

    /// Zero-allocation status tuple `(needs_reconcile, armed, cap_hit, has_skipped, is_blind)` for the daemon loop.
    #[inline]
    pub fn status_flags(&self) -> (bool, bool, bool, bool, bool) {
        (
            self.needs_reconcile(),
            self.is_armed(),
            self.st.cap_hit.load(Ordering::Relaxed),
            self.st.skipped_dirs.load(Ordering::Relaxed) > 0,
            self.is_blind(),
        )
    }

    pub fn info(&self) -> WatcherInfo {
        let watch_count = self.st.watch_count.load(Ordering::Relaxed);
        let raw_watchable = self.st.watchable_dirs.load(Ordering::Relaxed);
        let watchable_dirs = if self.kind == WatcherMode::Fanotify || raw_watchable == 0 {
            raw_watchable
        } else {
            raw_watchable.max(watch_count)
        };
        let catching_up_subtrees_active = self
            .st
            .catching_up_subtrees
            .lock()
            .is_ok_and(|g| !g.is_empty());
        let watch_limit_source = self
            .st
            .limit_source
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "auto".into());
        WatcherInfo {
            mode: self.mode.clone(),
            watch_count,
            active: self.st.is_active(),
            watched_dirs: if self.kind == WatcherMode::Fanotify {
                0
            } else {
                watch_count
            },
            watch_cap: self.st.watch_cap.load(Ordering::Relaxed),
            watch_cap_hit: self.st.cap_hit.load(Ordering::Relaxed),
            arming: !self.is_armed(),
            needs_reconcile: self.needs_reconcile()
                || self.st.catching_up.load(Ordering::Acquire)
                || catching_up_subtrees_active,
            watchable_dirs,
            skipped_dirs: self.st.skipped_dirs.load(Ordering::Relaxed),
            watch_limit_source,
            kernel_max_watches: self.st.kernel_max_watches,
        }
    }

    #[inline]
    pub fn watched_dirs_count(&self) -> usize {
        if self.kind == WatcherMode::Fanotify {
            0
        } else {
            self.st.watch_count.load(Ordering::Relaxed)
        }
    }

    #[inline]
    pub fn is_blind(&self) -> bool {
        self.st.blind.load(Ordering::Acquire)
    }

    pub fn mark_dirty_root(&self, root: &Path) {
        self.st.mark_dirty_subtree(root);
    }

    /// Mark a slow/removable root as unverified for `zf-shim` / `plocate` vouching without
    /// setting `needs_reconcile` (so a <30s restart lease never forces an immediate USB crawl).
    pub fn mark_unverified_root(&self, root: &Path) {
        let prefix = normalize_subtree_prefix(root);
        let ok = self
            .st
            .unverified_roots
            .lock()
            .map(|mut g| insert_dedup_subtree(&mut g, prefix))
            .unwrap_or(false);
        if !ok {
            self.st.lose_track();
        }
    }

    /// Clear `unverified_roots` entries covered by `crawled_roots` after those roots have been
    /// freshly crawled on disk.
    pub fn clear_unverified_roots(&self, crawled_roots: &[PathBuf]) {
        if crawled_roots.is_empty() {
            return;
        }
        let cov: rustc_hash::FxHashSet<String> = crawled_roots
            .iter()
            .map(|p| normalize_subtree_prefix(p))
            .collect();
        if let Ok(mut unv) = self.st.unverified_roots.lock() {
            unv.retain(|p| !cov.iter().any(|cr| crate::paths::str_is_under_dir(p, cr)));
        }
    }

    /// Snapshot of currently unverified slow/removable roots.
    pub fn unverified_roots_snapshot(&self) -> Vec<PathBuf> {
        self.st
            .unverified_roots
            .lock()
            .map(|g| g.iter().map(PathBuf::from).collect())
            .unwrap_or_default()
    }

    /// Snapshot of currently pending scoped dirty subtrees.
    pub fn dirty_subtrees_snapshot(&self) -> Vec<PathBuf> {
        self.st
            .dirty_subtrees
            .lock()
            .map(|g| g.iter().map(PathBuf::from).collect())
            .unwrap_or_default()
    }

    /// Take and clear any roots recorded as unmounted since the last daemon reconcile check.
    pub fn take_unmounted_roots(&self) -> Vec<PathBuf> {
        self.st
            .unmounted_roots
            .lock()
            .map(|mut g| g.drain(..).map(PathBuf::from).collect())
            .unwrap_or_default()
    }

    /// Snapshot of currently recorded unmounted roots without draining.
    pub fn unmounted_roots_snapshot(&self) -> Vec<PathBuf> {
        self.st
            .unmounted_roots
            .lock()
            .map(|g| g.iter().map(PathBuf::from).collect())
            .unwrap_or_default()
    }

    /// Clear pending reconcile state for roots confirmed offline/preserved so an unmounted drive
    /// does not keep `needs_reconcile` perpetually raised while offline.
    pub fn clear_offline_roots(&self, offline_roots: &[PathBuf]) {
        if offline_roots.is_empty() {
            return;
        }
        let off_set: rustc_hash::FxHashSet<String> = offline_roots
            .iter()
            .map(|p| normalize_subtree_prefix(p))
            .collect();
        let is_off = |dp: &str| -> bool {
            if let Some(deepest_wr) = self
                .st
                .watched_roots
                .iter()
                .filter(|wr| crate::paths::str_is_under_dir(dp, wr))
                .max_by_key(|wr| wr.len())
            {
                return off_set.contains(deepest_wr);
            }
            off_set
                .iter()
                .any(|or| crate::paths::str_is_under_dir(dp, or))
        };
        // Clear `needs_reconcile` FIRST so any concurrent `lose_track` / `mark_dirty_subtree`
        // during or after pruning re-raises `needs_reconcile = true` without being overwritten.
        self.st.needs_reconcile.store(false, Ordering::SeqCst);
        if let Ok(mut dirty) = self.st.dirty_subtrees.lock() {
            dirty.retain(|p| !is_off(p));
        }
        if let Ok(mut cu) = self.st.catching_up_subtrees.lock() {
            cu.retain(|p| !is_off(p));
        }
        if let Ok(mut unm) = self.st.unmounted_roots.lock() {
            unm.retain(|p| !is_off(p));
        }
        let has_dirty = self
            .st
            .dirty_subtrees
            .lock()
            .map_or(true, |g| !g.is_empty());
        if self.st.blind.load(Ordering::Acquire) || has_dirty {
            self.st.needs_reconcile.store(true, Ordering::Release);
        }
    }

    /// Selectively clear reconcile flags ONLY for `scanned_roots` (moving their `dirty_subtrees`
    /// into `catching_up_subtrees`, and clearing `blind` ONLY if `scanned_roots` covers all watched roots).
    pub fn clear_reconcile_for_roots(&self, scanned_roots: &[PathBuf]) {
        // Clear `needs_reconcile` FIRST so any concurrent `lose_track` / `mark_dirty_subtree`
        // during or after draining re-raises `needs_reconcile = true` without being overwritten.
        self.st.needs_reconcile.store(false, Ordering::SeqCst);

        let scanned_set: rustc_hash::FxHashSet<String> = scanned_roots
            .iter()
            .map(|p| normalize_subtree_prefix(p))
            .collect();
        let covers_all = !self.st.watched_roots.is_empty()
            && self
                .st
                .watched_roots
                .iter()
                .all(|wr| scanned_set.contains(wr));

        let is_covered = |dp: &str| -> bool {
            if let Some(deepest_wr) = self
                .st
                .watched_roots
                .iter()
                .filter(|wr| crate::paths::str_is_under_dir(dp, wr))
                .max_by_key(|wr| wr.len())
            {
                return scanned_set.contains(deepest_wr);
            }
            scanned_set
                .iter()
                .any(|sr| crate::paths::str_is_under_dir(dp, sr))
        };

        if let Ok(mut dirty) = self.st.dirty_subtrees.lock()
            && !dirty.is_empty()
        {
            let mut kept = Vec::new();
            if let Ok(mut cu) = self.st.catching_up_subtrees.lock() {
                for p in dirty.drain(..) {
                    if is_covered(&p) {
                        if !insert_dedup_subtree(&mut cu, p) {
                            self.st.catching_up.store(true, Ordering::Release);
                            self.st.blind.store(true, Ordering::Release);
                            self.st.needs_reconcile.store(true, Ordering::Release);
                        }
                    } else {
                        kept.push(p);
                    }
                }
            } else {
                self.st.catching_up.store(true, Ordering::Release);
                self.st.blind.store(true, Ordering::Release);
                self.st.needs_reconcile.store(true, Ordering::Release);
                dirty.clear();
            }
            *dirty = kept;
        }

        if covers_all && self.st.blind.load(Ordering::Acquire) {
            self.st.catching_up.store(true, Ordering::Release);
            self.st.blind.store(false, Ordering::Release);
        }

        let has_dirty = self
            .st
            .dirty_subtrees
            .lock()
            .map_or(true, |g| !g.is_empty());
        if self.st.blind.load(Ordering::Acquire) || has_dirty {
            self.st.needs_reconcile.store(true, Ordering::Release);
        }
    }

    /// True iff the watcher is active, armed, not blind/catching-up, and has zero dirty or catching-up subtrees.
    pub fn is_whole_fs_clean(&self) -> bool {
        self.st.is_active()
            && self.is_armed()
            && !self.st.blind.load(Ordering::Acquire)
            && !self.st.catching_up.load(Ordering::Acquire)
            && self.st.dirty_subtrees.lock().is_ok_and(|g| g.is_empty())
            && self
                .st
                .catching_up_subtrees
                .lock()
                .is_ok_and(|g| g.is_empty())
            && self.st.unverified_roots.lock().is_ok_and(|g| g.is_empty())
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
        if let Ok(mut g) = self.st.catching_up_subtrees.lock() {
            g.clear();
        }
        if self.kind != WatcherMode::Fanotify {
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
        self.st.request_reconcile();
    }

    /// Replace startup-wide `blind` reconcile with an explicit subset of roots (`dirty_roots`),
    /// used after a verified graceful restart so slow/USB mounts stay clean across `systemctl restart`.
    pub fn scope_startup_reconcile(&self, dirty_roots: &[PathBuf]) {
        if let Ok(mut dirty) = self.st.dirty_subtrees.lock() {
            for r in dirty_roots {
                if !insert_dedup_subtree(&mut dirty, normalize_subtree_prefix(r)) {
                    return;
                }
            }
            self.st.blind.store(false, Ordering::Release);
            self.st
                .needs_reconcile
                .store(!dirty.is_empty(), Ordering::Release);
        }
    }

    /// Pause or resume background ignored-directory walks (`target/`, `CMakeFiles/`, etc.).
    pub fn set_pause_ignored_walks(&self, pause: bool) {
        self.st.pause_ignored_walks.store(pause, Ordering::Release);
        if pause && let Ok(mut g) = self.st.ignored_walk.lock() {
            g.queue.retain(|(_, _, ign)| ign.is_none());
        }
    }

    /// Clear the flag. Call BEFORE the rescan starts, so an overflow during it queues another one.
    pub fn clear_reconcile(&self) {
        // Clear `needs_reconcile` FIRST so any concurrent `lose_track` / `mark_dirty_subtree`
        // during or after draining re-raises `needs_reconcile = true` without being overwritten.
        self.st.needs_reconcile.store(false, Ordering::SeqCst);

        // Move scoped dirty subtrees into `catching_up_subtrees` BEFORE clearing `dirty_subtrees`
        // so no concurrent `vouch_for_depth` reader sees a gap between the two lists.
        if let Ok(mut dirty) = self.st.dirty_subtrees.lock()
            && !dirty.is_empty()
        {
            if let Ok(mut cu) = self.st.catching_up_subtrees.lock() {
                for p in dirty.drain(..) {
                    if !insert_dedup_subtree(&mut cu, p) {
                        self.st.catching_up.store(true, Ordering::Release);
                        self.st.blind.store(true, Ordering::Release);
                        self.st.needs_reconcile.store(true, Ordering::Release);
                    }
                }
            } else {
                self.st.catching_up.store(true, Ordering::Release);
                self.st.blind.store(true, Ordering::Release);
                self.st.needs_reconcile.store(true, Ordering::Release);
                dirty.clear();
            }
        }
        // Raised before the other goes down, so no reader sees both clear.
        if self.st.blind.load(Ordering::Acquire) {
            self.st.catching_up.store(true, Ordering::Release);
            self.st.blind.store(false, Ordering::Release);
        }
        let has_dirty = self
            .st
            .dirty_subtrees
            .lock()
            .map_or(true, |g| !g.is_empty());
        if self.st.blind.load(Ordering::Acquire) || has_dirty {
            self.st.needs_reconcile.store(true, Ordering::Release);
        }
    }

    /// Restore catch-up state if a background rescan failed or panicked before `rearm()`.
    pub fn restore_reconcile(&self) {
        if self.st.catching_up.swap(false, Ordering::AcqRel) {
            self.st.blind.store(true, Ordering::Release);
        }
        // Always lock `dirty_subtrees` BEFORE `catching_up_subtrees` to match `clear_reconcile`
        // and `clear_reconcile_for_roots` lock ordering.
        if let Ok(mut dirty) = self.st.dirty_subtrees.lock() {
            if let Ok(mut cu) = self.st.catching_up_subtrees.lock() {
                for p in cu.drain(..) {
                    if !insert_dedup_subtree(&mut dirty, p) {
                        self.st.blind.store(true, Ordering::Release);
                    }
                }
            } else {
                self.st.blind.store(true, Ordering::Release);
            }
        } else {
            self.st.blind.store(true, Ordering::Release);
        }
        self.st.needs_reconcile.store(true, Ordering::Release);
    }

    /// Wait until every filesystem change made before this call is in the index. `false` if that takes
    /// too long, or cannot be told.
    pub fn sync(&self) -> bool {
        self.sync_fence().sync()
    }

    /// What `sync` needs, without borrowing the watcher: whoever keeps it behind a lock can let go of
    /// that lock before waiting.
    pub fn sync_fence(&self) -> SyncFence {
        SyncFence {
            st: Arc::clone(&self.st),
            kind: self.kind,
        }
    }

    pub fn stop(&mut self) {
        self.st.stop.store(true, Ordering::Relaxed);
        self.st.wake();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// See [`LiveWatcher::sync_fence`].
pub struct SyncFence {
    st: Arc<WatchState>,
    kind: WatcherMode,
}

impl SyncFence {
    /// See [`LiveWatcher::sync`].
    pub fn sync(&self) -> bool {
        let st = &self.st;
        let lost = || st.blind.load(Ordering::Acquire) || !st.is_active();
        if !self.kind.can_sync() || lost() {
            return false;
        }
        let ticket = st.sync_req.fetch_add(1, Ordering::AcqRel) + 1;
        st.wake();
        let done = st.sync_done.lock().unwrap();
        let (done, _) = st
            .sync_cv
            .wait_timeout_while(done, SYNC_TIMEOUT, |d| *d < ticket && !lost())
            .unwrap();
        *done >= ticket && !lost()
    }

    /// Drain all currently queued kernel/OS watcher events (including any pending `IN_Q_OVERFLOW`)
    /// BEFORE starting a disk crawl or clearing `needs_reconcile`, without holding any `RwLock`
    /// and without aborting early when `blind` is set.
    pub fn drain_before_crawl(&self, budget: Duration) {
        let st = &self.st;
        let can_run = || {
            st.is_active() && st.armed.load(Ordering::Acquire) && !st.rearm.load(Ordering::Acquire)
        };
        if !self.kind.can_sync() || !can_run() {
            return;
        }
        let ticket = st.sync_req.fetch_add(1, Ordering::AcqRel) + 1;
        st.wake();
        let done = st.sync_done.lock().unwrap();
        let _ = st
            .sync_cv
            .wait_timeout_while(done, budget, |d| *d < ticket && can_run());
    }

    /// Whether `watcher` is the one this waited for, and not one started since.
    pub fn is_of(&self, watcher: &LiveWatcher) -> bool {
        Arc::ptr_eq(&self.st, &watcher.st)
    }
}

impl Drop for LiveWatcher {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchLimitSpec {
    Auto,
    Max,
    Count(usize),
}

pub fn read_kernel_max_watches() -> usize {
    std::fs::read_to_string("/proc/sys/fs/inotify/max_user_watches")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(65_536)
}

/// Parse a user-supplied watch-limit specification (`auto`, `max`, `500k`, `1.5m`, `2_500_000`).
pub fn parse_watch_limit_spec(raw: &str) -> Result<WatchLimitSpec, String> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "auto" | "default" => return Ok(WatchLimitSpec::Auto),
        "max" | "maximum" | "all" | "unlimited" => return Ok(WatchLimitSpec::Max),
        _ => {}
    }
    let bad = || {
        format!(
            "invalid watch limit '{trimmed}' (expected 'auto', 'max', or a folder count like '500k', '1.8m', '2.5m')"
        )
    };
    let clean: String = lower.chars().filter(|&c| c != ',' && c != '_').collect();
    let (num_part, mult) = if let Some(s) = clean.strip_suffix('m') {
        (s.trim(), Some(1_000_000.0_f64))
    } else if let Some(s) = clean.strip_suffix('k') {
        (s.trim(), Some(1_000.0_f64))
    } else {
        (clean.as_str(), None)
    };
    let count = if let Some(m) = mult {
        let f: f64 = num_part.parse().map_err(|_| bad())?;
        if !f.is_finite() || f <= 0.0 {
            return Err(format!("watch limit '{trimmed}' must be positive"));
        }
        (f * m).round() as usize
    } else {
        num_part.parse::<usize>().map_err(|_| bad())?
    };
    if count == 0 {
        return Err("watch limit must be at least 1".into());
    }
    Ok(WatchLimitSpec::Count(count))
}

fn canonical_watch_limit_label(spec: WatchLimitSpec, raw: &str) -> String {
    match spec {
        WatchLimitSpec::Auto => "auto".into(),
        WatchLimitSpec::Max => "max".into(),
        WatchLimitSpec::Count(_) => raw.trim().to_ascii_lowercase(),
    }
}

/// Resolve a `WatchLimitSpec` against kernel `max_user_watches` and physical RAM (`ram_mib`).
///
/// Each `inotify` folder watch pins only ~92 bytes of unreclaimable kernel+daemon memory
/// (`2.5M` watches = `~220 MiB`), so automatic defaults scale generously (~0.8–1.0% of RAM, up to
/// 75% of `fs.inotify.max_user_watches` so 25% stays free for IDEs and desktop apps).
pub fn resolve_watch_cap(max_sys: usize, ram_mib: usize, spec: WatchLimitSpec) -> usize {
    let max_sys = max_sys.max(1);
    match spec {
        WatchLimitSpec::Count(n) => n.clamp(1, max_sys),
        WatchLimitSpec::Max => max_sys.saturating_sub(max_sys / 20).max(1),
        WatchLimitSpec::Auto => {
            let ram_cap = [
                (6 * 1024, 500_000),
                (10 * 1024, 1_000_000),
                (20 * 1024, 1_800_000),
                (40 * 1024, 2_500_000),
                (128 * 1024, 4_000_000),
            ]
            .into_iter()
            .find_map(|(lim, cap)| (ram_mib <= lim).then_some(cap))
            .unwrap_or(DEFAULT_MAX_WATCHES);
            max_sys
                .saturating_sub(max_sys / 4)
                .max(1)
                .min(ram_cap)
                .clamp(4_096.min(max_sys), DEFAULT_MAX_WATCHES)
        }
    }
}

/// Scale the user-mode `inotify` watch ceiling to host RAM and optional spec override.
pub fn user_watch_cap_for_ram(max_sys: usize, ram_mib: usize, requested: Option<&str>) -> usize {
    let spec = requested
        .and_then(|v| parse_watch_limit_spec(v).ok())
        .unwrap_or(WatchLimitSpec::Auto);
    resolve_watch_cap(max_sys, ram_mib, spec)
}
