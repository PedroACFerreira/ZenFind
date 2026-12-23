//! `zenfindd` — Instant whole-disk indexing & live-watching daemon for ZenFind.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use zenfind_core::index::{LiveIndex, MmapIndex, build_and_write_index};
use zenfind_core::paths::{
    SYSTEM_INDEX_PATH, SYSTEM_SOCKET_PATH, ensure_dir_mode, user_index_path, user_socket_path,
};
use zenfind_core::protocol::{
    DaemonStatus, MAX_REQUEST_BYTES, Request, Response, UNVOUCHED_PREFIX, current_rss_kib,
    peer_uid, read_frame_limited_with_timeout, write_frame, write_live_paths_streaming,
};
use zenfind_core::query::ParsedQuery;
use zenfind_core::scanner::{scan_roots_logged, scan_roots_with_excludes_logged};
use zenfind_core::search::{
    SearchOptions, compute_live_dir_stats, execute_live_search, render_live_tree,
};
use zenfind_core::simd::detect_simd_tier;
use zenfind_core::watcher::{Exempt, LiveWatcher};
use zenfind_core::zengrep::search_indexed_contents;

static SIGNAL_SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_termination_signal(_sig: libc::c_int) {
    SIGNAL_SHUTDOWN.store(true, Ordering::Relaxed);
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(
            libc::SIGTERM,
            handle_termination_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            handle_termination_signal as *const () as libc::sighandler_t,
        );
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

struct DaemonConfig {
    system_mode: bool,
    build_worker: bool,
    background: bool,
    socket_path: PathBuf,
    index_path: PathBuf,
    roots: Vec<PathBuf>,
    force_reindex: bool,
}

fn parse_args() -> DaemonConfig {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut system_mode = false;
    let mut build_worker = false;
    let mut background = false;
    let mut socket_path: Option<PathBuf> = None;
    let mut index_path: Option<PathBuf> = None;
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut force_reindex = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--system" => system_mode = true,
            "--build-worker" => build_worker = true,
            "--background" => background = true,
            "--reindex" => force_reindex = true,
            "--socket" if i + 1 < args.len() => {
                i += 1;
                socket_path = Some(PathBuf::from(&args[i]));
            }
            "--index" if i + 1 < args.len() => {
                i += 1;
                index_path = Some(PathBuf::from(&args[i]));
            }
            "--root" if i + 1 < args.len() => {
                i += 1;
                roots.push(PathBuf::from(&args[i]));
            }
            "-h" | "--help" => {
                eprintln!(
                    "zenfindd — ZenFind indexing & live-watching daemon\n\n\
                     Options:\n\
                       --system               Run in root-only system service mode (/run/zenfind/zenfind.sock)\n\
                       --socket <PATH>        Custom Unix socket path\n\
                       --index <PATH>         Custom .zfn index path\n\
                       --root <DIR>           Root directory to index (repeatable; default: all local drives)\n\
                       --reindex              Rebuild index immediately on startup\n\n\
                     Environment:\n\
                       ZENFIND_MAX_WATCHES    Folders to watch live without --system (default: half of\n\
                                              fs.inotify.max_user_watches, at most 1,500,000)"
                );
                std::process::exit(0);
            }
            other => {
                eprintln!("zenfindd: unknown option: {other}");
                std::process::exit(2);
            }
        }
        i += 1;
    }

    let socket_path = socket_path.unwrap_or_else(|| {
        if system_mode {
            PathBuf::from(SYSTEM_SOCKET_PATH)
        } else {
            user_socket_path()
        }
    });
    let index_path = index_path.unwrap_or_else(|| {
        if system_mode {
            PathBuf::from(SYSTEM_INDEX_PATH)
        } else {
            user_index_path()
        }
    });

    DaemonConfig {
        system_mode,
        build_worker,
        background,
        socket_path,
        index_path,
        roots,
        force_reindex,
    }
}

fn acquire_startup_lock(socket_path: &Path, dir_mode: u32) -> io::Result<File> {
    if let Some(parent) = socket_path.parent() {
        ensure_dir_mode(parent, dir_mode)?;
    }
    let lock_path = socket_path.with_extension("lock");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)?;
    let _ = fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600));
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "another zenfindd instance is starting or running",
        ));
    }
    Ok(file)
}

/// Lower CPU and I/O priority for background rebuild workers so desktop/IDE workloads stay snappy.
fn lower_background_priority() {
    unsafe {
        let _ = libc::setpriority(libc::PRIO_PROCESS, 0, 15);
        let mut param: libc::sched_param = std::mem::zeroed();
        param.sched_priority = 0;
        let _ = libc::sched_setscheduler(0, libc::SCHED_BATCH, &param);
        // IOPRIO_WHO_PROCESS = 1, IOPRIO_CLASS_BE = 2, lowest best-effort level = 7.
        const IOPRIO_WHO_PROCESS: libc::c_int = 1;
        const IOPRIO_PRIO_BE_LOWEST: libc::c_int = (2 << 13) | 7;
        let _ = libc::syscall(
            libc::SYS_ioprio_set,
            IOPRIO_WHO_PROCESS,
            0,
            IOPRIO_PRIO_BE_LOWEST,
        );
    }
}

/// Run the index scan + build in a short-lived child process (`zenfindd --build-worker`) so the OS
/// reclaims 100% of peak build RAM & allocator arenas on exit — keeping the long-lived daemon's
/// `VmHWM` tiny and idle private RSS under ~5–10 MiB!
fn build_index_out_of_process(
    roots: &[PathBuf],
    index_path: &Path,
    background: bool,
) -> io::Result<MmapIndex> {
    let exe = Path::new("/proc/self/exe");
    let daemon_pid = std::process::id() as libc::pid_t;
    let mut cmd = Command::new(exe);
    cmd.arg("--build-worker")
        .arg("--index")
        .arg(index_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        cmd.arg0("zenfindd");
        unsafe {
            cmd.pre_exec(move || {
                let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
                // The daemon may have died between fork and prctl.
                if libc::getppid() != daemon_pid {
                    libc::_exit(1);
                }
                Ok(())
            });
        }
    }
    if background {
        cmd.arg("--background");
        let valid_override = std::env::var("ZENFIND_BUILD_THREADS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .is_some();
        if !valid_override {
            cmd.env("ZENFIND_BUILD_THREADS", "6");
        }
    }
    for r in roots {
        cmd.arg("--root").arg(r);
    }
    let status = cmd.status()?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "build worker exited with status {status}"
        )));
    }
    MmapIndex::open(index_path)
}

fn build_index_with_logging(
    roots: &[PathBuf],
    index_path: &Path,
    preserve_offline_roots: bool,
) -> io::Result<MmapIndex> {
    let t0 = Instant::now();
    let scanned = if preserve_offline_roots && index_path.is_file() {
        if let Ok(old_mmap) = MmapIndex::open(index_path) {
            let (online_indices, offline) = partition_roots_mount_state(&old_mmap);
            if !offline.is_empty() && !online_indices.is_empty() {
                let online_roots: Vec<PathBuf> = online_indices
                    .iter()
                    .map(|&idx| PathBuf::from(&old_mmap.roots[idx].path))
                    .collect();
                let offline_excludes: Vec<String> = offline
                    .iter()
                    .map(|&(idx, _)| old_mmap.roots[idx].path.clone())
                    .collect();
                let mut fresh_iter = scan_roots_with_excludes_logged(
                    &online_roots,
                    &offline_excludes,
                    Duration::from_secs(5),
                    |files, dirs, rate, secs| {
                        format!(
                            "[zenfindd] scanning: {files} files, {dirs} dirs ({rate} entries/sec, {secs:.1}s)"
                        )
                    },
                )?
                .into_iter();
                let offline_set: std::collections::HashSet<usize> =
                    offline.iter().map(|&(idx, _)| idx).collect();
                let mut merged = Vec::with_capacity(old_mmap.roots.len());
                for idx in 0..old_mmap.roots.len() {
                    if offline_set.contains(&idx) {
                        if let Some(preserved) = old_mmap.extract_scanned_root(idx) {
                            merged.push(preserved);
                        }
                    } else if let Some(fresh) = fresh_iter.next() {
                        merged.push(fresh);
                    }
                }
                drop(old_mmap);
                merged
            } else {
                drop(old_mmap);
                scan_roots_logged(roots, Duration::from_secs(5), |files, dirs, rate, secs| {
                    format!(
                        "[zenfindd] scanning: {files} files, {dirs} dirs ({rate} entries/sec, {secs:.1}s)"
                    )
                })?
            }
        } else {
            scan_roots_logged(roots, Duration::from_secs(5), |files, dirs, rate, secs| {
                format!(
                    "[zenfindd] scanning: {files} files, {dirs} dirs ({rate} entries/sec, {secs:.1}s)"
                )
            })?
        }
    } else {
        scan_roots_logged(roots, Duration::from_secs(5), |files, dirs, rate, secs| {
            format!(
                "[zenfindd] scanning: {files} files, {dirs} dirs ({rate} entries/sec, {secs:.1}s)"
            )
        })?
    };
    let scan_ms = t0.elapsed().as_millis();
    let t1 = Instant::now();
    let mmap = build_and_write_index(scanned, index_path)?;
    let build_ms = t1.elapsed().as_millis();
    eprintln!(
        "[zenfindd] index ready: {} entries ({} dirs) in {} ms scan + {} ms trigram build ({})",
        mmap.entry_count(),
        mmap.header.dir_count,
        scan_ms,
        build_ms,
        zenfind_core::format_bytes(mmap.file_size_bytes()),
    );
    Ok(mmap)
}

struct IndexingGuard(Arc<AtomicBool>);
impl Drop for IndexingGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn root_paths(index: &MmapIndex) -> Vec<PathBuf> {
    index.roots.iter().map(|r| PathBuf::from(&r.path)).collect()
}

fn stat_dev_id(p: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(p).ok().map(|m| m.dev())
}

fn is_dir_completely_empty(p: &Path) -> bool {
    fs::read_dir(p).is_ok_and(|mut rd| rd.next().is_none())
}

/// Partition indexed roots into `(online_indices, offline_indices_with_reason)`, running inside
/// the background rebuild worker so a stalled network/USB mount can NEVER stall `accept()`.
/// Uses `/proc/self/mountinfo` + empty-mountpoint checks rather than stored `r.dev_id` so Btrfs
/// `st_dev` minor renumbering across reboots never false-triggers on plain folder roots.
fn partition_roots_mount_state(base: &MmapIndex) -> (Vec<usize>, Vec<(usize, String)>) {
    let live_mounts: std::collections::HashSet<String> =
        zenfind_core::scanner::discover_local_mounts()
            .into_iter()
            .filter_map(|m| m.path.to_str().map(str::to_owned))
            .collect();
    let entries = base.entries();
    let total_entries = base.entry_count();
    let mut online = Vec::with_capacity(base.roots.len());
    let mut offline = Vec::new();
    for (idx, r) in base.roots.iter().enumerate() {
        let p = Path::new(&r.path);
        let Some(cur_dev) = stat_dev_id(p) else {
            offline.push((
                idx,
                format!("indexed drive {} is currently offline", r.path),
            ));
            continue;
        };
        if r.path == "/" || live_mounts.contains(&r.path) {
            online.push(idx);
            continue;
        }
        let rid = r.entry_id as usize;
        let had_children = rid + 1 < total_entries
            && rid < entries.len()
            && entries[rid + 1].depth > entries[rid].depth;
        if had_children
            && let Some(parent) = p.parent()
            && stat_dev_id(parent) == Some(cur_dev)
            && is_dir_completely_empty(p)
        {
            offline.push((
                idx,
                format!(
                    "mountpoint {} appears unmounted (empty stub sharing parent filesystem device)",
                    r.path
                ),
            ));
            continue;
        }
        online.push(idx);
    }
    (online, offline)
}

#[derive(Clone)]
struct RebuildTracking {
    started: Instant,
    last_rebuild_ms: Arc<std::sync::atomic::AtomicU64>,
    last_failed_ms: Arc<std::sync::atomic::AtomicU64>,
    dirty_heap: Arc<AtomicBool>,
    pages_hot: Arc<AtomicBool>,
    last_mmap_sec: Arc<std::sync::atomic::AtomicU64>,
    last_mount_note: Arc<Mutex<String>>,
    offline_roots: Arc<Mutex<Vec<String>>>,
}

impl RebuildTracking {
    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis().max(1) as u64
    }

    fn log_mount_note_once(&self, msg: &str) {
        if let Ok(mut guard) = self.last_mount_note.lock()
            && guard.as_str() != msg
        {
            *guard = msg.to_owned();
            if !msg.is_empty() {
                eprintln!("{msg}");
            }
        }
    }
}

/// Rescan `target_roots` in a short-lived child process while queries keep running on the current index.
/// The caller must already own the `indexing` flag.
#[allow(clippy::too_many_arguments)]
fn spawn_journaled_rebuild(
    live: Arc<LiveIndex>,
    watcher: Arc<std::sync::RwLock<LiveWatcher>>,
    indexing: Arc<AtomicBool>,
    track: RebuildTracking,
    target_roots: Vec<PathBuf>,
    idx_path: Arc<PathBuf>,
    explicit_reindex: bool,
    reconcile_reason: bool,
) {
    let indexing_fallback = Arc::clone(&indexing);
    let live_fallback = Arc::clone(&live);
    let watcher_fallback = Arc::clone(&watcher);
    let track_fallback = track.clone();
    if thread::Builder::new()
        .name("zenfind-rebuild".into())
        .spawn(move || {
            let _guard = IndexingGuard(indexing);
            if !explicit_reindex {
                let base_snap = live.snapshot_base();
                let (online, offline) = partition_roots_mount_state(&base_snap);
                if let Ok(mut off_guard) = track.offline_roots.lock() {
                    *off_guard = offline
                        .iter()
                        .map(|&(idx, _)| base_snap.roots[idx].path.clone())
                        .collect();
                }
                if online.is_empty() && !offline.is_empty() {
                    let reasons: Vec<&str> = offline.iter().map(|(_, s)| s.as_str()).collect();
                    track.log_mount_note_once(&format!(
                        "[zenfindd] skipping background rescan: {}",
                        reasons.join("; ")
                    ));
                    track
                        .last_failed_ms
                        .store(track.now_ms(), Ordering::Release);
                    if let Ok(w) = watcher.read() {
                        w.request_reconcile();
                    }
                    return;
                }
                if !offline.is_empty() {
                    let reasons: Vec<&str> = offline.iter().map(|(_, s)| s.as_str()).collect();
                    track.log_mount_note_once(&format!(
                        "[zenfindd] rescanning online drives while preserving offline root(s): {}",
                        reasons.join("; ")
                    ));
                } else {
                    track.log_mount_note_once("");
                }
            } else {
                if let Ok(mut off_guard) = track.offline_roots.lock() {
                    off_guard.clear();
                }
                track.log_mount_note_once("");
            }
            if reconcile_reason {
                eprintln!("[zenfindd] catching up on changes the live watcher may have missed");
            }
            live.begin_rebuild();
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                build_index_out_of_process(&target_roots, &idx_path, !explicit_reindex)
            }));
            match res {
                Ok(Ok(new_mmap)) => {
                    let new_roots = root_paths(&new_mmap);
                    let mut before = root_paths(&live.snapshot_base());
                    let mut after = new_roots.clone();
                    before.sort();
                    after.sort();
                    live.finish_rebuild(new_mmap);
                    track
                        .last_rebuild_ms
                        .store(track.now_ms(), Ordering::Release);
                    track.last_failed_ms.store(0, Ordering::Release);
                    track.dirty_heap.store(true, Ordering::Relaxed);
                    track.pages_hot.store(true, Ordering::Relaxed);
                    track
                        .last_mmap_sec
                        .store(track.started.elapsed().as_secs(), Ordering::Relaxed);
                    if before == after {
                        if let Ok(w) = watcher.read() {
                            w.rearm();
                        }
                    } else {
                        // Swap watcher under write lock, then join/drop the OLD watcher OUTSIDE the lock
                        // so we can NEVER deadlock with `Request::Status` or watcher callbacks!
                        let new_watcher = LiveWatcher::start(new_roots, Arc::clone(&live), true);
                        let old_watcher = watcher
                            .write()
                            .ok()
                            .map(|mut wg| std::mem::replace(&mut *wg, new_watcher));
                        drop(old_watcher);
                    }
                }
                failed => {
                    match failed {
                        Ok(Err(e)) => eprintln!("[zenfindd] background rebuild failed: {e}"),
                        _ => eprintln!("[zenfindd] background rebuild panicked — aborted safely"),
                    }
                    live.abort_rebuild();
                    track
                        .last_failed_ms
                        .store(track.now_ms(), Ordering::Release);
                    // The missed changes are still missing: keep the catch-up pending.
                    if let Ok(w) = watcher.read() {
                        w.request_reconcile();
                    }
                }
            }
        })
        .is_err()
    {
        eprintln!("[zenfindd] could not spawn rebuild thread");
        live_fallback.abort_rebuild();
        track_fallback
            .last_failed_ms
            .store(track_fallback.now_ms(), Ordering::Release);
        indexing_fallback.store(false, Ordering::Release);
        if let Ok(w) = watcher_fallback.read() {
            w.request_reconcile();
        }
    }
}

/// Minimum time between automatic rescans (30 min) so busy workloads don't churn kernel slab cache.
const RESCAN_MIN_GAP: Duration = Duration::from_secs(1_800);
/// Same, when `COMPACT_DIRTY_URGENT` is exceeded.
const RESCAN_URGENT_GAP: Duration = Duration::from_secs(600);
/// Periodic catch-up interval when live watching hit its folder cap (partial coverage).
const PARTIAL_PERIODIC_RESCAN: Duration = Duration::from_secs(6 * 3_600);
/// Live changes that trigger a background compaction, and the urgent ceiling that bypasses `RESCAN_MIN_GAP`.
const COMPACT_DIRTY: usize = 60_000;
const COMPACT_DIRTY_URGENT: usize = 250_000;
/// Arming watches on cold or slow disks can take long: after this wait, do one early rescan so
/// offline changes show up, and leave the authoritative one for when arming is done.
const ARM_PATIENCE: Duration = Duration::from_secs(120);
/// With more folders than this in the way, a search is simply left to the real tool.
const MAX_NAMED_FOLDERS: usize = 2_000;

fn roots_match(requested: &[PathBuf], indexed: &[PathBuf]) -> bool {
    let mut a: Vec<PathBuf> = requested
        .iter()
        .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
        .collect();
    let mut b: Vec<PathBuf> = indexed
        .iter()
        .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
        .collect();
    a.sort();
    a.dedup();
    b.sort();
    b.dedup();
    a == b
}

fn main() -> io::Result<()> {
    #[cfg(target_env = "gnu")]
    unsafe {
        // Cap glibc malloc arenas so bursty queries return freed memory cleanly via `malloc_trim`.
        libc::mallopt(libc::M_ARENA_MAX, 2);
    }
    let cfg = parse_args();

    // Short-lived out-of-process builder mode: writes index atomically and exits so the OS
    // reclaims 100% of temporary scan/build memory.
    if cfg.build_worker {
        if cfg.background {
            lower_background_priority();
        }
        let threads = std::env::var("ZENFIND_BUILD_THREADS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .map(|n| n.clamp(1, 16))
            .unwrap_or(if cfg.background { 6 } else { 16 });
        zenfind_core::configure_thread_pool(threads);
        let _ = build_index_with_logging(&cfg.roots, &cfg.index_path, cfg.background)?;
        return Ok(());
    }
    // Daemon only: the build worker keeps the default SIGTERM action, so it dies with its parent.
    install_signal_handlers();

    // Keep the long-lived daemon ultra-lean: small lazy Rayon pool only for heavy parallel queries.
    zenfind_core::configure_thread_pool(4);

    let dir_mode = 0o700;
    // Serialize daemon startup so two instances never race on scanning or socket creation.
    let _startup_lock = match acquire_startup_lock(&cfg.socket_path, dir_mode) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            eprintln!(
                "[zenfindd] already running on {}",
                cfg.socket_path.display()
            );
            return Ok(());
        }
        Err(e) => return Err(e),
    };

    if cfg.socket_path.exists() {
        if UnixStream::connect(&cfg.socket_path).is_ok() {
            eprintln!(
                "[zenfindd] already running on {}",
                cfg.socket_path.display()
            );
            return Ok(());
        }
        // Only remove stale path if it is actually a Unix socket (never unlink an arbitrary file!).
        if fs::symlink_metadata(&cfg.socket_path)
            .map(|m| m.file_type().is_socket())
            .unwrap_or(false)
        {
            let _ = fs::remove_file(&cfg.socket_path);
        } else {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "refusing to unlink non-socket path: {}",
                    cfg.socket_path.display()
                ),
            ));
        }
    }

    let (initial_mmap, rebuilt_on_startup) = if !cfg.force_reindex && cfg.index_path.exists() {
        match MmapIndex::open(&cfg.index_path) {
            Ok(m) => {
                if !cfg.roots.is_empty() && !roots_match(&cfg.roots, &root_paths(&m)) {
                    eprintln!(
                        "[zenfindd] requested --root differs from existing index; rebuilding..."
                    );
                    (
                        build_index_out_of_process(&cfg.roots, &cfg.index_path, false)?,
                        true,
                    )
                } else {
                    eprintln!(
                        "[zenfindd] loaded existing index {} ({} entries, {})",
                        cfg.index_path.display(),
                        m.entry_count(),
                        zenfind_core::format_bytes(m.file_size_bytes())
                    );
                    (m, false)
                }
            }
            Err(e) => {
                eprintln!("[zenfindd] existing index invalid ({e}); rebuilding...");
                (
                    build_index_out_of_process(&cfg.roots, &cfg.index_path, false)?,
                    true,
                )
            }
        }
    } else {
        (
            build_index_out_of_process(&cfg.roots, &cfg.index_path, false)?,
            true,
        )
    };

    let watch_roots = root_paths(&initial_mmap);
    let live = Arc::new(LiveIndex::new(initial_mmap));
    let watcher = Arc::new(std::sync::RwLock::new(LiveWatcher::start(
        watch_roots,
        Arc::clone(&live),
        rebuilt_on_startup,
    )));
    let winfo = watcher.read().unwrap().info();
    eprintln!(
        "[zenfindd] watcher started: {}, SIMD: {}",
        winfo.mode,
        detect_simd_tier().name()
    );

    // Bind socket with restrictive 0600 umask so there is zero permission-race window before `chmod`.
    let prev_umask = unsafe { libc::umask(0o177) };
    let listener_res = UnixListener::bind(&cfg.socket_path);
    unsafe {
        libc::umask(prev_umask);
    }
    let listener = listener_res?;
    let _ = fs::set_permissions(&cfg.socket_path, fs::Permissions::from_mode(0o600));
    listener.set_nonblocking(true)?;

    let started = Instant::now();
    let track = RebuildTracking {
        started,
        last_rebuild_ms: Arc::new(std::sync::atomic::AtomicU64::new(if rebuilt_on_startup {
            1
        } else {
            0
        })),
        last_failed_ms: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        dirty_heap: Arc::new(AtomicBool::new(true)),
        pages_hot: Arc::new(AtomicBool::new(true)),
        last_mmap_sec: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        last_mount_note: Arc::new(Mutex::new(String::new())),
        offline_roots: Arc::new(Mutex::new(Vec::new())),
    };
    let ctx = Arc::new(ServerCtx {
        my_uid: unsafe { libc::geteuid() },
        system_mode: cfg.system_mode,
        live: Arc::clone(&live),
        watcher: Arc::clone(&watcher),
        shutdown: Arc::new(AtomicBool::new(false)),
        indexing: Arc::new(AtomicBool::new(false)),
        track: track.clone(),
        default_roots: Arc::new(cfg.roots),
        index_path: Arc::new(cfg.index_path),
        started,
        active_ipc: AtomicUsize::new(0),
        burst_workers: AtomicUsize::new(0),
        active_content: AtomicUsize::new(0),
    });

    // Lean 2-thread core IPC pool + up to 6 on-demand burst threads (idle daemon = 4 threads total!).
    let (conn_tx, conn_rx) = std::sync::mpsc::sync_channel::<UnixStream>(128);
    let conn_rx = Arc::new(Mutex::new(conn_rx));
    for wi in 0..2 {
        let rx = Arc::clone(&conn_rx);
        let c = Arc::clone(&ctx);
        let _ = thread::Builder::new()
            .name(format!("zenfind-ipc-{wi}"))
            .spawn(move || {
                loop {
                    let Ok(stream) = rx.lock().unwrap().recv() else {
                        break;
                    };
                    c.serve_counted(stream);
                }
            });
    }

    eprintln!("[zenfindd] listening on {}", cfg.socket_path.display());

    let mut last_compact_check = Instant::now();
    let mut last_page_trim = Instant::now();
    let mut last_offline_probe = Instant::now();
    let probe_in_flight = Arc::new(AtomicBool::new(false));
    let mut early_rescan_done = false;
    let mut was_armed = false;

    while !ctx.shutdown.load(Ordering::Relaxed) && !SIGNAL_SHUTDOWN.load(Ordering::Relaxed) {
        let mut pfd = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let prc = unsafe { libc::poll(&mut pfd, 1, 1_000) };
        if prc > 0 {
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let inflight = ctx.active_ipc.fetch_add(1, Ordering::Relaxed);
                        if inflight >= 2 && ctx.burst_workers.load(Ordering::Relaxed) < 6 {
                            let c = Arc::clone(&ctx);
                            c.burst_workers.fetch_add(1, Ordering::Relaxed);
                            let mut stream_opt = Some(stream);
                            let burst_res =
                                thread::Builder::new().name("zenfind-burst".into()).spawn({
                                    let s_in = stream_opt.take().unwrap();
                                    move || {
                                        struct BurstGuard(Arc<ServerCtx>);
                                        impl Drop for BurstGuard {
                                            fn drop(&mut self) {
                                                self.0
                                                    .burst_workers
                                                    .fetch_sub(1, Ordering::Relaxed);
                                            }
                                        }
                                        let _bg = BurstGuard(Arc::clone(&c));
                                        c.serve_counted(s_in);
                                    }
                                });
                            if burst_res.is_err() {
                                ctx.burst_workers.fetch_sub(1, Ordering::Relaxed);
                                ctx.active_ipc.fetch_sub(1, Ordering::Relaxed);
                            }
                        } else if let Err(err) = conn_tx.try_send(stream) {
                            ctx.active_ipc.fetch_sub(1, Ordering::Relaxed);
                            let mut rejected = match err {
                                std::sync::mpsc::TrySendError::Full(s)
                                | std::sync::mpsc::TrySendError::Disconnected(s) => s,
                            };
                            let _ = rejected.set_write_timeout(Some(Duration::from_millis(200)));
                            let _ = write_frame(
                                &mut rejected,
                                &Response::Error("daemon busy; retry momentarily".into()),
                            );
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        eprintln!("[zenfindd] accept error: {e}");
                        thread::sleep(Duration::from_millis(50));
                        break;
                    }
                }
            }
        }

        // Catch-up rescan whenever the watcher may have missed changes: while the daemon was stopped,
        // before watches were armed, after a kernel queue overflow, or periodically under partial coverage.
        let (needs_reconcile, armed, cap_hit) = watcher
            .read()
            .map(|w| w.status_flags())
            .unwrap_or((false, true, false));
        let now_indexing = ctx.indexing.load(Ordering::Relaxed);
        let now_sec = ctx.started.elapsed().as_secs();
        let now_ms = ctx.track.now_ms();
        if !was_armed && armed {
            ctx.track.dirty_heap.store(true, Ordering::Relaxed);
            ctx.track.pages_hot.store(true, Ordering::Relaxed);
            ctx.track.last_mmap_sec.store(now_sec, Ordering::Relaxed);
        }
        was_armed = armed;

        // If a previous rescan preserved an offline drive, probe gently every 5s on a background
        // thread so returning drives catch up automatically without ever running `stat` on `accept()`.
        if !now_indexing
            && last_offline_probe.elapsed() >= Duration::from_secs(5)
            && !probe_in_flight.load(Ordering::Relaxed)
        {
            last_offline_probe = Instant::now();
            let offline_snapshot: Vec<String> = ctx
                .track
                .offline_roots
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            if !offline_snapshot.is_empty() && !probe_in_flight.swap(true, Ordering::AcqRel) {
                let live_p = Arc::clone(&live);
                let watcher_p = Arc::clone(&watcher);
                let track_p = ctx.track.clone();
                let flag_p = Arc::clone(&probe_in_flight);
                if thread::Builder::new()
                    .name("zenfind-probe".into())
                    .spawn(move || {
                        let base_snap = live_p.snapshot_base();
                        let (_, cur_offline) = partition_roots_mount_state(&base_snap);
                        let cur_offline_paths: Vec<String> = cur_offline
                            .iter()
                            .map(|&(idx, _)| base_snap.roots[idx].path.clone())
                            .collect();
                        if offline_snapshot
                            .iter()
                            .any(|p| !cur_offline_paths.contains(p))
                        {
                            eprintln!(
                                "[zenfindd] offline drive returned; scheduling catch-up rescan"
                            );
                            track_p.last_rebuild_ms.store(0, Ordering::Release);
                            track_p.last_failed_ms.store(0, Ordering::Release);
                            if let Ok(w) = watcher_p.read() {
                                w.request_reconcile();
                            }
                        }
                        flag_p.store(false, Ordering::Release);
                    })
                    .is_err()
                {
                    probe_in_flight.store(false, Ordering::Release);
                }
            }
        }

        let idle_sec = now_sec.saturating_sub(ctx.track.last_mmap_sec.load(Ordering::Relaxed));
        // Return freed glibc arenas after 5s of query idle, and release clean mmap PTEs after 10s
        // — OR every 30s under continuous load whenever resident RSS exceeds 96 MiB!
        #[cfg(target_env = "gnu")]
        if ctx.track.dirty_heap.load(Ordering::Relaxed) && !now_indexing && idle_sec >= 5 {
            ctx.track.dirty_heap.store(false, Ordering::Relaxed);
            unsafe {
                libc::malloc_trim(0);
            }
        }
        let high_rss_periodic =
            last_page_trim.elapsed() >= Duration::from_secs(30) && current_rss_kib() > 96 * 1024;
        if ctx.track.pages_hot.load(Ordering::Relaxed)
            && armed
            && !now_indexing
            && (idle_sec >= 10 || high_rss_periodic)
        {
            ctx.track.pages_hot.store(false, Ordering::Relaxed);
            last_page_trim = Instant::now();
            live.snapshot_base().release_pages();
            #[cfg(target_env = "gnu")]
            if high_rss_periodic {
                unsafe {
                    libc::malloc_trim(0);
                }
            }
        }
        let last_ok_ms = ctx.track.last_rebuild_ms.load(Ordering::Acquire);
        let last_fail_ms = ctx.track.last_failed_ms.load(Ordering::Acquire);
        let retry_backoff_ok = last_fail_ms == 0 || now_ms.saturating_sub(last_fail_ms) >= 15_000;
        let since_last_ok =
            (last_ok_ms > 0).then(|| Duration::from_millis(now_ms.saturating_sub(last_ok_ms)));
        let gap_ok = since_last_ok.is_none_or(|d| d >= RESCAN_MIN_GAP) && retry_backoff_ok;
        let periodic_candidate = cap_hit
            && armed
            && since_last_ok
                .map(|d| d >= PARTIAL_PERIODIC_RESCAN)
                .unwrap_or_else(|| ctx.started.elapsed() >= PARTIAL_PERIODIC_RESCAN);
        let (needs_reconcile, _, _) =
            watcher
                .read()
                .map(|w| w.status_flags())
                .unwrap_or((needs_reconcile, armed, cap_hit));
        let reconcile_due = (needs_reconcile || periodic_candidate)
            && gap_ok
            && (armed || (!early_rescan_done && ctx.started.elapsed() >= ARM_PATIENCE));

        // Background journaled compaction when live delta accumulates heavily.
        let mut compact_due = false;
        if last_compact_check.elapsed() >= Duration::from_secs(60) {
            last_compact_check = Instant::now();
            let dirty = live.delta_dirty_count();
            compact_due = retry_backoff_ok
                && dirty >= COMPACT_DIRTY
                && (gap_ok
                    || dirty >= COMPACT_DIRTY_URGENT
                        && since_last_ok.is_none_or(|d| d >= RESCAN_URGENT_GAP));
        }

        if (reconcile_due || compact_due) && !ctx.indexing.swap(true, Ordering::AcqRel) {
            if let Ok(w) = watcher.read() {
                if w.is_armed() {
                    w.clear_reconcile();
                } else {
                    early_rescan_done = true;
                }
            }
            // Always rescan the currently active indexed roots (mount health is verified off-thread in `spawn_journaled_rebuild`!).
            let mut target_roots = root_paths(&live.snapshot_base());
            if target_roots.is_empty() {
                target_roots = (*ctx.default_roots).clone();
            }
            spawn_journaled_rebuild(
                Arc::clone(&live),
                Arc::clone(&watcher),
                Arc::clone(&ctx.indexing),
                ctx.track.clone(),
                target_roots,
                Arc::clone(&ctx.index_path),
                false,
                reconcile_due,
            );
        }
    }

    let _ = fs::remove_file(&cfg.socket_path);
    eprintln!("[zenfindd] stopped cleanly");
    Ok(())
}

struct ServerCtx {
    my_uid: u32,
    system_mode: bool,
    live: Arc<LiveIndex>,
    watcher: Arc<std::sync::RwLock<LiveWatcher>>,
    shutdown: Arc<AtomicBool>,
    indexing: Arc<AtomicBool>,
    track: RebuildTracking,
    default_roots: Arc<Vec<PathBuf>>,
    index_path: Arc<PathBuf>,
    started: Instant,
    active_ipc: AtomicUsize,
    burst_workers: AtomicUsize,
    active_content: AtomicUsize,
}

impl ServerCtx {
    fn serve_counted(&self, stream: UnixStream) {
        struct IpcGuard<'a>(&'a AtomicUsize);
        impl Drop for IpcGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::Relaxed);
            }
        }
        let _guard = IpcGuard(&self.active_ipc);
        let touched =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle_client(stream, self)))
                .unwrap_or(false);
        if touched {
            self.track.dirty_heap.store(true, Ordering::Relaxed);
            self.track.pages_hot.store(true, Ordering::Relaxed);
            self.track
                .last_mmap_sec
                .store(self.started.elapsed().as_secs(), Ordering::Relaxed);
        }
    }
}

fn handle_client(mut stream: UnixStream, ctx: &ServerCtx) -> bool {
    let ServerCtx {
        my_uid,
        system_mode,
        live,
        watcher,
        shutdown,
        indexing,
        track,
        default_roots,
        index_path,
        active_content,
        ..
    } = ctx;
    let (my_uid, system_mode) = (*my_uid, *system_mode);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    let caller_uid = match peer_uid(&stream) {
        Ok(uid) => uid,
        Err(_) => {
            let _ = write_frame(&mut stream, &Response::Error("permission denied".into()));
            return false;
        }
    };
    if !system_mode && caller_uid != my_uid && caller_uid != 0 {
        let _ = write_frame(&mut stream, &Response::Error("permission denied".into()));
        return false;
    }
    if system_mode && caller_uid != 0 {
        let _ = write_frame(
            &mut stream,
            &Response::Error("system daemon requires root".into()),
        );
        return false;
    }

    // Total 2s request read deadline (not reset per byte) prevents slowloris stalls.
    let Ok(req) = read_frame_limited_with_timeout::<Request>(
        &mut stream,
        MAX_REQUEST_BYTES,
        Duration::from_secs(2),
    ) else {
        return false;
    };

    let (resp, touched_mmap) = match req {
        Request::Query {
            query,
            modes,
            sort,
            limit,
            offset,
            include_hidden,
            skip_ignored,
        } => {
            let parsed = ParsedQuery::parse_with_modes(&query, modes);
            if let Some(err) = parsed.error {
                (Response::Error(err), false)
            } else {
                let opts = SearchOptions {
                    sort,
                    limit: limit.min(100_000),
                    offset,
                    include_hidden,
                    skip_ignored,
                };
                (
                    Response::Query(execute_live_search(live, &parsed, &opts)),
                    true,
                )
            }
        }
        Request::Paths {
            query,
            modes,
            sort,
            limit,
            offset,
            include_hidden,
            skip_ignored,
            require_watched,
        } => {
            let mut dir_trailing_slash = false;
            let mut target_dirs: Vec<String> = Vec::new();
            let mut skip_dirs: Vec<String> = Vec::new();
            if let Some(guard) = require_watched {
                dir_trailing_slash = guard.dir_trailing_slash;
                target_dirs = guard.target_dirs;
                skip_dirs = guard.skip_dirs;
                if !guard.dirs.is_empty() {
                    let max_depth = guard.max_depth;
                    let exempt = Exempt {
                        filtered: guard.filtered.into_iter().collect(),
                        collapse_ignored: guard.collapse_ignored,
                    };
                    let in_the_way: Option<Vec<_>> = watcher.read().ok().and_then(|w| {
                        let vouch =
                            |d: &String| w.vouch_for_depth(Path::new(d), live, &exempt, max_depth);
                        guard.dirs.iter().map(vouch).collect()
                    });
                    let refusal = match in_the_way
                        .map(|v| v.into_iter().flatten().collect::<Vec<_>>())
                    {
                        Some(v) if v.is_empty() => None,
                        Some(v) if v.len() <= MAX_NAMED_FOLDERS => {
                            let named: Vec<String> = v
                                .iter()
                                .map(|u| format!("{}{}", if u.closed { '!' } else { '?' }, u.path))
                                .collect();
                            Some(format!("{UNVOUCHED_PREFIX}{}", named.join("\0")))
                        }
                        _ => Some("unwatched_target".into()),
                    };
                    if let Some(why) = refusal {
                        let _ = write_frame(&mut stream, &Response::Error(why));
                        return false;
                    }
                }
            }
            let mut parsed = ParsedQuery::parse_with_modes(&query, modes);
            if let Some(err) = parsed.error {
                let _ = write_frame(&mut stream, &Response::Error(err));
                return false;
            }
            if !target_dirs.is_empty() || !skip_dirs.is_empty() {
                parsed.apply_watched_scopes(&target_dirs, &skip_dirs);
            }
            let opts = SearchOptions {
                sort,
                limit,
                offset,
                include_hidden,
                skip_ignored,
            };
            let _ =
                write_live_paths_streaming(&mut stream, live, &parsed, &opts, dir_trailing_slash);
            return true;
        }
        Request::ContentSearch {
            query,
            modes,
            pattern,
            case_sensitive,
            max_files,
            max_hits,
            max_hits_per_file,
            include_hidden,
            skip_ignored,
        } => {
            let mut acquired = false;
            let mut cur = active_content.load(Ordering::Acquire);
            while cur < 2 {
                match active_content.compare_exchange_weak(
                    cur,
                    cur + 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        acquired = true;
                        break;
                    }
                    Err(actual) => cur = actual,
                }
            }
            if !acquired {
                (
                    Response::Error("content search busy; retry momentarily".into()),
                    false,
                )
            } else {
                struct ContentGuard<'a>(&'a AtomicUsize);
                impl Drop for ContentGuard<'_> {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::Release);
                    }
                }
                let _cg = ContentGuard(active_content);
                let parsed = ParsedQuery::parse_with_modes(&query, modes);
                if let Some(err) = parsed.error {
                    (Response::Error(err), false)
                } else {
                    let per_file = max_hits_per_file.unwrap_or(5).clamp(1, 100_000);
                    let (base, delta) = live.snapshot_state();
                    let r = match search_indexed_contents(
                        &base,
                        Some(&delta),
                        &parsed,
                        &pattern,
                        case_sensitive,
                        include_hidden,
                        skip_ignored,
                        max_files,
                        per_file,
                        max_hits,
                    ) {
                        Ok(res) => Response::Content(res),
                        Err(e) => Response::Error(e.to_string()),
                    };
                    (r, true)
                }
            }
        }
        Request::Tree {
            root_dir,
            max_depth,
            include_hidden,
            skip_ignored,
            dirs_only,
            show_sizes,
            max_entries,
        } => {
            let t0 = Instant::now();
            let r = match render_live_tree(
                live,
                &root_dir,
                max_depth.min(64),
                include_hidden,
                skip_ignored,
                dirs_only,
                show_sizes,
                max_entries.clamp(1, 100_000),
            ) {
                Ok((output, dirs, files, truncated)) => Response::Tree {
                    output,
                    dirs,
                    files,
                    truncated,
                    elapsed_us: t0.elapsed().as_micros() as u64,
                },
                Err(e) => Response::Error(e),
            };
            (r, true)
        }
        Request::Stats {
            root_dir,
            include_hidden,
            skip_ignored,
            top_n,
        } => {
            let r = match compute_live_dir_stats(
                live,
                &root_dir,
                include_hidden,
                skip_ignored,
                top_n,
            ) {
                Ok(st) => Response::Stats(st),
                Err(e) => Response::Error(e),
            };
            (r, true)
        }
        Request::Status => {
            // Read watcher info BEFORE the index state and never hold both: a reindex swaps the watcher
            // while its thread may be waiting for the index write lock.
            let winfo = watcher.read().unwrap().info();
            let (base, delta) = live.snapshot_state();
            (
                Response::Status(DaemonStatus {
                    pid: std::process::id(),
                    index_path: base.path.to_string_lossy().to_string(),
                    index_bytes: base.file_size_bytes(),
                    entry_count: base.entry_count() as u64,
                    dir_count: base.header.dir_count as u64,
                    live_delta_entries: (delta.alive_count + delta.deleted_approx_count()) as usize,
                    live_events_total: delta.live_events_total,
                    built_unix_sec: base.header.built_unix_sec,
                    simd_tier: detect_simd_tier().name().to_string(),
                    watcher: winfo,
                    roots: base.roots.clone(),
                    indexing_in_progress: indexing.load(Ordering::Acquire),
                    rss_kib: current_rss_kib(),
                }),
                false,
            )
        }
        Request::Reindex { roots } => {
            let r = if indexing.swap(true, Ordering::AcqRel) {
                Response::Ack("reindex already in progress".into())
            } else {
                // when `roots` is empty and `--root` was not pinned at daemon start,
                // pass `Vec::new()` so `scan_roots` freshly discovers newly mounted local drives!
                let target_roots: Vec<PathBuf> = if !roots.is_empty() {
                    roots.into_iter().map(PathBuf::from).collect()
                } else {
                    default_roots.as_ref().clone()
                };
                // Clear before the scan starts, so anything missed while it runs stays flagged.
                if let Ok(w) = watcher.read()
                    && w.is_armed()
                {
                    w.clear_reconcile();
                }
                spawn_journaled_rebuild(
                    Arc::clone(live),
                    Arc::clone(watcher),
                    Arc::clone(indexing),
                    track.clone(),
                    target_roots,
                    Arc::clone(index_path),
                    true,
                    false,
                );
                Response::Ack("reindex started".into())
            };
            (r, false)
        }
        Request::Shutdown => {
            shutdown.store(true, Ordering::Relaxed);
            (Response::Ack("shutting down".into()), false)
        }
    };

    let _ = write_frame(&mut stream, &resp);
    touched_mmap
}
