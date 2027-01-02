//! `zenfindd` — Instant whole-disk indexing & live-watching daemon for ZenFind.

mod lease;
mod stats_cache;
mod worker_proc;

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use crate::lease::{
    COMPACT_DIRTY, NOOP_RECONCILE_GAP, RESCAN_URGENT_GAP, compact_min_gap, compact_threshold,
    compact_urgent, consume_restart_lease_with, current_boot_id, decide_zero_query_upkeep,
    effective_reconcile_due, evaluate_periodic_upkeep, index_contains_any_configured_exclude,
    is_btrfs_gen_unchanged, is_compact_due, now_unix_ms, plan_non_explicit_crawl,
    read_excludes_fingerprint, remove_restart_lease_files, rescan_min_gap, sweep_stale_temp_files,
    write_excludes_fingerprint, write_restart_lease_at,
};
use crate::stats_cache::{StatsCache, StatsQuestion};
use crate::worker_proc::{
    build_index_out_of_process, compute_background_build_threads, detect_crawled_any,
    read_linux_loadavg_1m, spawn_alias_warmup,
};
use zenfind_core::index::{
    DeltaSnapshot, LiveIndex, MmapIndex, build_index_selective_with_delta_and_manifest,
};
use zenfind_core::paths::{
    SYSTEM_INDEX_PATH, SYSTEM_SOCKET_PATH, canonicalize, ensure_dir_mode, save_watch_limit_spec,
    user_index_path, user_socket_path,
};
use zenfind_core::protocol::{
    DaemonStatus, IpcListener, IpcStream, MAX_REQUEST_BYTES, Request, Response, UNVOUCHED_PREFIX,
    WatchedGuard, bind_ipc, connect_ipc, current_anon_rss_kib, current_rss_kib, is_ipc_endpoint,
    peer_disconnected, peer_uid, poll_readable, raw_sock, read_frame_limited_with_timeout,
    roots_cover_all_local_mounts, write_frame, write_frame_with_cap, write_live_listing,
};
use zenfind_core::query::{ParsedQuery, QueryModes};
use zenfind_core::scanner::{
    discover_local_mounts, is_excluded_path, partition_roots_mount_state, stat_dev,
};
use zenfind_core::search::{Encoding, SearchOptions, execute_live_search, render_live_tree};
use zenfind_core::simd::detect_simd_tier;
use zenfind_core::watcher::{
    Exempt, LiveWatcher, SyncFence, VouchError, WatcherInfo, parse_watch_limit_spec,
};
use zenfind_core::zengrep::search_indexed_contents_cancellable;

pub(crate) static SIGNAL_SHUTDOWN: AtomicBool = AtomicBool::new(false);
static WAKE_FD: AtomicI32 = AtomicI32::new(-1);

fn wake_daemon() {
    zenfind_core::signal_wake_fd(WAKE_FD.load(Ordering::Relaxed));
}

/// A client that has connected but not sent anything yet. Holding it takes no thread.
struct Waiting {
    stream: IpcStream,
    since: Instant,
}

/// What [`poll_daemon_fds`] found.
#[derive(Default)]
struct Polled {
    new_client: bool,
    woken: bool,
    /// One per waiting client: it has sent something or hung up. Empty when nothing happened.
    ready: Vec<bool>,
}

fn poll_daemon_fds(
    listener: &IpcListener,
    wake_fd: i32,
    waiting: &[Waiting],
    timeout: Duration,
) -> Polled {
    // `poll` ignores negative descriptors, so a missing `wake_fd` needs no special case.
    let socks: Vec<_> = [raw_sock(listener), zenfind_core::wake_fd_sock(wake_fd)]
        .into_iter()
        .chain(waiting.iter().map(|w| raw_sock(&w.stream)))
        .collect();
    // Round up, or the last fraction of a millisecond is spent spinning.
    let timeout_ms = timeout.as_micros().div_ceil(1_000).min(i32::MAX as u128) as i32;
    let Ok(Some(mut ready)) = poll_readable(&socks, timeout_ms) else {
        return Polled::default();
    };
    let (new_client, woken) = (ready[0], ready[1]);
    if woken {
        zenfind_core::drain_wake_fd(wake_fd);
    }
    ready.drain(..2);
    Polled {
        new_client,
        woken,
        ready,
    }
}

#[cfg(unix)]
extern "C" fn on_term_signal(_sig: libc::c_int) {
    #[cfg(any(target_os = "solaris", target_os = "illumos"))]
    use libc::___errno as errno_location;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "hurd",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "solaris",
        target_os = "illumos",
    )))]
    use libc::__errno as errno_location;
    #[cfg(any(target_os = "linux", target_os = "hurd"))]
    use libc::__errno_location as errno_location;
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
    ))]
    use libc::__error as errno_location;
    let saved_errno = unsafe { *errno_location() };
    SIGNAL_SHUTDOWN.store(true, Ordering::Relaxed);
    wake_daemon();
    unsafe {
        *errno_location() = saved_errno;
    }
}

#[cfg(windows)]
unsafe extern "system" fn on_console_stop(_event: u32) -> i32 {
    SIGNAL_SHUTDOWN.store(true, Ordering::Relaxed);
    wake_daemon();
    1
}

#[cfg(windows)]
fn install_signal_handlers() {
    zenfind_core::win::on_console_stop(on_console_stop);
}

#[cfg(unix)]
fn install_signal_handlers() {
    unsafe {
        let handler = on_term_signal as *const () as libc::sighandler_t;
        libc::signal(libc::SIGTERM, handler);
        libc::signal(libc::SIGINT, handler);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

struct WakeFdGuard(i32);
impl Drop for WakeFdGuard {
    fn drop(&mut self) {
        WAKE_FD.store(-1, Ordering::Release);
        zenfind_core::close_wake_fd(self.0);
    }
}

struct WakeFlagGuard(Arc<AtomicBool>);
impl Drop for WakeFlagGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
        wake_daemon();
    }
}

struct CounterGuard<'a>(&'a AtomicUsize, bool);
impl Drop for CounterGuard<'_> {
    fn drop(&mut self) {
        let prev = self.0.fetch_sub(1, Ordering::AcqRel);
        if self.1 && prev == 1 {
            wake_daemon();
        }
    }
}

struct TempFileGuard(PathBuf);
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

static WORKER_TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

struct DaemonConfig {
    system_mode: bool,
    custom_socket: bool,
    build_worker: bool,
    background: bool,
    in_memory_compact: bool,
    zero_queries: bool,
    threads_override: Option<usize>,
    socket_path: PathBuf,
    index_path: PathBuf,
    delta_file: Option<PathBuf>,
    preserved_out: Option<PathBuf>,
    roots: Vec<PathBuf>,
    scan_roots: Vec<PathBuf>,
    excludes: Vec<PathBuf>,
    force_reindex: bool,
}

fn parse_args() -> DaemonConfig {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (
        mut system_mode,
        mut build_worker,
        mut background,
        mut in_memory_compact,
        mut zero_queries,
        mut force_reindex,
    ) = (false, false, false, false, false, false);
    let mut threads_override: Option<usize> = None;
    let (mut socket_path, mut index_path, mut delta_file, mut preserved_out) =
        (None, None, None, None);
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut scan_roots: Vec<PathBuf> = Vec::new();
    let mut excludes: Vec<PathBuf> = Vec::new();
    let next_val = |i: &mut usize, flag: &str| -> &str {
        *i += 1;
        args.get(*i).map(String::as_str).unwrap_or_else(|| {
            eprintln!("zenfindd: {flag} requires a value");
            std::process::exit(2);
        })
    };
    let next_path = |i: &mut usize, flag: &str| -> PathBuf { PathBuf::from(next_val(i, flag)) };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--system" => system_mode = true,
            "--build-worker" => build_worker = true,
            "--background" => background = true,
            "--in-memory-compact" => in_memory_compact = true,
            "--zero-queries" => zero_queries = true,
            "--reindex" => force_reindex = true,
            "--threads" => {
                let raw = next_val(&mut i, "--threads");
                threads_override = Some(raw.parse::<usize>().unwrap_or_else(|_| {
                    eprintln!("zenfindd: invalid --threads value: {raw}");
                    std::process::exit(2);
                }));
            }
            "--socket" => socket_path = Some(next_path(&mut i, "--socket")),
            "--index" => index_path = Some(next_path(&mut i, "--index")),
            "--delta-file" => delta_file = Some(next_path(&mut i, "--delta-file")),
            "--preserved-out" => preserved_out = Some(next_path(&mut i, "--preserved-out")),
            "--root" => roots.push(next_path(&mut i, "--root")),
            "--scan-root" => scan_roots.push(next_path(&mut i, "--scan-root")),
            "--exclude" => excludes.push(next_path(&mut i, "--exclude")),
            "-h" | "--help" => {
                eprintln!(
                    "zenfindd — ZenFind indexing & live-watching daemon\n\n\
                     Options:\n\
                       --system               Run in root-only system service mode (/run/zenfind/zenfind.sock)\n\
                       --socket <PATH>        Custom Unix socket path\n\
                       --index <PATH>         Custom .zfn index path\n\
                       --root <DIR>           Root directory to index (repeatable; default: all local drives)\n\
                       --exclude <DIR>        Directory prefix to exclude from scans & watches (repeatable)\n\
                       --threads <N>          Override scan/build worker thread count\n\
                       --reindex              Rebuild index immediately on startup\n\n\
                     Environment:\n\
                       ZENFIND_EXCLUDE        Excluded prefixes (`:`-separated on Unix, `;` on Windows;\n\
                                              also reads ~/.config/zenfind/ignore)\n\
                       ZENFIND_MAX_WATCHES    Folders to watch live without --system (auto/max/count; default: up to\n\
                                              75% of fs.inotify.max_user_watches, capped at 6,000,000 in auto)"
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

    if system_mode && cfg!(windows) {
        eprintln!("zenfindd: --system is not available on Windows");
        std::process::exit(2);
    }
    let custom_socket = socket_path.is_some()
        || (!system_mode && std::env::var_os("ZENFIND_SOCKET").is_some_and(|v| !v.is_empty()));
    let resolve_default = |opt: Option<PathBuf>, sys: &str, user: fn() -> PathBuf| {
        opt.unwrap_or_else(|| {
            if system_mode {
                PathBuf::from(sys)
            } else {
                user()
            }
        })
    };

    DaemonConfig {
        system_mode,
        custom_socket,
        build_worker,
        background,
        in_memory_compact,
        zero_queries,
        threads_override,
        socket_path: resolve_default(socket_path, SYSTEM_SOCKET_PATH, user_socket_path),
        index_path: resolve_default(index_path, SYSTEM_INDEX_PATH, user_index_path),
        delta_file,
        preserved_out,
        roots,
        scan_roots,
        excludes,
        force_reindex,
    }
}

fn acquire_startup_lock(socket_path: &Path, dir_mode: u32) -> io::Result<File> {
    if let Some(parent) = socket_path.parent() {
        ensure_dir_mode(parent, dir_mode)?;
    }
    let lock_path = socket_path.with_extension("lock");
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(&lock_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600));
    }
    if file.try_lock().is_err() {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "another zenfindd instance is starting or running",
        ));
    }
    Ok(file)
}

#[inline]
fn trim_heap() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::malloc_trim(0);
    }
}

pub(crate) fn spawn_named(
    name: impl Into<String>,
    stack_kib: usize,
    f: impl FnOnce() + Send + 'static,
) -> bool {
    thread::Builder::new()
        .name(name.into())
        .stack_size(stack_kib * 1024)
        .spawn(f)
        .is_ok()
}

/// Lower CPU (`SCHED_IDLE` + `nice(19)`) and I/O (`IOPRIO_CLASS_IDLE`) priority of the calling
/// thread/worker so active compiler builds (`rustc`, `clang`, `ld`) and desktop workloads get 100% priority.
pub(crate) fn lower_background_priority() {
    zenfind_core::lower_background_thread_priority();
}

fn root_paths(index: &MmapIndex) -> Vec<PathBuf> {
    index.roots.iter().map(|r| PathBuf::from(&r.path)).collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TouchKind {
    None,
    Light,
    Heavy,
}

#[derive(Clone)]
struct RebuildTracking(Arc<RebuildTrackingInner>);

struct RebuildTrackingInner {
    started: Instant,
    use_saved_watch_limit: bool,
    last_rebuild_ms: AtomicU64,
    /// Last rebuild that read the disk; in-memory compactions leave it alone.
    last_crawl_ms: AtomicU64,
    /// Last catch-up that found nothing to crawl.
    last_noop_ms: AtomicU64,
    last_failed_ms: AtomicU64,
    consecutive_failures: AtomicUsize,
    dirty_heap: AtomicBool,
    pages_hot: AtomicBool,
    last_mmap_sec: AtomicU64,
    last_heavy_sec: AtomicU64,
    last_mount_note: Mutex<String>,
    offline_roots: Mutex<Vec<String>>,
    pending_followup: AtomicBool,
    queries_since_rebuild: AtomicU64,
    total_queries: AtomicU64,
    mount_returned: AtomicBool,
    storm_hibernating: AtomicBool,
    excludes_fp: AtomicU64,
}

impl std::ops::Deref for RebuildTracking {
    type Target = RebuildTrackingInner;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl RebuildTracking {
    fn new(
        started: Instant,
        use_saved_watch_limit: bool,
        seeded_ok: bool,
        startup_followup: bool,
        init_excludes_fp: u64,
    ) -> Self {
        Self(Arc::new(RebuildTrackingInner {
            started,
            use_saved_watch_limit,
            last_rebuild_ms: AtomicU64::new(u64::from(seeded_ok)),
            last_crawl_ms: AtomicU64::new(u64::from(seeded_ok)),
            last_noop_ms: AtomicU64::new(0),
            last_failed_ms: AtomicU64::new(0),
            consecutive_failures: AtomicUsize::new(0),
            dirty_heap: AtomicBool::new(true),
            pages_hot: AtomicBool::new(true),
            last_mmap_sec: AtomicU64::new(0),
            last_heavy_sec: AtomicU64::new(0),
            last_mount_note: Mutex::new(String::new()),
            offline_roots: Mutex::new(Vec::new()),
            pending_followup: AtomicBool::new(startup_followup),
            queries_since_rebuild: AtomicU64::new(0),
            total_queries: AtomicU64::new(0),
            mount_returned: AtomicBool::new(false),
            storm_hibernating: AtomicBool::new(false),
            excludes_fp: AtomicU64::new(init_excludes_fp),
        }))
    }
    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis().max(1) as u64
    }

    fn record_failure(&self) {
        self.consecutive_failures.fetch_add(1, Ordering::AcqRel);
        self.last_failed_ms.store(self.now_ms(), Ordering::Release);
    }

    fn reset_failures(&self) {
        self.consecutive_failures.store(0, Ordering::Release);
        self.last_failed_ms.store(0, Ordering::Release);
    }

    /// Exponential retry backoff: `15s -> 30s -> 60s -> ... -> 1800s` max.
    fn retry_backoff_ms(&self) -> u64 {
        let n = self.consecutive_failures.load(Ordering::Acquire);
        if n == 0 {
            0
        } else {
            15_000u64
                .saturating_mul(1u64 << n.saturating_sub(1).min(7))
                .min(1_800_000)
        }
    }

    fn mark_hot(&self) {
        let now = self.started.elapsed().as_secs();
        self.dirty_heap.store(true, Ordering::Release);
        self.pages_hot.store(true, Ordering::Release);
        self.last_mmap_sec.store(now, Ordering::Release);
        self.last_heavy_sec.store(now, Ordering::Release);
    }

    fn mark_light(&self) {
        self.last_mmap_sec
            .store(self.started.elapsed().as_secs(), Ordering::Release);
    }

    fn set_offline(&self, roots: Vec<String>) {
        if let Ok(mut g) = self.offline_roots.lock() {
            *g = roots;
        }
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

const ARM_PATIENCE: Duration = Duration::from_secs(240);
const MAX_NAMED_FOLDERS: usize = 2_000;
/// IPC threads that always run; more in-flight clients than this means others may be waiting.
const IPC_WORKERS: usize = 2;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a write may wait without the client taking a single byte. A reader that keeps draining
/// restarts it, so an answer has no total limit. A frozen one is dropped after one or two waits.
const WRITE_STALL_LIMIT: Duration = Duration::from_secs(30);
/// Silent clients held at once; past this the one that has been silent longest is dropped.
const MAX_WAITING: usize = 512;
const BUSY_REQUEST_TIMEOUT: Duration = Duration::from_millis(400);

fn roots_match(requested: &[PathBuf], indexed: &[PathBuf]) -> bool {
    let norm = |xs: &[PathBuf]| {
        let mut v: Vec<PathBuf> = xs
            .iter()
            .map(|p| canonicalize(p).unwrap_or_else(|_| p.clone()))
            .collect();
        v.sort();
        v.dedup();
        v
    };
    norm(requested) == norm(indexed)
}

fn main() -> io::Result<()> {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 2);
    }
    #[cfg(unix)]
    unsafe {
        let mut rl = std::mem::zeroed::<libc::rlimit>();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut rl) == 0 {
            let target = libc::rlim_t::from(8_192u16).min(rl.rlim_max);
            if rl.rlim_cur < target {
                rl.rlim_cur = target;
                let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &raw const rl);
            }
        }
    }
    let cfg = parse_args();
    zenfind_core::scanner::set_cli_excludes(&cfg.excludes);
    let low_ram = zenfind_core::is_low_ram_host();

    if cfg.build_worker {
        // In user mode (`!cfg.system_mode`), drop any inherited/file capabilities (such as
        // `cap_dac_read_search` set on `zenfindd` for `fanotify`) before scanning disk so a
        // user-mode index never crawls `/root` or another local user's private `0700` home!
        #[cfg(target_os = "linux")]
        if !cfg.system_mode && unsafe { libc::geteuid() } != 0 {
            #[repr(C)]
            struct CapHeader {
                version: u32,
                pid: i32,
            }
            #[repr(C)]
            #[derive(Clone, Copy)]
            struct CapData {
                effective: u32,
                permitted: u32,
                inheritable: u32,
            }
            let hdr = CapHeader {
                version: 0x2008_0522, // _LINUX_CAPABILITY_VERSION_3
                pid: 0,
            };
            let zero = [CapData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            }; 2];
            unsafe {
                let _ = libc::syscall(libc::SYS_capset, &raw const hdr, zero.as_ptr());
            }
        }
        if cfg.background {
            lower_background_priority();
        }
        let num_cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        let default_threads = if cfg.background {
            compute_background_build_threads(
                low_ram,
                num_cpus,
                read_linux_loadavg_1m(),
                cfg.zero_queries,
                false,
            )
        } else {
            zenfind_core::worker_threads()
        };
        let env_threads = std::env::var("ZENFIND_BUILD_THREADS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok());
        let threads = cfg
            .threads_override
            .or(env_threads)
            .map_or(default_threads, |n| n.clamp(1, 32));
        zenfind_core::scanner::set_build_threads_override(threads);
        zenfind_core::configure_thread_pool(threads);
        let delta_snap = match cfg.delta_file.as_deref() {
            Some(p) => Some(DeltaSnapshot::read_from_file(p)?),
            None => None,
        };
        let scan_only: Option<&[PathBuf]> = if cfg.in_memory_compact {
            Some(&[][..])
        } else if !cfg.scan_roots.is_empty() {
            Some(cfg.scan_roots.as_slice())
        } else {
            None
        };
        build_index_selective_with_delta_and_manifest(
            &cfg.roots,
            Some(&cfg.index_path),
            scan_only,
            delta_snap.as_ref(),
            cfg.preserved_out.as_deref(),
            true,
        )?;
        return Ok(());
    }

    install_signal_handlers();
    let main_threads = cfg
        .threads_override
        .map_or_else(zenfind_core::query_worker_threads, |n| n.clamp(1, 32));
    zenfind_core::configure_thread_pool(main_threads);

    let already_running = || {
        eprintln!(
            "[zenfindd] already running on {}",
            cfg.socket_path.display()
        );
        Ok(())
    };
    let _startup_lock = match acquire_startup_lock(&cfg.socket_path, 0o700) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => return already_running(),
        Err(e) => return Err(e),
    };

    if cfg.socket_path.exists() {
        match connect_ipc(&cfg.socket_path) {
            Ok(_) => return already_running(),
            // Somebody is listening, only too busy to answer.
            Err(e) if cfg!(unix) && e.kind() == io::ErrorKind::TimedOut => {
                return already_running();
            }
            Err(_) => {}
        }
        if is_ipc_endpoint(&cfg.socket_path) {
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

    let swept = sweep_stale_temp_files(&cfg.index_path);
    if swept > 0 {
        eprintln!("[zenfindd] swept {swept} stale temp file(s)");
    }

    let init_excludes_fp = zenfind_core::scanner::active_excludes_fingerprint();
    let existing = (!cfg.force_reindex && cfg.index_path.exists())
        .then(|| match MmapIndex::open(&cfg.index_path) {
            Ok(m)
                if (cfg.roots.is_empty() || roots_match(&cfg.roots, &root_paths(&m)))
                    && read_excludes_fingerprint(&cfg.index_path).unwrap_or(0) == init_excludes_fp
                    && !index_contains_any_configured_exclude(&m) =>
            {
                write_excludes_fingerprint(&cfg.index_path, init_excludes_fp);
                eprintln!(
                    "[zenfindd] loaded existing index {} ({} entries, {}, embedded tables: {})",
                    cfg.index_path.display(),
                    m.entry_count(),
                    zenfind_core::format_bytes(m.file_size_bytes()),
                    if m.has_embedded_name_tables() {
                        "yes"
                    } else {
                        "no"
                    }
                );
                Some(m)
            }
            Ok(_) => {
                eprintln!(
                    "[zenfindd] requested --root/--exclude differs from existing index; rebuilding..."
                );
                None
            }
            Err(e) => {
                eprintln!("[zenfindd] existing index invalid ({e}); rebuilding...");
                None
            }
        })
        .flatten();
    let rebuilt_on_startup = existing.is_none();
    let initial_mmap = match existing {
        Some(m) => m,
        None => {
            // Keep any existing `index.zfn` in place until `--build-worker` atomically swaps in
            // the finished index so offline roots are preserved and aborted builds never wipe `index.zfn`.
            let built = match build_index_out_of_process(
                &cfg.roots,
                &cfg.excludes,
                None,
                &cfg.index_path,
                false,
                false,
                cfg.threads_override,
                None,
                None,
                None,
            ) {
                Ok(res) => res.mmap,
                Err(e)
                    if e.kind() == io::ErrorKind::Interrupted
                        && SIGNAL_SHUTDOWN.load(Ordering::Relaxed) =>
                {
                    eprintln!("[zenfindd] stopped cleanly during startup build");
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            write_excludes_fingerprint(&cfg.index_path, init_excludes_fp);
            built
        }
    };

    let wake_fd = zenfind_core::open_wake_fd();
    WAKE_FD.store(wake_fd, Ordering::Release);
    let _wake_guard = WakeFdGuard(wake_fd);

    let use_saved_watch_limit = !cfg.custom_socket && !cfg.system_mode;
    let watch_roots = root_paths(&initial_mmap);
    let init_compact_thresh = compact_threshold(initial_mmap.entry_count());
    let live = Arc::new(LiveIndex::new(initial_mmap));
    let restart_lease_roots = if rebuilt_on_startup || cfg.force_reindex {
        remove_restart_lease_files(&cfg.index_path);
        None
    } else {
        consume_restart_lease_with(
            &cfg.index_path,
            &live,
            current_boot_id(),
            now_unix_ms(),
            zenfind_core::scanner::is_slow_or_removable_mount,
            is_btrfs_gen_unchanged,
        )
    };
    live.set_compact_wake(wake_fd, init_compact_thresh);
    spawn_alias_warmup(live.snapshot_base());
    let initial_watcher = LiveWatcher::start_with_saved(
        watch_roots,
        Arc::clone(&live),
        rebuilt_on_startup,
        use_saved_watch_limit,
    );
    if let Some((ref dirty_fast, ref unverified_slow)) = restart_lease_roots {
        initial_watcher.scope_startup_reconcile(dirty_fast);
        for sr in unverified_slow {
            initial_watcher.mark_unverified_root(sr);
        }
    }
    let init_snap = live.snapshot_base();
    let init_whole_disk = init_snap
        .roots
        .iter()
        .any(|r| Path::new(&r.path).parent().is_none());
    let has_stale_transient_roots = cfg.roots.is_empty()
        && init_whole_disk
        && init_snap
            .roots
            .iter()
            .any(|r| zenfind_core::scanner::is_transient_mount_path(&r.path));
    let startup_excludes_raced =
        zenfind_core::scanner::active_excludes_fingerprint() != init_excludes_fp;
    if startup_excludes_raced || has_stale_transient_roots {
        initial_watcher.request_reconcile();
    }
    initial_watcher.set_daemon_wake_fd(wake_fd);
    let initial_mode = initial_watcher.info().mode;
    let watcher = Arc::new(RwLock::new(Some(initial_watcher)));
    eprintln!(
        "[zenfindd] watcher started: {}, SIMD: {}",
        initial_mode,
        detect_simd_tier().name()
    );

    let listener = bind_ipc(&cfg.socket_path)?;
    listener.set_nonblocking(true)?;

    let started = Instant::now();
    let seeded_ok =
        (rebuilt_on_startup || restart_lease_roots.is_some()) && !has_stale_transient_roots;
    let startup_followup = startup_excludes_raced
        || has_stale_transient_roots
        || restart_lease_roots
            .as_ref()
            .is_some_and(|(dirty_fast, _)| !dirty_fast.is_empty());
    let track = RebuildTracking::new(
        started,
        use_saved_watch_limit,
        seeded_ok,
        startup_followup,
        init_excludes_fp,
    );
    {
        let base_snap = live.snapshot_base();
        let whole_disk = base_snap
            .roots
            .iter()
            .any(|r| Path::new(&r.path).parent().is_none());
        let (_, init_off) = partition_roots_mount_state(&base_snap);
        let mut init_off_paths: Vec<String> = init_off
            .into_iter()
            .filter_map(|(idx, _)| {
                let p = &base_snap.roots[idx].path;
                (!cfg.roots.is_empty()
                    || !whole_disk
                    || !zenfind_core::scanner::is_transient_mount_path(p))
                .then(|| p.clone())
            })
            .collect();
        for r in &cfg.roots {
            if stat_dev(r).is_none() {
                let s = r.to_string_lossy().into_owned();
                if !init_off_paths.contains(&s) {
                    init_off_paths.push(s);
                }
            }
        }
        track.set_offline(init_off_paths);
    }
    let ctx = Arc::new(ServerCtx {
        #[cfg(unix)]
        my_uid: unsafe { libc::geteuid() },
        #[cfg(windows)]
        my_uid: 0,
        system_mode: cfg.system_mode,
        custom_socket: cfg.custom_socket,
        live: Arc::clone(&live),
        watcher: Arc::clone(&watcher),
        shutdown: AtomicBool::new(false),
        indexing: Arc::new(AtomicBool::new(false)),
        track,
        default_roots: cfg.roots,
        excludes: cfg.excludes,
        threads_override: cfg.threads_override,
        index_path: cfg.index_path,
        started,
        build_generation: AtomicU64::new(1),
        active_ipc: AtomicUsize::new(0),
        burst_workers: AtomicUsize::new(0),
        active_content: AtomicUsize::new(0),
        stats_cache: StatsCache::default(),
    });

    let (conn_tx, conn_rx) = crossbeam_channel::bounded::<IpcStream>(128);
    for wi in 0..IPC_WORKERS {
        let (rx, c) = (conn_rx.clone(), Arc::clone(&ctx));
        spawn_named(format!("zenfind-ipc-{wi}"), 512, move || {
            while let Ok(stream) = rx.recv() {
                c.serve_counted(stream);
            }
        });
    }

    eprintln!("[zenfindd] listening on {}", cfg.socket_path.display());

    let mut waiting: Vec<Waiting> = Vec::new();
    let mut last_compact_check = Instant::now();
    let mut last_page_trim = Instant::now();
    let mut last_offline_probe = Instant::now();
    let mut last_autoupdate_probe = Instant::now();
    let probe_in_flight = Arc::new(AtomicBool::new(false));
    let (mut early_rescan_done, mut was_armed, mut deep_idle_trimmed) = (false, false, false);

    let max_burst_workers: usize = if low_ram { 2 } else { 6 };
    let base_rss_cap_kib: u64 = if low_ram { 48 * 1024 } else { 96 * 1024 };
    let trim_periodic_dur = Duration::from_secs(if low_ram { 15 } else { 30 });
    let fast_cold_trim_secs: u64 = if low_ram {
        2
    } else if zenfind_core::system_ram_mib() >= 16 * 1024 {
        60
    } else {
        5
    };

    while !ctx.shutdown.load(Ordering::Acquire) && !SIGNAL_SHUTDOWN.load(Ordering::Relaxed) {
        let (needs_reconcile_pre, armed_pre, cap_hit_pre, _, is_blind_pre, has_unmounted_pre) =
            watcher
                .read()
                .ok()
                .and_then(|wg| {
                    wg.as_ref().map(|w| {
                        let (nr, ar, ch, sk, bl) = w.status_flags();
                        (nr, ar, ch, sk, bl, !w.unmounted_roots_snapshot().is_empty())
                    })
                })
                .unwrap_or((false, false, false, false, false, false));
        let offline_pre: Vec<String> = ctx
            .track
            .offline_roots
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let has_offline = !offline_pre.is_empty();
        let cur_compact_dirty = compact_threshold(live.snapshot_base().entry_count());
        let storm_quiet = ctx.track.storm_hibernating.load(Ordering::Acquire)
            && ctx.track.queries_since_rebuild.load(Ordering::Acquire) == 0
            && !ctx.track.mount_returned.load(Ordering::Acquire);
        let poll_timeout_ms = if wake_fd < 0 || !armed_pre || ctx.indexing.load(Ordering::Acquire) {
            1_000
        } else {
            let dirty = live.delta_dirty_count_excluding(&offline_pre);
            let mut timeout_ms: u64 = if storm_quiet {
                300_000
            } else if cap_hit_pre || dirty >= cur_compact_dirty / 2 {
                30_000
            } else if dirty > 0 {
                60_000
            } else {
                300_000
            };
            let now_sec_pre = ctx.started.elapsed().as_secs();
            let idle_sec_pre =
                now_sec_pre.saturating_sub(ctx.track.last_mmap_sec.load(Ordering::Relaxed));
            let heavy_idle_pre =
                now_sec_pre.saturating_sub(ctx.track.last_heavy_sec.load(Ordering::Relaxed));
            if has_offline {
                let rem = Duration::from_secs(5)
                    .saturating_sub(last_offline_probe.elapsed())
                    .as_millis() as u64;
                timeout_ms = timeout_ms.min(rem.max(250));
            }
            if ctx.track.dirty_heap.load(Ordering::Relaxed) {
                let rem = 5u64.saturating_sub(heavy_idle_pre) * 1_000;
                timeout_ms = timeout_ms.min(rem.max(1_000));
            }
            if ctx.track.pages_hot.load(Ordering::Relaxed) {
                let idle_rem = fast_cold_trim_secs.saturating_sub(heavy_idle_pre) * 1_000;
                let gate_rem = Duration::from_secs(5)
                    .saturating_sub(last_page_trim.elapsed())
                    .as_millis() as u64;
                let cold_due = idle_rem.max(gate_rem);
                let periodic_due = trim_periodic_dur
                    .saturating_sub(last_page_trim.elapsed())
                    .as_millis() as u64;
                timeout_ms = timeout_ms.min(cold_due.min(periodic_due).max(1_000));
            }
            if low_ram && !deep_idle_trimmed {
                let rem = 120u64.saturating_sub(idle_sec_pre) * 1_000;
                timeout_ms = timeout_ms.min(rem.max(1_000));
            }
            if needs_reconcile_pre && !storm_quiet {
                let now_ms_pre = ctx.track.now_ms();
                let last_fail_pre = ctx.track.last_failed_ms.load(Ordering::Acquire);
                let backoff_rem = if last_fail_pre == 0 {
                    0
                } else {
                    ctx.track
                        .retry_backoff_ms()
                        .saturating_sub(now_ms_pre.saturating_sub(last_fail_pre))
                };
                let pending_pre = ctx.track.pending_followup.load(Ordering::Acquire);
                let last_noop_pre = ctx.track.last_noop_ms.load(Ordering::Acquire);
                let noop_rem = if last_noop_pre == 0 || pending_pre {
                    0
                } else {
                    (NOOP_RECONCILE_GAP.as_millis() as u64)
                        .saturating_sub(now_ms_pre.saturating_sub(last_noop_pre))
                };
                let last_crawl_pre = ctx.track.last_crawl_ms.load(Ordering::Acquire);
                let crawl_gap_ms = if has_unmounted_pre || pending_pre {
                    0
                } else if is_blind_pre {
                    RESCAN_URGENT_GAP.as_millis() as u64
                } else {
                    rescan_min_gap().as_millis() as u64
                };
                let crawl_rem = if last_crawl_pre == 0 {
                    0
                } else {
                    crawl_gap_ms.saturating_sub(now_ms_pre.saturating_sub(last_crawl_pre))
                };
                timeout_ms = timeout_ms.min(backoff_rem.max(noop_rem).max(crawl_rem).max(1_000));
            }
            timeout_ms
        };

        let until = Instant::now() + Duration::from_millis(poll_timeout_ms);
        loop {
            waiting.retain(|w| w.since.elapsed() < REQUEST_TIMEOUT);
            let mut wait = until.saturating_duration_since(Instant::now());
            if let Some(oldest) = waiting.first() {
                wait = wait.min(REQUEST_TIMEOUT.saturating_sub(oldest.since.elapsed()));
            }
            let polled = poll_daemon_fds(&listener, wake_fd, &waiting, wait);
            if polled.ready.contains(&true) {
                let mut ready = polled.ready.iter();
                for w in waiting.extract_if(.., |_| ready.next().is_some_and(|&r| r)) {
                    ctx.dispatch(w.stream, &conn_tx, &conn_rx, max_burst_workers);
                }
            }
            if polled.new_client {
                accept_clients(&listener, &mut waiting);
            }
            // Finished requests and signals wake the loop, so the upkeep below still runs after each.
            if polled.woken || Instant::now() >= until {
                break;
            }
        }
        if ctx.shutdown.load(Ordering::Acquire) || SIGNAL_SHUTDOWN.load(Ordering::Relaxed) {
            break;
        }

        let (needs_reconcile, armed, cap_hit, _has_skipped, is_blind) = watcher
            .read()
            .ok()
            .and_then(|wg| wg.as_ref().map(LiveWatcher::status_flags))
            .unwrap_or((false, false, false, false, false));
        let now_indexing = ctx.indexing.load(Ordering::Relaxed);
        let now_sec = ctx.started.elapsed().as_secs();
        let now_ms = ctx.track.now_ms();
        if !was_armed && armed {
            ctx.track.mark_hot();
        }
        was_armed = armed;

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
                let c = Arc::clone(&ctx);
                let pg = WakeFlagGuard(Arc::clone(&probe_in_flight));
                spawn_named("zenfind-probe", 256, move || {
                    let _pg = pg;
                    let base_snap = c.live.snapshot_base();
                    let (_, cur_offline) = partition_roots_mount_state(&base_snap);
                    let cur_paths: Vec<&str> = cur_offline
                        .iter()
                        .map(|&(idx, _)| base_snap.roots[idx].path.as_str())
                        .collect();
                    let returned: Vec<PathBuf> = offline_snapshot
                        .iter()
                        .filter(|p| {
                            !cur_paths.contains(&p.as_str()) && stat_dev(Path::new(p)).is_some()
                        })
                        .map(PathBuf::from)
                        .collect();
                    if !returned.is_empty() {
                        eprintln!("[zenfindd] offline drive returned; scheduling catch-up rescan");
                        c.track.mount_returned.store(true, Ordering::Release);
                        c.track.storm_hibernating.store(false, Ordering::Release);
                        c.track.last_rebuild_ms.store(0, Ordering::Release);
                        c.track.last_crawl_ms.store(0, Ordering::Release);
                        c.track.last_noop_ms.store(0, Ordering::Release);
                        c.track.reset_failures();
                        if let Ok(wg) = c.watcher.read()
                            && let Some(w) = wg.as_ref()
                        {
                            w.set_pause_ignored_walks(false);
                            for rp in &returned {
                                w.mark_dirty_root(rp);
                            }
                            w.request_reconcile();
                        }
                    }
                });
            }
        }

        let no_inflight = ctx.active_ipc.load(Ordering::Relaxed) == 0;
        if !now_indexing
            && no_inflight
            && last_autoupdate_probe.elapsed() >= Duration::from_secs(600)
        {
            last_autoupdate_probe = Instant::now();
            zenfind_core::autoupdate::maybe_spawn_background_autoupdate_reaped();
        }
        let idle_sec = now_sec.saturating_sub(ctx.track.last_mmap_sec.load(Ordering::Relaxed));
        let heavy_idle_sec =
            now_sec.saturating_sub(ctx.track.last_heavy_sec.load(Ordering::Relaxed));
        let pages_hot = ctx.track.pages_hot.load(Ordering::Relaxed);
        if pages_hot || idle_sec < 120 {
            deep_idle_trimmed = false;
        }
        if ctx.track.dirty_heap.load(Ordering::Relaxed)
            && no_inflight
            && !now_indexing
            && heavy_idle_sec >= 5
        {
            ctx.track.dirty_heap.store(false, Ordering::Relaxed);
            trim_heap();
        }
        if pages_hot && armed && !now_indexing {
            let idle_trim_ready = no_inflight
                && heavy_idle_sec >= fast_cold_trim_secs
                && last_page_trim.elapsed() >= Duration::from_secs(5);
            // Whoever is waiting for an answer would have to read those pages right back.
            let high_rss_periodic = no_inflight
                && !idle_trim_ready
                && last_page_trim.elapsed() >= trim_periodic_dur
                && {
                    last_page_trim = Instant::now();
                    let watched_dirs = watcher
                        .read()
                        .ok()
                        .and_then(|wg| wg.as_ref().map(LiveWatcher::watched_dirs_count))
                        .unwrap_or(0);
                    let dynamic_kib =
                        ((watched_dirs as u64) * 48 + (live.delta_len() as u64) * 192) / 1024;
                    let soft_rss_cap_kib = base_rss_cap_kib + dynamic_kib;
                    current_anon_rss_kib() > soft_rss_cap_kib
                };
            if idle_trim_ready || high_rss_periodic {
                ctx.track.pages_hot.store(false, Ordering::Relaxed);
                last_page_trim = Instant::now();
                live.snapshot_base().release_cold_pages();
                if high_rss_periodic || low_ram {
                    trim_heap();
                }
            }
        }
        if low_ram && armed && no_inflight && !now_indexing && idle_sec >= 120 && !deep_idle_trimmed
        {
            deep_idle_trimmed = true;
            live.snapshot_base().release_pages();
            trim_heap();
        }
        let last_ok_ms = ctx.track.last_rebuild_ms.load(Ordering::Acquire);
        let last_crawl_ms = ctx.track.last_crawl_ms.load(Ordering::Acquire);
        let last_fail_ms = ctx.track.last_failed_ms.load(Ordering::Acquire);
        let backoff_ms = ctx.track.retry_backoff_ms();
        let retry_backoff_ok = last_fail_ms == 0
            || backoff_ms == 0
            || now_ms.saturating_sub(last_fail_ms) >= backoff_ms;
        let since_last_ok =
            (last_ok_ms > 0).then(|| Duration::from_millis(now_ms.saturating_sub(last_ok_ms)));
        let since_last_crawl = (last_crawl_ms > 0)
            .then(|| Duration::from_millis(now_ms.saturating_sub(last_crawl_ms)));
        let gap_ok = since_last_crawl.is_none_or(|d| d >= rescan_min_gap()) && retry_backoff_ok;
        let urgent_gap_ok =
            since_last_crawl.is_none_or(|d| d >= RESCAN_URGENT_GAP) && retry_backoff_ok;
        let offline_snapshot: Vec<String> = ctx
            .track
            .offline_roots
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let (any_root_expired, cap_periodic) = evaluate_periodic_upkeep(
            armed,
            gap_ok,
            retry_backoff_ok,
            cap_hit,
            ctx.track.consecutive_failures.load(Ordering::Acquire) > 0,
            zenfind_core::now_unix_sec(),
            now_ms,
            last_crawl_ms,
            &live,
            &offline_snapshot,
        );
        let periodic_candidate = cap_periodic || any_root_expired;
        let (needs_reconcile, is_blind_now, has_unmounted) = watcher
            .read()
            .ok()
            .and_then(|wg| {
                wg.as_ref().map(|w| {
                    let (nr, _, _, _, bl) = w.status_flags();
                    (nr, bl, !w.unmounted_roots_snapshot().is_empty())
                })
            })
            .unwrap_or((needs_reconcile, is_blind, false));
        let pending_followup = ctx.track.pending_followup.load(Ordering::Acquire);
        // Bypass the 30-min/10-min `since_last_ok` gap when a drive just emitted `IN_UNMOUNT` or
        // a fast-first pass queued a follow-up slow-root pass, while keeping `retry_backoff_ok`.
        let excludes_changed = zenfind_core::scanner::active_excludes_fingerprint()
            != ctx.track.excludes_fp.load(Ordering::Acquire);
        let reconcile_gap_ok = if has_unmounted || pending_followup || excludes_changed {
            retry_backoff_ok
        } else if is_blind_now {
            urgent_gap_ok
        } else {
            gap_ok
        };
        let last_noop_ms = ctx.track.last_noop_ms.load(Ordering::Acquire);
        let noop_gap_ok = excludes_changed
            || pending_followup
            || last_noop_ms == 0
            || Duration::from_millis(now_ms.saturating_sub(last_noop_ms)) >= NOOP_RECONCILE_GAP;
        let reconcile_ready = reconcile_gap_ok
            && noop_gap_ok
            && (armed || (!early_rescan_done && ctx.started.elapsed() >= ARM_PATIENCE));
        let watcher_reconcile_due = (needs_reconcile || excludes_changed) && reconcile_ready;

        let mut compact_due = false;
        let cur_dirty = live.delta_dirty_count_excluding(&offline_snapshot);
        if last_compact_check.elapsed() >= Duration::from_secs(60) || cur_dirty >= cur_compact_dirty
        {
            last_compact_check = Instant::now();
            let dirty = cur_dirty;
            let compact_threshold = cur_compact_dirty;
            let urgent_threshold = compact_urgent(compact_threshold);
            let idle_age_compact = no_inflight
                && idle_sec >= 30
                && dirty >= COMPACT_DIRTY
                && since_last_ok.map_or_else(
                    || ctx.started.elapsed() >= Duration::from_secs(7_200),
                    |d| d >= Duration::from_secs(7_200),
                );
            compact_due = is_compact_due(
                retry_backoff_ok,
                dirty,
                compact_threshold,
                urgent_threshold,
                live.has_lossy_paths(),
                is_blind_now,
                armed,
                since_last_ok,
                since_last_crawl,
                compact_min_gap(),
                rescan_min_gap(),
                idle_age_compact,
            );
        }

        let base_entries = live.snapshot_base().entry_count();
        let elapsed_since_last_ok = since_last_ok.unwrap_or_else(|| ctx.started.elapsed());
        let mut q_count = ctx.track.queries_since_rebuild.load(Ordering::SeqCst);
        let mut upkeep = decide_zero_query_upkeep(
            base_entries,
            q_count,
            ctx.track.mount_returned.load(Ordering::Acquire) || excludes_changed,
            cur_dirty,
            ctx.track.storm_hibernating.load(Ordering::SeqCst),
            has_unmounted,
            pending_followup,
            is_blind_now,
            periodic_candidate,
            compact_due,
            watcher_reconcile_due,
            elapsed_since_last_ok,
        );
        if q_count == 0
            && (upkeep.enter_storm_hibernation
                || upkeep.compact_due != compact_due
                || upkeep.reconcile_due != watcher_reconcile_due
                || upkeep.periodic_candidate != periodic_candidate)
        {
            q_count = ctx.track.queries_since_rebuild.load(Ordering::SeqCst);
            if q_count > 0 {
                upkeep = decide_zero_query_upkeep(
                    base_entries,
                    q_count,
                    ctx.track.mount_returned.load(Ordering::Acquire) || excludes_changed,
                    cur_dirty,
                    false,
                    has_unmounted,
                    pending_followup,
                    is_blind_now,
                    periodic_candidate,
                    compact_due,
                    watcher_reconcile_due,
                    elapsed_since_last_ok,
                );
            }
        }
        if upkeep.enter_storm_hibernation {
            ctx.track.storm_hibernating.store(true, Ordering::SeqCst);
            let dirty_roots = live.dirty_roots(&[]);
            if let Ok(wg) = watcher.read()
                && let Some(w) = wg.as_ref()
            {
                w.set_pause_ignored_walks(true);
                for dr in &dirty_roots {
                    w.mark_dirty_root(dr);
                }
                w.request_reconcile();
            }
            let q_after = ctx.track.queries_since_rebuild.load(Ordering::SeqCst);
            if q_after > 0 {
                ctx.track.storm_hibernating.store(false, Ordering::SeqCst);
                if let Ok(wg) = watcher.read()
                    && let Some(w) = wg.as_ref()
                {
                    w.set_pause_ignored_walks(false);
                }
                upkeep = decide_zero_query_upkeep(
                    base_entries,
                    q_after,
                    ctx.track.mount_returned.load(Ordering::Acquire) || excludes_changed,
                    cur_dirty,
                    false,
                    has_unmounted,
                    pending_followup,
                    is_blind_now,
                    periodic_candidate,
                    compact_due,
                    watcher_reconcile_due,
                    elapsed_since_last_ok,
                );
            }
        }
        let reconcile_due = effective_reconcile_due(upkeep, reconcile_ready);
        let compact_due = upkeep.compact_due;

        if (reconcile_due || compact_due) && !ctx.indexing.swap(true, Ordering::AcqRel) {
            ctx.track.pending_followup.store(false, Ordering::Release);
            ctx.track.mount_returned.store(false, Ordering::Release);
            let (w_armed, w_blind, dirty_subtrees) = watcher
                .read()
                .ok()
                .and_then(|wg| {
                    wg.as_ref()
                        .map(|w| (w.is_armed(), w.is_blind(), w.dirty_subtrees_snapshot()))
                })
                .unwrap_or((false, true, Vec::new()));
            if !w_armed {
                early_rescan_done = true;
            }
            let mut target_roots = root_paths(&live.snapshot_base());
            if target_roots.is_empty() {
                target_roots.clone_from(&ctx.default_roots);
            }
            ctx.spawn_journaled_rebuild(RebuildJob {
                target_roots,
                extra_excludes: Vec::new(),
                explicit_reindex: false,
                reconcile_reason: reconcile_due,
                compact_reason: compact_due,
                w_armed,
                w_blind,
                cap_hit_periodic_rescan: reconcile_due && cap_periodic && upkeep.periodic_candidate,
                force_single_thread: upkeep.force_single_thread,
                dirty_subtrees,
            });
        }
    }

    let _ = fs::remove_file(&cfg.socket_path);
    drop(conn_tx);
    drop(conn_rx);
    if !ctx.indexing.load(Ordering::Acquire)
        && let Some(boot_id) = current_boot_id()
        && let Ok(wg) = watcher.read()
        && let Some(w) = wg.as_ref()
    {
        let _ = write_restart_lease_at(&ctx.index_path, &live, w, boot_id, now_unix_ms());
    }
    if let Ok(mut wg) = watcher.write()
        && let Some(mut w) = wg.take()
    {
        w.stop();
    }
    live.set_compact_wake(-1, 0);
    drop(_wake_guard);
    eprintln!("[zenfindd] stopped cleanly");
    Ok(())
}

/// Take every pending connection. None gets a thread before it has sent something, so any number of
/// silent ones cannot hold up a real request.
fn accept_clients(listener: &IpcListener, waiting: &mut Vec<Waiting>) {
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                // Elsewhere it takes after the listener, which never blocks.
                #[cfg(not(target_os = "linux"))]
                if stream.set_nonblocking(false).is_err() {
                    continue;
                }
                if waiting.len() >= MAX_WAITING {
                    waiting.remove(0);
                }
                waiting.push(Waiting {
                    stream,
                    since: Instant::now(),
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => {
                eprintln!("[zenfindd] accept error: {e}");
                // Most likely out of descriptors, and silent clients are the ones to give theirs up.
                if !waiting.is_empty() {
                    waiting.drain(..waiting.len().div_ceil(2));
                    continue;
                }
                thread::sleep(Duration::from_millis(20));
                break;
            }
        }
    }
}

struct RebuildJob {
    target_roots: Vec<PathBuf>,
    extra_excludes: Vec<PathBuf>,
    explicit_reindex: bool,
    reconcile_reason: bool,
    compact_reason: bool,
    w_armed: bool,
    w_blind: bool,
    cap_hit_periodic_rescan: bool,
    force_single_thread: bool,
    dirty_subtrees: Vec<PathBuf>,
}

struct ServerCtx {
    my_uid: u32,
    system_mode: bool,
    custom_socket: bool,
    live: Arc<LiveIndex>,
    watcher: Arc<RwLock<Option<LiveWatcher>>>,
    shutdown: AtomicBool,
    indexing: Arc<AtomicBool>,
    track: RebuildTracking,
    default_roots: Vec<PathBuf>,
    excludes: Vec<PathBuf>,
    threads_override: Option<usize>,
    index_path: PathBuf,
    started: Instant,
    build_generation: AtomicU64,
    active_ipc: AtomicUsize,
    burst_workers: AtomicUsize,
    active_content: AtomicUsize,
    stats_cache: StatsCache,
}

impl ServerCtx {
    fn note_query(&self) {
        self.track.total_queries.fetch_add(1, Ordering::Relaxed);
        let prev = self
            .track
            .queries_since_rebuild
            .fetch_add(1, Ordering::SeqCst);
        if prev == 0 || self.track.storm_hibernating.swap(false, Ordering::SeqCst) {
            if let Ok(wg) = self.watcher.read()
                && let Some(w) = wg.as_ref()
            {
                w.set_pause_ignored_walks(false);
            }
            wake_daemon();
        }
    }

    fn ipc_busy(&self) -> bool {
        self.active_ipc.load(Ordering::Relaxed) > IPC_WORKERS
    }

    fn serve_counted(self: &Arc<Self>, stream: IpcStream) {
        let _guard = CounterGuard(&self.active_ipc, true);
        let touch =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle_client(stream, self)))
                .unwrap_or(TouchKind::None);
        match touch {
            TouchKind::Heavy => self.track.mark_hot(),
            TouchKind::Light => self.track.mark_light(),
            TouchKind::None => {}
        }
    }

    /// Give a client whose request has started to arrive to a worker thread.
    fn dispatch(
        self: &Arc<Self>,
        stream: IpcStream,
        conn_tx: &crossbeam_channel::Sender<IpcStream>,
        conn_rx: &crossbeam_channel::Receiver<IpcStream>,
        max_burst_workers: usize,
    ) {
        let inflight = self.active_ipc.fetch_add(1, Ordering::Relaxed);
        if inflight >= IPC_WORKERS && self.burst_workers.load(Ordering::Relaxed) < max_burst_workers
        {
            let (c, rx_burst) = (Arc::clone(self), conn_rx.clone());
            self.burst_workers.fetch_add(1, Ordering::Relaxed);
            if !spawn_named("zenfind-burst", 512, move || {
                let _bg = CounterGuard(&c.burst_workers, false);
                c.serve_counted(stream);
                while let Ok(q) = rx_burst.try_recv() {
                    c.serve_counted(q);
                }
            }) {
                self.burst_workers.fetch_sub(1, Ordering::Relaxed);
                self.active_ipc.fetch_sub(1, Ordering::Relaxed);
            }
        } else if let Err(err) = conn_tx.try_send(stream) {
            self.active_ipc.fetch_sub(1, Ordering::Relaxed);
            let mut rejected = err.into_inner();
            #[cfg(windows)]
            if zenfind_core::protocol::peer_credentials(&rejected).is_err() {
                return;
            }
            let _ = rejected.set_write_timeout(Some(Duration::from_millis(200)));
            let _ = write_frame(
                &mut rejected,
                &Response::Error("daemon busy; retry momentarily".into()),
            );
        }
    }

    fn abort_failed_rebuild(&self) {
        self.live.abort_rebuild();
        self.track.record_failure();
        eprintln!(
            "[zenfindd] keeping the current index; next attempt in at least {}s",
            self.track.retry_backoff_ms() / 1_000
        );
        if let Ok(wg) = self.watcher.read()
            && let Some(w) = wg.as_ref()
        {
            w.restore_reconcile();
        }
    }

    /// Rescan `job.target_roots` (or fold live delta in RAM for clean armed roots!) in a short-lived
    /// child process while queries keep running on the current index. Caller must own `indexing`.
    fn spawn_journaled_rebuild(self: &Arc<Self>, mut job: RebuildJob) {
        let c = Arc::clone(self);
        let guard = WakeFlagGuard(Arc::clone(&self.indexing));
        if !spawn_named("zenfind-rebuild", 256, move || {
            let _guard = guard;
            let offline_roots: Vec<PathBuf>;
            let scanned_roots: Vec<PathBuf>;
            let mut deferred_slow_roots: Vec<PathBuf> = Vec::new();
            let mut in_memory_compact = false;
            let mut use_delta_compaction = false;
            let mut lossy_crawl = false;
            // Capture active excludes fingerprint BEFORE planning/spawning the worker so edits
            // made while the worker runs are never falsely stamped as already applied!
            let pre_build_excludes_fp = zenfind_core::scanner::active_excludes_fingerprint();

            // Drain any pre-cut kernel/OS watcher queue OUTSIDE `c.watcher.read()` BEFORE arming
            // the rebuild journal or clearing `needs_reconcile`, so an `IN_Q_OVERFLOW` queued
            // *before* the disk scan starts is consumed now without blocking `Status` or `write()`!
            let pre_crawl_fence = c.watcher.read().ok().and_then(|wg| {
                wg.as_ref()
                    .filter(|w| w.is_armed())
                    .map(LiveWatcher::sync_fence)
            });
            if let Some(fence) = pre_crawl_fence {
                let drain_budget = if job.explicit_reindex {
                    Duration::from_millis(500)
                } else {
                    Duration::from_millis(50)
                };
                fence.drain_before_crawl(drain_budget);
            }
            // Arm rebuild journal AND snapshot `(base, delta)` atomically at the exact causal cut!
            let mut delta_snap_opt = Some(c.live.begin_rebuild_and_snapshot_with_base());
            let (w_armed_now, w_blind_now, dirty_now, unmounted_now) = c
                .watcher
                .read()
                .ok()
                .and_then(|wg| {
                    wg.as_ref().map(|w| {
                        (
                            w.is_armed(),
                            w.is_blind(),
                            w.dirty_subtrees_snapshot(),
                            w.take_unmounted_roots(),
                        )
                    })
                })
                .unwrap_or((job.w_armed, job.w_blind, Vec::new(), Vec::new()));
            let eff_armed = job.w_armed && w_armed_now;
            let eff_blind = job.w_blind || w_blind_now;
            let mut eff_dirty_subtrees = job.dirty_subtrees;
            for d in dirty_now {
                if !eff_dirty_subtrees.contains(&d) {
                    eff_dirty_subtrees.push(d);
                }
            }
            if !unmounted_now.is_empty() {
                let names: Vec<String> = unmounted_now
                    .iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect();
                eprintln!(
                    "[zenfindd] unmount detected on {}; triggering selective reconcile",
                    names.join(", ")
                );
            }

            if !job.explicit_reindex {
                let base_snap = c.live.snapshot_base();
                let base_root_paths = root_paths(&base_snap);

                let mut dropped_transient_roots = false;
                // Include any newly configured `--root` or newly mounted whole-FS local drive.
                if !c.default_roots.is_empty() {
                    for r in &c.default_roots {
                        let canon = canonicalize(r).unwrap_or_else(|_| r.clone());
                        if !job.target_roots.contains(&canon) && !job.target_roots.contains(r) {
                            job.target_roots.push(canon);
                        }
                    }
                } else if base_root_paths.iter().any(|p| p.parent().is_none()) {
                    let before_len = job.target_roots.len();
                    let kept: Vec<PathBuf> = job
                        .target_roots
                        .iter()
                        .filter(|r| {
                            let s = r.to_string_lossy();
                            !zenfind_core::scanner::is_transient_mount_path(&s)
                                && (s == "/" || !is_excluded_path(&s))
                        })
                        .cloned()
                        .collect();
                    if !kept.is_empty()
                        || discover_local_mounts().iter().any(|dm| {
                            let s = dm.path.to_string_lossy();
                            !is_excluded_path(&s)
                                && !zenfind_core::scanner::is_transient_mount_path(&s)
                        })
                    {
                        job.target_roots = kept;
                    }
                    dropped_transient_roots = job.target_roots.len() < before_len;
                    for dm in discover_local_mounts() {
                        if !is_excluded_path(&dm.path.to_string_lossy())
                            && !zenfind_core::scanner::is_transient_mount_path(
                                &dm.path.to_string_lossy(),
                            )
                            && !job.target_roots.contains(&dm.path)
                        {
                            job.target_roots.push(dm.path);
                        }
                    }
                }

                let whole_disk = base_root_paths.iter().any(|p| p.parent().is_none());
                let (online_idxs, offline) = partition_roots_mount_state(&base_snap);
                let keep_offline_idx = |idx: usize| {
                    !c.default_roots.is_empty()
                        || !whole_disk
                        || !zenfind_core::scanner::is_transient_mount_path(
                            &base_snap.roots[idx].path,
                        )
                };
                let mut off_vec: Vec<PathBuf> = offline
                    .iter()
                    .filter(|&&(idx, _)| keep_offline_idx(idx))
                    .map(|&(idx, _)| PathBuf::from(&base_snap.roots[idx].path))
                    .collect();
                for r in &c.default_roots {
                    if stat_dev(r).is_none() && !off_vec.contains(r) {
                        off_vec.push(r.clone());
                    }
                }
                offline_roots = off_vec;
                c.track.set_offline(
                    offline_roots
                        .iter()
                        .map(|p| p.to_string_lossy().to_string())
                        .collect(),
                );
                let reasons: Vec<&str> = offline
                    .iter()
                    .filter(|&&(idx, _)| keep_offline_idx(idx))
                    .map(|(_, s)| s.as_str())
                    .collect();
                let online_roots: Vec<PathBuf> = job
                    .target_roots
                    .iter()
                    .filter(|r| !offline_roots.contains(*r) && stat_dev(r).is_some())
                    .cloned()
                    .collect();

                if (online_idxs.is_empty() && !offline.is_empty())
                    || (online_roots.is_empty() && !offline_roots.is_empty())
                {
                    drop(delta_snap_opt);
                    c.live.abort_rebuild();
                    c.track.log_mount_note_once(&format!(
                        "[zenfindd] skipping background rescan: {}",
                        reasons.join("; ")
                    ));
                    c.track.record_failure();
                    if let Ok(wg) = c.watcher.read()
                        && let Some(w) = wg.as_ref()
                    {
                        w.request_reconcile();
                    }
                    return;
                }

                let note = if offline.is_empty() {
                    String::new()
                } else {
                    format!(
                        "[zenfindd] rescanning online drives while preserving offline root(s): {}",
                        reasons.join("; ")
                    )
                };
                c.track.log_mount_note_once(&note);

                let excludes_changed =
                    pre_build_excludes_fp != c.track.excludes_fp.load(Ordering::Acquire);
                let roots_changed = excludes_changed
                    || (!c.default_roots.is_empty()
                        && !roots_match(&c.default_roots, &base_root_paths));
                let full_crawl =
                    roots_changed || eff_blind || !eff_armed || job.cap_hit_periodic_rescan;

                let live_dirty_only = c.live.dirty_roots(&[]);
                let mut online_live_dirty = live_dirty_only.clone();
                online_live_dirty.retain(|r| online_roots.contains(r));
                let mut online_dirty = c.live.dirty_roots(&eff_dirty_subtrees);
                online_dirty.retain(|r| online_roots.contains(r));
                let has_lossy = c.live.has_lossy_paths();

                // When triggered solely by the 3-min `COMPACT_MIN_GAP` (`!job.reconcile_reason`),
                // never sneak in a disk crawl before `RESCAN_MIN_GAP = 1800s`: fold clean in-memory
                // deltas with zero crawl, or defer to the 30-min reconcile cooldown if lossy/blind!
                let mut btrfs_clean_roots_out: Vec<PathBuf> = Vec::new();
                if job.compact_reason && !job.reconcile_reason && unmounted_now.is_empty() {
                    if !roots_changed && !eff_blind && eff_armed && !has_lossy {
                        if online_live_dirty.is_empty() {
                            drop(delta_snap_opt);
                            c.live.abort_rebuild();
                            let now = c.track.now_ms();
                            c.track.last_noop_ms.store(now, Ordering::Release);
                            c.track.last_rebuild_ms.store(now, Ordering::Release);
                            c.track.reset_failures();
                            return;
                        }
                        in_memory_compact = true;
                        use_delta_compaction = true;
                        scanned_roots = Vec::new();
                    } else {
                        let last_c = c.track.last_crawl_ms.load(Ordering::Acquire);
                        let urgent = compact_urgent(compact_threshold(base_snap.entry_count()));
                        let crawl_gap = if c.live.delta_dirty_count() >= urgent {
                            RESCAN_URGENT_GAP
                        } else {
                            rescan_min_gap()
                        };
                        let crawl_gap_ready = last_c == 0
                            || Duration::from_millis(c.track.now_ms().saturating_sub(last_c))
                                >= crawl_gap;
                        if !crawl_gap_ready {
                            drop(delta_snap_opt);
                            c.live.abort_rebuild();
                            if let Ok(wg) = c.watcher.read()
                                && let Some(w) = wg.as_ref()
                                && (eff_blind || !eff_armed || has_lossy)
                            {
                                w.restore_reconcile();
                            }
                            return;
                        }
                        let plan = plan_non_explicit_crawl(
                            &base_snap.roots,
                            base_snap.header().built_unix_sec,
                            zenfind_core::now_unix_sec(),
                            roots_changed,
                            full_crawl,
                            &online_roots,
                            &eff_dirty_subtrees,
                            &live_dirty_only,
                            &online_dirty,
                            has_lossy,
                            job.compact_reason,
                            is_btrfs_gen_unchanged,
                            zenfind_core::scanner::is_slow_or_removable_mount,
                        );
                        lossy_crawl = plan.lossy_crawl;
                        deferred_slow_roots = plan.deferred_slow_roots;
                        btrfs_clean_roots_out = plan.btrfs_clean_roots;
                        if plan.must_crawl.is_empty() {
                            drop(delta_snap_opt);
                            c.live.abort_rebuild();
                            let now = c.track.now_ms();
                            c.track.last_noop_ms.store(now, Ordering::Release);
                            if job.compact_reason {
                                c.track.last_rebuild_ms.store(now, Ordering::Release);
                            }
                            c.track.reset_failures();
                            return;
                        }
                        use_delta_compaction =
                            !has_lossy && plan.must_crawl.len() < online_roots.len();
                        scanned_roots = plan.must_crawl;
                    }
                } else {
                    let plan = plan_non_explicit_crawl(
                        &base_snap.roots,
                        base_snap.header().built_unix_sec,
                        zenfind_core::now_unix_sec(),
                        roots_changed,
                        full_crawl,
                        &online_roots,
                        &eff_dirty_subtrees,
                        &live_dirty_only,
                        &online_dirty,
                        has_lossy,
                        job.compact_reason,
                        is_btrfs_gen_unchanged,
                        zenfind_core::scanner::is_slow_or_removable_mount,
                    );
                    lossy_crawl = plan.lossy_crawl;
                    deferred_slow_roots = plan.deferred_slow_roots;
                    btrfs_clean_roots_out = plan.btrfs_clean_roots;

                    if plan.must_crawl.is_empty() {
                        if ((job.compact_reason && !online_dirty.is_empty())
                            || dropped_transient_roots)
                            && !has_lossy
                        {
                            in_memory_compact = true;
                            use_delta_compaction = true;
                            scanned_roots = Vec::new();
                        } else {
                            drop(delta_snap_opt);
                            c.live.abort_rebuild();
                            if let Ok(wg) = c.watcher.read()
                                && let Some(w) = wg.as_ref()
                            {
                                w.clear_offline_roots(&offline_roots);
                                if full_crawl && offline_roots.is_empty() {
                                    w.clear_reconcile();
                                } else {
                                    let mut cov = online_roots.clone();
                                    cov.extend(offline_roots.iter().cloned());
                                    w.clear_reconcile_for_roots(&cov);
                                }
                                if w.info().needs_reconcile {
                                    w.restore_reconcile();
                                } else {
                                    w.rearm();
                                }
                            }
                            let now = c.track.now_ms();
                            c.track.last_noop_ms.store(now, Ordering::Release);
                            if job.compact_reason || !btrfs_clean_roots_out.is_empty() {
                                c.track.last_rebuild_ms.store(now, Ordering::Release);
                            }
                            if !btrfs_clean_roots_out.is_empty() {
                                c.track.last_crawl_ms.store(now, Ordering::Release);
                            }
                            c.track.reset_failures();
                            return;
                        }
                    } else {
                        use_delta_compaction =
                            !has_lossy && plan.must_crawl.len() < online_roots.len();
                        scanned_roots = plan.must_crawl;
                    }
                }

                if let Ok(wg) = c.watcher.read()
                    && let Some(w) = wg.as_ref()
                {
                    w.clear_offline_roots(&offline_roots);
                    if !deferred_slow_roots.is_empty() {
                        if w.is_blind() {
                            w.scope_startup_reconcile(&online_roots);
                        }
                        let mut covered = scanned_roots.clone();
                        covered.extend(btrfs_clean_roots_out.iter().cloned());
                        covered.extend(offline_roots.iter().cloned());
                        w.clear_reconcile_for_roots(&covered);
                        for sr in &deferred_slow_roots {
                            w.mark_dirty_root(sr);
                        }
                        w.request_reconcile();
                    } else if in_memory_compact {
                        w.clear_reconcile_for_roots(&btrfs_clean_roots_out);
                    } else if full_crawl {
                        if offline_roots.is_empty() && btrfs_clean_roots_out.is_empty() {
                            w.clear_reconcile();
                        } else {
                            let mut covered = scanned_roots.clone();
                            covered.extend(btrfs_clean_roots_out.iter().cloned());
                            covered.extend(offline_roots.iter().cloned());
                            w.clear_reconcile_for_roots(&covered);
                        }
                    } else {
                        let mut covered = scanned_roots.clone();
                        covered.extend(btrfs_clean_roots_out.iter().cloned());
                        w.clear_reconcile_for_roots(&covered);
                    }
                }
            } else {
                let base_snap = c.live.snapshot_base();
                if c.default_roots.is_empty() && base_snap.roots.iter().any(|r| r.path == "/") {
                    job.target_roots.retain(|r| {
                        !zenfind_core::scanner::is_transient_mount_path(&r.to_string_lossy())
                    });
                }
                let (_, offline) = partition_roots_mount_state(&base_snap);
                offline_roots = offline
                    .iter()
                    .filter(|&&(idx, _)| {
                        !c.default_roots.is_empty()
                            || !zenfind_core::scanner::is_transient_mount_path(
                                &base_snap.roots[idx].path,
                            )
                    })
                    .map(|&(idx, _)| PathBuf::from(&base_snap.roots[idx].path))
                    .filter(|p| job.target_roots.is_empty() || job.target_roots.contains(p))
                    .collect();
                c.track.set_offline(
                    offline_roots
                        .iter()
                        .map(|p| p.to_string_lossy().to_string())
                        .collect(),
                );
                let note = if offline_roots.is_empty() {
                    String::new()
                } else {
                    let reasons: Vec<&str> = offline
                        .iter()
                        .filter(|&&(idx, _)| {
                            let p = Path::new(&base_snap.roots[idx].path);
                            job.target_roots.is_empty() || job.target_roots.iter().any(|t| t == p)
                        })
                        .map(|(_, s)| s.as_str())
                        .collect();
                    format!(
                        "[zenfindd] reindexing online drives while preserving offline root(s): {}",
                        reasons.join("; ")
                    )
                };
                c.track.log_mount_note_once(&note);
                scanned_roots = job
                    .target_roots
                    .iter()
                    .filter(|r| !offline_roots.contains(*r))
                    .cloned()
                    .collect();
                if let Ok(wg) = c.watcher.read()
                    && let Some(w) = wg.as_ref()
                {
                    w.clear_reconcile();
                }
            }

            if lossy_crawl {
                eprintln!(
                    "[zenfindd] live changes include non-UTF-8 names; rescanning the changed roots from disk"
                );
            } else if in_memory_compact {
                eprintln!(
                    "[zenfindd] compacting accumulated live changes into base index in memory (zero disk crawl)"
                );
            } else if job.reconcile_reason {
                eprintln!("[zenfindd] catching up on changes the live watcher may have missed");
            } else if !job.explicit_reindex {
                eprintln!("[zenfindd] compacting accumulated live changes into base index");
            }

            let seq = WORKER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let base_name = c
                .index_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("index.zfn");
            let parent_dir = c.index_path.parent().unwrap_or_else(|| Path::new("."));
            let pres_path = parent_dir.join(format!("{base_name}.preserved.{pid}.{seq}"));
            let _pres_guard = TempFileGuard(pres_path.clone());

            let delta_guard = if use_delta_compaction {
                let (snap_base, snap_delta) = delta_snap_opt.take().unwrap();
                let dpath = parent_dir.join(format!("{base_name}.delta.{pid}.{seq}"));
                let guard = TempFileGuard(dpath.clone());
                let write_res = snap_delta.write_to_file_for_base(&snap_base, &dpath);
                // Drop both Arcs immediately so live edits during the worker run mutate `st.delta`
                // in place via `Arc::make_mut` without deep-copying `DeltaOverlay`!
                drop(snap_delta);
                drop(snap_base);
                match write_res {
                    Ok(()) => Some(guard),
                    Err(e) => {
                        eprintln!(
                            "[zenfindd] warning: could not write delta snapshot ({e}); aborting rebuild and backing off"
                        );
                        c.abort_failed_rebuild();
                        return;
                    }
                }
            } else {
                drop(delta_snap_opt);
                None
            };

            let scan_only: Option<&[PathBuf]> = if job.explicit_reindex {
                None
            } else if in_memory_compact {
                Some(&[][..])
            } else if !scanned_roots.is_empty() && scanned_roots.len() < job.target_roots.len() {
                Some(scanned_roots.as_slice())
            } else {
                None
            };

            let worker_threads = if job.force_single_thread {
                Some(1)
            } else {
                c.threads_override
            };
            let zero_queries =
                !job.explicit_reindex && c.track.total_queries.load(Ordering::Relaxed) == 0;
            let build_start_unix_sec = zenfind_core::now_unix_sec();
            let mut merged_excludes = c.excludes.clone();
            for ex in &job.extra_excludes {
                if !merged_excludes.contains(ex) {
                    merged_excludes.push(ex.clone());
                }
            }
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                build_index_out_of_process(
                    &job.target_roots,
                    &merged_excludes,
                    scan_only,
                    &c.index_path,
                    !job.explicit_reindex,
                    zero_queries,
                    worker_threads,
                    delta_guard.as_ref().map(|g| g.0.as_path()),
                    Some(pres_path.as_path()),
                    Some(&c.shutdown),
                )
            }));
            match res {
                Ok(Ok(worker_res)) => {
                    let new_mmap = worker_res.mmap;
                    let new_roots = root_paths(&new_mmap);
                    let prev_base = c.live.snapshot_base();
                    let mut before = root_paths(&prev_base);
                    let mut after = new_roots.clone();
                    before.sort();
                    after.sort();

                    let all_preserved = worker_res.manifest_preserved.unwrap_or(offline_roots);
                    let crawled_roots: Vec<PathBuf> = new_mmap
                        .roots
                        .iter()
                        .filter(|nr| {
                            let pb = PathBuf::from(&nr.path);
                            if all_preserved.contains(&pb) || worker_res.failed_roots.contains(&pb)
                            {
                                return false;
                            }
                            if in_memory_compact {
                                prev_base
                                    .roots
                                    .iter()
                                    .find(|pr| pr.path == nr.path)
                                    .is_none_or(|pr| nr.scanned_unix_sec > pr.scanned_unix_sec)
                            } else {
                                nr.scanned_unix_sec >= build_start_unix_sec
                            }
                        })
                        .map(|nr| PathBuf::from(&nr.path))
                        .collect();
                    let crawled_any = detect_crawled_any(
                        in_memory_compact,
                        &prev_base.roots,
                        &new_mmap.roots,
                        &all_preserved,
                        build_start_unix_sec,
                    );
                    drop(prev_base);
                    if !in_memory_compact && worker_res.failed_roots.is_empty() {
                        write_excludes_fingerprint(&c.index_path, pre_build_excludes_fp);
                        c.track
                            .excludes_fp
                            .store(pre_build_excludes_fp, Ordering::Release);
                    }
                    c.live.finish_rebuild_preserving(new_mmap, &all_preserved);
                    c.track.queries_since_rebuild.store(0, Ordering::SeqCst);
                    c.track.storm_hibernating.store(false, Ordering::SeqCst);
                    c.build_generation.fetch_add(1, Ordering::AcqRel);
                    spawn_alias_warmup(c.live.snapshot_base());
                    let next_thresh = compact_threshold(c.live.snapshot_base().entry_count());
                    c.live
                        .set_compact_wake(WAKE_FD.load(Ordering::Relaxed), next_thresh);
                    let now = c.track.now_ms();
                    c.track.last_rebuild_ms.store(now, Ordering::Release);
                    let still_needs_reconcile = c
                        .watcher
                        .read()
                        .ok()
                        .and_then(|wg| wg.as_ref().map(LiveWatcher::needs_reconcile))
                        .unwrap_or(false);
                    if crawled_any && !(job.explicit_reindex && still_needs_reconcile) {
                        c.track.last_crawl_ms.store(now, Ordering::Release);
                    }
                    if still_needs_reconcile {
                        if job.explicit_reindex {
                            c.track.pending_followup.store(true, Ordering::Release);
                            c.track.queries_since_rebuild.store(1, Ordering::SeqCst);
                        }
                        wake_daemon();
                    }
                    if !worker_res.failed_roots.is_empty() {
                        c.track.record_failure();
                        eprintln!(
                            "[zenfindd] could not rescan {:?}; next attempt in at least {}s",
                            worker_res.failed_roots,
                            c.track.retry_backoff_ms() / 1_000
                        );
                        if let Ok(wg) = c.watcher.read()
                            && let Some(w) = wg.as_ref()
                        {
                            for fr in &worker_res.failed_roots {
                                w.mark_dirty_root(fr);
                            }
                            w.request_reconcile();
                        }
                    } else {
                        c.track.reset_failures();
                    }
                    c.track.mark_hot();
                    if before == after {
                        if let Ok(wg) = c.watcher.read()
                            && let Some(w) = wg.as_ref()
                        {
                            w.clear_unverified_roots(&crawled_roots);
                            w.set_pause_ignored_walks(false);
                            w.rearm();
                        }
                    } else {
                        // Drop old watcher (`watcher = None`) BEFORE starting new watcher (`B12`)
                        // so old kernel watches close before new watches allocate, and never hold
                        // the write lock across `stop()` or `start_with_saved()`!
                        let (old_watcher, prev_unverified, prev_dirty, prev_needs_reconcile) =
                            c.watcher.write().ok().and_then(|mut wg| wg.take()).map_or(
                                (None, Vec::new(), Vec::new(), false),
                                |w| {
                                    let unv = w.unverified_roots_snapshot();
                                    let drt = w.dirty_subtrees_snapshot();
                                    let nr = w.needs_reconcile();
                                    (Some(w), unv, drt, nr)
                                },
                            );
                        drop(old_watcher);
                        let new_watcher = LiveWatcher::start_with_saved(
                            new_roots,
                            Arc::clone(&c.live),
                            true,
                            c.track.use_saved_watch_limit,
                        );
                        let mut carried_dirty = false;
                        for unv in &prev_unverified {
                            let covered = before
                                .iter()
                                .filter(|r| unv.starts_with(*r))
                                .max_by_key(|r| r.as_os_str().len())
                                .is_some_and(|owner| crawled_roots.contains(owner));
                            if !covered && after.iter().any(|r| unv.starts_with(r)) {
                                new_watcher.mark_unverified_root(unv);
                            }
                        }
                        for drt in &prev_dirty {
                            let covered = before
                                .iter()
                                .filter(|r| drt.starts_with(*r))
                                .max_by_key(|r| r.as_os_str().len())
                                .is_some_and(|owner| crawled_roots.contains(owner));
                            if !covered && after.iter().any(|r| drt.starts_with(r)) {
                                new_watcher.mark_dirty_root(drt);
                                carried_dirty = true;
                            }
                        }
                        for sr in &deferred_slow_roots {
                            new_watcher.mark_dirty_root(sr);
                        }
                        if !deferred_slow_roots.is_empty() || prev_needs_reconcile || carried_dirty
                        {
                            new_watcher.request_reconcile();
                        }
                        new_watcher.set_daemon_wake_fd(WAKE_FD.load(Ordering::Relaxed));
                        if let Ok(mut wg) = c.watcher.write() {
                            *wg = Some(new_watcher);
                        }
                    }
                    let post_excludes_changed =
                        zenfind_core::scanner::active_excludes_fingerprint()
                            != c.track.excludes_fp.load(Ordering::Acquire);
                    if post_excludes_changed
                        && let Ok(wg) = c.watcher.read()
                        && let Some(w) = wg.as_ref()
                    {
                        w.request_reconcile();
                    }
                    if (!deferred_slow_roots.is_empty() && worker_res.failed_roots.is_empty())
                        || post_excludes_changed
                    {
                        c.track.pending_followup.store(true, Ordering::Release);
                        wake_daemon();
                    }
                }
                Ok(Err(e))
                    if e.kind() == io::ErrorKind::Interrupted
                        && (SIGNAL_SHUTDOWN.load(Ordering::Relaxed)
                            || c.shutdown.load(Ordering::Acquire)) =>
                {
                    c.live.abort_rebuild();
                }
                failed => {
                    match failed {
                        Ok(Err(e)) => eprintln!("[zenfindd] background rebuild failed: {e}"),
                        _ => eprintln!("[zenfindd] background rebuild panicked — aborted safely"),
                    }
                    c.abort_failed_rebuild();
                }
            }
        }) {
            eprintln!("[zenfindd] could not spawn rebuild thread");
            self.abort_failed_rebuild();
        }
    }
}

fn parse_valid_query(query: &str, modes: QueryModes) -> Result<ParsedQuery, String> {
    let parsed = ParsedQuery::parse_with_modes(query, modes);
    match parsed.error {
        Some(err) => Err(err),
        None => Ok(parsed),
    }
}

fn send_err(stream: &mut IpcStream, msg: impl Into<String>) -> TouchKind {
    let _ = write_frame(stream, &Response::Error(msg.into()));
    TouchKind::None
}

fn check_watched_guard(
    guard: WatchedGuard,
    live: &LiveIndex,
    watcher: &RwLock<Option<LiveWatcher>>,
) -> Result<(bool, Vec<String>, Vec<String>), String> {
    let mut fence = None;
    if guard.require_whole_fs.is_some() || !guard.dirs.is_empty() {
        // The lock is let go before waiting: whoever wants to replace the watcher, and every reader
        // queued up behind them, would otherwise wait along.
        fence = watcher.read().ok().and_then(|wg| {
            let armed = wg.as_ref().filter(|w| w.is_armed());
            armed.map(LiveWatcher::sync_fence)
        });
        if !fence.as_ref().is_some_and(SyncFence::sync) {
            return Err("daemon watcher not ready".into());
        }
    }
    // A watcher started since then has not promised anything.
    let is_synced = |w: &&LiveWatcher| fence.as_ref().is_some_and(|f| f.is_of(w));
    if let Some(whole_fs) = guard.require_whole_fs {
        let (ready, whole_clean) = watcher
            .read()
            .ok()
            .and_then(|wg| {
                wg.as_ref().filter(is_synced).map(|w| {
                    let info = w.info();
                    (info.active && !info.arming, w.is_whole_fs_clean())
                })
            })
            .unwrap_or((false, false));
        if !ready {
            return Err("daemon watcher not ready".into());
        }
        let base = live.snapshot_base();
        let covered = if whole_fs {
            roots_cover_all_local_mounts(&base.roots)
        } else {
            !base.roots.is_empty()
        };
        if !covered {
            return Err("daemon does not cover whole filesystem".into());
        }
        if whole_fs && !whole_clean {
            return Err("daemon watcher reconciling".into());
        }
    }
    if !guard.dirs.is_empty() {
        let exempt = Exempt {
            filtered: guard.filtered.into_iter().collect(),
            pruned: guard.pruned.into_iter().collect(),
            collapse_ignored: guard.collapse_ignored,
        };
        let vouch_res: Result<Vec<_>, VouchError> = {
            let Ok(wg) = watcher.read() else {
                return Err("unwatched_or_offline".into());
            };
            let Some(w) = wg.as_ref().filter(is_synced) else {
                return Err("unwatched_or_offline".into());
            };
            let mut acc = Vec::new();
            let mut err = None;
            for d in &guard.dirs {
                match w.vouch_for_depth_synced_detailed(
                    Path::new(d),
                    live,
                    &exempt,
                    guard.max_depth,
                ) {
                    Ok(v) => acc.extend(v),
                    Err(e) => {
                        err = Some(e);
                        break;
                    }
                }
            }
            match err {
                Some(e) => Err(e),
                None => Ok(acc),
            }
        };
        match vouch_res {
            Ok(v) if v.is_empty() => {}
            Ok(v) if v.len() <= MAX_NAMED_FOLDERS => {
                let named: Vec<String> = v
                    .iter()
                    .map(|u| format!("{}{}", if u.closed { '!' } else { '?' }, u.path))
                    .collect();
                return Err(format!("{UNVOUCHED_PREFIX}{}", named.join("\0")));
            }
            Ok(_) => return Err("unwatched_too_many".into()),
            Err(VouchError::VerifyBudget) => return Err("unwatched_verify_budget".into()),
            Err(VouchError::UnwatchedOrOffline) => return Err("unwatched_or_offline".into()),
        }
    }
    Ok((guard.dir_trailing_slash, guard.target_dirs, guard.skip_dirs))
}

fn send_listing(
    stream: &mut IpcStream,
    ctx: &ServerCtx,
    query: &ParsedQuery,
    opts: &SearchOptions,
    encoding: Encoding,
) -> TouchKind {
    let t0 = Instant::now();
    let _ = write_live_listing(stream, &ctx.live, query, opts, encoding);
    if t0.elapsed() >= Duration::from_millis(12) {
        TouchKind::Heavy
    } else {
        TouchKind::Light
    }
}

fn handle_client(mut stream: IpcStream, ctx: &Arc<ServerCtx>) -> TouchKind {
    let _ = stream.set_write_timeout(Some(WRITE_STALL_LIMIT));

    let Ok(caller_uid) = peer_uid(&stream) else {
        return send_err(&mut stream, "permission denied");
    };
    if !ctx.system_mode && caller_uid != ctx.my_uid && caller_uid != 0 {
        return send_err(&mut stream, "permission denied");
    };
    if ctx.system_mode && caller_uid != 0 {
        return send_err(&mut stream, "system daemon requires root");
    }

    let read_timeout = if ctx.ipc_busy() {
        BUSY_REQUEST_TIMEOUT
    } else {
        REQUEST_TIMEOUT
    };
    let req = match read_frame_limited_with_timeout::<Request>(
        &mut stream,
        MAX_REQUEST_BYTES,
        read_timeout,
    ) {
        Ok(req) => req,
        Err(e) => {
            let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
            let msg = match e.kind() {
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => "request read timed out",
                _ => "malformed IPC request frame",
            };
            return send_err(&mut stream, msg);
        }
    };

    let (resp, touch) = match req {
        Request::Query {
            query,
            modes,
            sort,
            limit,
            offset,
            include_hidden,
            skip_ignored,
        } => {
            ctx.note_query();
            let parsed = match parse_valid_query(&query, modes) {
                Ok(p) => p,
                Err(e) => return send_err(&mut stream, e),
            };
            let opts = SearchOptions {
                sort,
                limit: limit.min(100_000),
                offset,
                include_hidden,
                skip_ignored,
            };
            let r = execute_live_search(&ctx.live, &parsed, &opts);
            let tk = if r.elapsed_us >= 12_000 || r.hits.len() >= 1_000 {
                TouchKind::Heavy
            } else {
                TouchKind::Light
            };
            (Response::Query(r), tk)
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
            ctx.note_query();
            let (slash, target_dirs, skip_dirs) = match require_watched {
                Some(g) => match check_watched_guard(g, &ctx.live, &ctx.watcher) {
                    Ok(res) => res,
                    Err(why) => return send_err(&mut stream, why),
                },
                None => (false, Vec::new(), Vec::new()),
            };
            let mut parsed = match parse_valid_query(&query, modes) {
                Ok(p) => p,
                Err(e) => return send_err(&mut stream, e),
            };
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
            let encoding = Encoding::Paths { dir_slash: slash };
            return send_listing(&mut stream, ctx, &parsed, &opts, encoding);
        }
        Request::QueryRawHits(p) => {
            ctx.note_query();
            let parsed = match parse_valid_query(&p.query, p.modes) {
                Ok(parsed) => parsed,
                Err(e) => return send_err(&mut stream, e),
            };
            let opts = SearchOptions {
                sort: p.sort,
                limit: p.limit,
                offset: p.offset,
                include_hidden: p.include_hidden,
                skip_ignored: p.skip_ignored,
            };
            return send_listing(&mut stream, ctx, &parsed, &opts, Encoding::Hits);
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
            ctx.note_query();
            if ctx.active_content.fetch_add(1, Ordering::AcqRel) >= 2 {
                ctx.active_content.fetch_sub(1, Ordering::Release);
                return send_err(&mut stream, "content search busy; retry momentarily");
            }
            let _cg = CounterGuard(&ctx.active_content, false);
            let parsed = match parse_valid_query(&query, modes) {
                Ok(p) => p,
                Err(e) => return send_err(&mut stream, e),
            };
            let per_file = max_hits_per_file.unwrap_or(5).clamp(1, 100_000);
            let (base, delta) = ctx.live.snapshot_state();
            let r = search_indexed_contents_cancellable(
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
                &|| peer_disconnected(&stream),
            )
            .map_or_else(|e| Response::Error(e.to_string()), Response::Content);
            (r, TouchKind::Heavy)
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
            ctx.note_query();
            let t0 = Instant::now();
            let r = render_live_tree(
                &ctx.live,
                &root_dir,
                max_depth.min(64),
                include_hidden,
                skip_ignored,
                dirs_only,
                show_sizes,
                max_entries.clamp(1, 100_000),
            )
            .map_or_else(Response::Error, |(output, dirs, files, truncated)| {
                Response::Tree {
                    output,
                    dirs,
                    files,
                    truncated,
                    elapsed_us: t0.elapsed().as_micros() as u64,
                }
            });
            let tk = if t0.elapsed() >= Duration::from_millis(12) {
                TouchKind::Heavy
            } else {
                TouchKind::Light
            };
            (r, tk)
        }
        Request::Stats {
            root_dir,
            include_hidden,
            skip_ignored,
            top_n,
        } => {
            ctx.note_query();
            let t0 = Instant::now();
            let question = StatsQuestion {
                root_dir,
                include_hidden,
                skip_ignored,
                top_n,
            };
            let r = ctx
                .stats_cache
                .answer(&ctx.live, question)
                .map_or_else(Response::Error, Response::Stats);
            let tk = if t0.elapsed() >= Duration::from_millis(12) {
                TouchKind::Heavy
            } else {
                TouchKind::Light
            };
            (r, tk)
        }
        Request::Status => {
            // Read watcher info BEFORE the index state and never hold both.
            let winfo = ctx
                .watcher
                .read()
                .ok()
                .and_then(|wg| wg.as_ref().map(LiveWatcher::info))
                .unwrap_or_else(|| WatcherInfo {
                    mode: "restarting".into(),
                    active: false,
                    arming: true,
                    needs_reconcile: true,
                    ..WatcherInfo::default()
                });
            let (base, delta) = ctx.live.snapshot_state();
            (
                Response::Status(DaemonStatus {
                    pid: std::process::id(),
                    index_path: base.path.to_string_lossy().to_string(),
                    index_bytes: base.file_size_bytes(),
                    entry_count: base.entry_count() as u64,
                    dir_count: base.header().dir_count as u64,
                    live_delta_entries: (delta.alive_count + delta.deleted_approx_count())
                        .saturating_sub((delta.shadowed_base + delta.parent_mtime_only_dirs) as u64)
                        as usize,
                    live_events_total: delta.live_events_total,
                    built_unix_sec: base.header().built_unix_sec,
                    simd_tier: detect_simd_tier().name().to_string(),
                    watcher: winfo,
                    roots: base.roots.clone(),
                    indexing_in_progress: ctx.indexing.load(Ordering::Acquire),
                    rss_kib: current_rss_kib(),
                    anon_rss_kib: current_anon_rss_kib(),
                    build_generation: ctx.build_generation.load(Ordering::Acquire),
                }),
                TouchKind::None,
            )
        }
        Request::Reindex { roots, excludes } => {
            let r = if ctx.indexing.swap(true, Ordering::AcqRel) {
                Response::Ack("reindex already in progress".into())
            } else {
                let target_roots = if !roots.is_empty() {
                    roots
                        .into_iter()
                        .map(|s| {
                            let p = PathBuf::from(s);
                            canonicalize(&p).unwrap_or(p)
                        })
                        .collect()
                } else {
                    ctx.default_roots.clone()
                };
                let extra_excludes = excludes
                    .into_iter()
                    .filter(|s| !s.is_empty())
                    .map(|s| {
                        let p = PathBuf::from(s);
                        canonicalize(&p).unwrap_or(p)
                    })
                    .collect();
                let w_armed = ctx
                    .watcher
                    .read()
                    .ok()
                    .and_then(|wg| wg.as_ref().map(LiveWatcher::is_armed))
                    .unwrap_or(false);
                ctx.spawn_journaled_rebuild(RebuildJob {
                    target_roots,
                    extra_excludes,
                    explicit_reindex: true,
                    reconcile_reason: false,
                    compact_reason: false,
                    w_armed,
                    w_blind: true,
                    cap_hit_periodic_rescan: false,
                    force_single_thread: false,
                    dirty_subtrees: Vec::new(),
                });
                Response::Ack("reindex started".into())
            };
            (r, TouchKind::None)
        }
        Request::SetWatchLimit { spec } => {
            if let Err(e) = parse_watch_limit_spec(&spec) {
                return send_err(&mut stream, e);
            }
            if !ctx.custom_socket && !ctx.system_mode {
                let _ = save_watch_limit_spec(&spec);
            }
            let res = ctx
                .watcher
                .read()
                .map_err(|_| "watcher lock poisoned".to_string())
                .and_then(|wg| {
                    let w = wg
                        .as_ref()
                        .ok_or_else(|| "watcher restarting; retry momentarily".to_string())?;
                    Ok((w.apply_watch_limit_spec(&spec)?, w.info().mode))
                });
            match res {
                Err(e) => return send_err(&mut stream, e),
                Ok(((eff, _, _), mode)) if mode.starts_with("fanotify") => (
                    Response::Ack(format!(
                        "Saved watch limit '{spec}' (whole-drive fanotify active; inotify limit {eff} ready as fallback)"
                    )),
                    TouchKind::Heavy,
                ),
                Ok(((eff, max_sys, clamped), _)) => {
                    let approx_mib = (eff as u64 * 92) / (1024 * 1024);
                    let clamp_note = if clamped {
                        format!(" (clamped to kernel fs.inotify.max_user_watches = {max_sys})")
                    } else {
                        String::new()
                    };
                    (
                        Response::Ack(format!(
                            "Live watch limit set to {} folders (~{approx_mib} MiB pinned memory, rearming now){clamp_note}",
                            zenfind_core::format_count(eff as u64),
                        )),
                        TouchKind::Heavy,
                    )
                }
            }
        }
        Request::Shutdown => {
            let _ = write_frame(&mut stream, &Response::Ack("shutting down".into()));
            ctx.shutdown.store(true, Ordering::Release);
            wake_daemon();
            return TouchKind::None;
        }
    };

    let cap = match &resp {
        Response::Query(r) => (r.hits.len() * 192).max(256),
        Response::Content(c) => (c.hits.len() * 192).max(256),
        Response::Tree { output, .. } => output.len().saturating_add(128).max(256),
        Response::Stats(_) => 4_096,
        _ => 256,
    };
    let _ = write_frame_with_cap(&mut stream, &resp, cap);
    touch
}
