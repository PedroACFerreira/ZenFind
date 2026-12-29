//! Five-thread isolated background worker pool (`zf-ui-search`, `zf-ui-stats`, `zf-ui-preview`,
//! `zf-ui-content`, `zf-ui-status`) plus folder suggestions (`zf-ui-folders`):
//! - Single shared `Arc<Mutex<LocalIndexCache>>` cleared centrally on live `zenfindd` responses
//! - `512 KiB` bounded thread stacks across query workers; `2 MiB` for preview/image decoders
//! - Zero-idle-repaint status poller (`3s` -> `10s` backoff after 10 unchanged ticks, woken by `Kick`)
//! - Off-thread live `SetWatchLimit` persistence + `zenfindd` RPC
//! - 3s hung-mount preview supervisor and non-blocking Trash / SHA-256 verification.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use crossbeam_channel as channel;
use eframe::egui;
use zenfind_core::index::MmapIndex;
use zenfind_core::paths::{
    find_sibling_binary, preferred_index_path, preferred_socket_path, save_watch_limit_spec,
};
use zenfind_core::protocol::{DaemonStatus, LocalIndexCache, QueryParams, Request, Response};
#[cfg(unix)]
use zenfind_core::protocol::{send_request, send_request_cancellable};
use zenfind_core::query::{ParsedQuery, QueryModes, SortBy};
use zenfind_core::search::{
    DirStats, SearchOptions, SearchResponse, compute_dir_stats, execute_mmap_search,
};
use zenfind_core::watcher::{parse_watch_limit_spec, read_kernel_max_watches, resolve_watch_cap};
use zenfind_core::zengrep::{ContentSearchResult, search_indexed_contents_cancellable};

use crate::desktop::{
    ExpectedSelf, RedundantVerifyOutcome, TrashGuard, TrashOutcome, compare_files_cancellable,
    compute_file_sha256_cancellable, is_test_action_intercept_enabled, move_paths_to_trash_guarded,
    resolve_export_dir, snapshot_entry, verify_redundant_candidate_groups,
};
use crate::preview::{LoadedPreview, PreviewBody, PreviewMeta, load_preview};

const WORKER_STACK_BYTES: usize = 512 * 1024;
const PREVIEW_WORKER_STACK_BYTES: usize = 2048 * 1024;

/// Limits for one "Inside files" search; `app.rs` uses the first two to word the capped summary.
pub const CONTENT_MAX_FILES: usize = 1_200;
pub const CONTENT_MAX_HITS: usize = 300;
const CONTENT_MAX_HITS_PER_FILE: usize = 50;

#[must_use]
fn spawn_worker_thread_with_stack(
    name: &str,
    stack_bytes: usize,
    f: impl FnOnce() + Send + 'static,
) -> bool {
    thread::Builder::new()
        .name(name.into())
        .stack_size(stack_bytes)
        .spawn(f)
        .is_ok()
}

#[must_use]
fn spawn_worker_thread(name: &str, f: impl FnOnce() + Send + 'static) -> bool {
    spawn_worker_thread_with_stack(name, WORKER_STACK_BYTES, f)
}

#[must_use]
fn spawn_preview_worker_thread(name: &str, f: impl FnOnce() + Send + 'static) -> bool {
    spawn_worker_thread_with_stack(name, PREVIEW_WORKER_STACK_BYTES, f)
}

#[inline]
fn emit(tx: &channel::Sender<WorkerEvt>, ctx: &egui::Context, evt: WorkerEvt) {
    let _ = tx.send(evt);
    ctx.request_repaint();
}

/// Reports `failed` when dropped, unless [`FailGuard::done`] ran first. A job owns one, so the window
/// always hears back even if the job panics or its thread never starts.
struct FailGuard {
    tx: channel::Sender<WorkerEvt>,
    ctx: egui::Context,
    failed: Option<WorkerEvt>,
}

impl FailGuard {
    fn emit(&self, evt: WorkerEvt) {
        emit(&self.tx, &self.ctx, evt);
    }

    fn done(mut self) {
        self.failed = None;
    }
}

impl Drop for FailGuard {
    fn drop(&mut self) {
        if let Some(evt) = self.failed.take() {
            self.emit(evt);
        }
    }
}

/// Runs `work` on a thread of its own, handing it a way to report back; `failed` is reported instead
/// when the thread could not be started or `work` panicked.
fn spawn_reporting(
    name: &str,
    stack_bytes: usize,
    (tx, ctx): (channel::Sender<WorkerEvt>, egui::Context),
    failed: WorkerEvt,
    work: impl FnOnce(&dyn Fn(WorkerEvt)) + Send + 'static,
) {
    let guard = FailGuard {
        tx,
        ctx,
        failed: Some(failed),
    };
    let _ = spawn_worker_thread_with_stack(name, stack_bytes, move || {
        work(&|evt| guard.emit(evt));
        guard.done();
    });
}

/// Blocks for the next queued job, then drains any newer superseded jobs on the channel.
fn recv_latest<T>(rx: &channel::Receiver<T>) -> Result<T, channel::RecvError> {
    let mut job = rx.recv()?;
    while let Ok(next) = rx.try_recv() {
        job = next;
    }
    Ok(job)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResultSource {
    LiveDaemon,
    OfflineIndex { built_unix_sec: i64 },
    NoIndex,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerKind {
    Search,
    Stats,
    Preview,
    Content,
}

pub struct SearchJob {
    pub seq: u64,
    pub query: String,
    pub modes: QueryModes,
    pub sort: SortBy,
    pub limit: usize,
    pub offset: usize,
    pub append: bool,
    pub background_refresh: bool,
    pub is_heavy_dupe: bool,
    pub include_hidden: bool,
    pub skip_ignored: bool,
}

pub struct StatsJob {
    pub seq: u64,
    pub root_dir: String,
    pub include_hidden: bool,
    pub skip_ignored: bool,
    pub background: bool,
}

#[derive(Clone)]
pub struct PreviewJob {
    pub seq: u64,
    pub path: String,
    pub focus_line: Option<usize>,
    pub include_hidden: bool,
    pub skip_ignored: bool,
}

pub struct ContentJob {
    pub seq: u64,
    pub query: String,
    pub modes: QueryModes,
    pub pattern: String,
    pub is_regex: bool,
    pub include_hidden: bool,
    pub skip_ignored: bool,
}

pub struct FolderSuggestJob {
    pub seq: u64,
    pub needle: String,
    pub include_hidden: bool,
    pub skip_ignored: bool,
}

/// Asks whether a typed or pasted path is an existing folder, off the UI thread.
pub struct PathCheckJob {
    pub seq: u64,
    pub path: String,
}

pub enum StatusJob {
    Refresh,
    Kick,
    TriggerReindex,
    SetWatchLimit(String),
    TrashPaths {
        paths: Vec<String>,
        guards: HashMap<String, TrashGuard>,
    },
}

pub enum WorkerEvt {
    SearchResult {
        seq: u64,
        append: bool,
        background_refresh: bool,
        response: SearchResponse,
        source: ResultSource,
    },
    SearchError {
        seq: u64,
        append: bool,
        background_refresh: bool,
        source: ResultSource,
        indexed_total: u64,
        message: String,
    },
    BackgroundRefreshDeferred {
        seq: u64,
        is_stats: bool,
    },
    FolderSuggestions {
        seq: u64,
        paths: Vec<String>,
    },
    PathChecked {
        seq: u64,
        path: String,
        is_dir: bool,
    },
    FolderPicked(String),
    /// The usual home folders that exist, as `(label, path)`.
    CommonFolders(Vec<(String, String)>),
    /// What was exported and the file it went to.
    ExportFinished(Result<(String, String), String>),
    ClipboardPngReady(Result<(String, Vec<u8>), String>),
    StatsResult {
        seq: u64,
        result: Result<DirStats, String>,
        source: ResultSource,
    },
    ContentResult {
        seq: u64,
        result: Result<ContentSearchResult, String>,
    },
    PreviewLoaded {
        seq: u64,
        path: String,
        focus_line: Option<usize>,
        loaded: LoadedPreview,
        image: Option<egui::ColorImage>,
    },
    HashComputed {
        job_id: u64,
        key: (String, u64, i64),
        result: Result<(u64, String), String>,
    },
    CompareComputed {
        job_id: u64,
        paths: Vec<String>,
        summary: String,
        identical: bool,
    },
    RedundantVerified {
        job_id: u64,
        redundant_paths: Vec<String>,
        verified_guards: HashMap<String, TrashGuard>,
        group_count: usize,
        error: Option<String>,
    },
    /// Fresh on-disk snapshots for the pending Move to Trash confirmation.
    TrashGuardsReady {
        seq: u64,
        /// `Err` means the check never ran; the confirmation must not proceed.
        result: Result<TrashGuards, String>,
    },
    TrashFinished(TrashOutcome),
    Status {
        daemon: Option<DaemonStatus>,
        daemon_busy: bool,
        offline_entries: u64,
        offline_built_sec: i64,
    },
    ReindexStarted {
        message: String,
    },
    ReindexFinished {
        ok: bool,
        message: String,
    },
    WatchLimitUpdated {
        ok: bool,
        message: String,
    },
    ActionWarning(String),
    WorkerPanic {
        kind: WorkerKind,
        seq: u64,
        message: String,
    },
}

#[derive(Default)]
pub struct TrashGuards {
    /// Snapshot & optional keeper guard for every selected path, re-checked right before it is moved.
    pub files: HashMap<String, TrashGuard>,
    pub dir_count: usize,
}

pub struct WorkerPool {
    pub search_tx: channel::Sender<SearchJob>,
    pub folder_tx: channel::Sender<FolderSuggestJob>,
    pub path_check_tx: channel::Sender<PathCheckJob>,
    pub stats_tx: channel::Sender<StatsJob>,
    pub preview_tx: channel::Sender<PreviewJob>,
    pub content_tx: channel::Sender<ContentJob>,
    pub status_tx: channel::Sender<StatusJob>,
    pub evt_tx: channel::Sender<WorkerEvt>,
    pub evt_rx: channel::Receiver<WorkerEvt>,
    pub latest_search_seq: Arc<AtomicU64>,
    pub latest_folder_seq: Arc<AtomicU64>,
    pub latest_path_check_seq: Arc<AtomicU64>,
    pub latest_stats_seq: Arc<AtomicU64>,
    pub latest_preview_seq: Arc<AtomicU64>,
    pub latest_content_seq: Arc<AtomicU64>,
}

#[derive(Clone, Default)]
struct SharedIndexCache(Arc<Mutex<LocalIndexCache>>);

impl SharedIndexCache {
    fn get_or_open(&self, path: &Path) -> std::io::Result<Arc<MmapIndex>> {
        static POOL_INIT: OnceLock<()> = OnceLock::new();
        POOL_INIT.get_or_init(|| {
            zenfind_core::configure_thread_pool(if zenfind_core::is_low_ram_host() {
                2
            } else {
                4
            });
        });
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_or_open(path)
    }

    fn with_index<R>(&self, path: &Path, f: impl FnOnce(&MmapIndex) -> R) -> std::io::Result<R> {
        let idx = self.get_or_open(path)?;
        let out = f(&idx);
        idx.release_cold_pages();
        Ok(out)
    }

    fn clear(&self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

fn run_guarded_job(
    seq: u64,
    latest_seq: &AtomicU64,
    panic_meta: Option<(WorkerKind, &'static str)>,
    tx: &channel::Sender<WorkerEvt>,
    ctx: &egui::Context,
    f: impl FnOnce(),
) {
    if seq < latest_seq.load(Ordering::Acquire) {
        return;
    }
    if catch_unwind(AssertUnwindSafe(f)).is_err()
        && let Some((kind, msg)) = panic_meta
    {
        emit(
            tx,
            ctx,
            WorkerEvt::WorkerPanic {
                kind,
                seq,
                message: msg.into(),
            },
        );
    }
}

fn spawn_seq_worker_with_stack<J: Send + 'static>(
    name: &str,
    stack_bytes: usize,
    ctx: &egui::Context,
    evt_tx: &channel::Sender<WorkerEvt>,
    cache: &SharedIndexCache,
    run: impl FnOnce(
        channel::Receiver<J>,
        channel::Sender<WorkerEvt>,
        egui::Context,
        Arc<AtomicU64>,
        SharedIndexCache,
    ) + Send
    + 'static,
) -> (channel::Sender<J>, Arc<AtomicU64>) {
    let (tx, rx) = channel::unbounded();
    let seq = Arc::new(AtomicU64::new(0));
    let (e, c, s, sh) = (evt_tx.clone(), ctx.clone(), Arc::clone(&seq), cache.clone());
    if !spawn_worker_thread_with_stack(name, stack_bytes, move || run(rx, e, c, s, sh)) {
        emit(
            evt_tx,
            ctx,
            WorkerEvt::ActionWarning(format!("Failed starting background worker ({name})")),
        );
    }
    (tx, seq)
}

fn spawn_seq_worker<J: Send + 'static>(
    name: &str,
    ctx: &egui::Context,
    evt_tx: &channel::Sender<WorkerEvt>,
    cache: &SharedIndexCache,
    run: impl FnOnce(
        channel::Receiver<J>,
        channel::Sender<WorkerEvt>,
        egui::Context,
        Arc<AtomicU64>,
        SharedIndexCache,
    ) + Send
    + 'static,
) -> (channel::Sender<J>, Arc<AtomicU64>) {
    spawn_seq_worker_with_stack(name, WORKER_STACK_BYTES, ctx, evt_tx, cache, run)
}

fn spawn_latest_worker<J: Send + 'static>(
    name: &str,
    ctx: &egui::Context,
    evt_tx: &channel::Sender<WorkerEvt>,
    cache: &SharedIndexCache,
    panic_meta: Option<(WorkerKind, &'static str)>,
    seq_of: fn(&J) -> u64,
    mut handle: impl FnMut(
        J,
        &SharedIndexCache,
        &channel::Sender<WorkerEvt>,
        &egui::Context,
        &AtomicU64,
    ) + Send
    + 'static,
) -> (channel::Sender<J>, Arc<AtomicU64>) {
    spawn_seq_worker(
        name,
        ctx,
        evt_tx,
        cache,
        move |rx, tx_out, c, latest, shared| {
            while let Ok(job) = recv_latest(&rx) {
                let seq = seq_of(&job);
                run_guarded_job(seq, &latest, panic_meta, &tx_out, &c, || {
                    handle(job, &shared, &tx_out, &c, &latest);
                });
            }
        },
    )
}

impl WorkerPool {
    pub fn spawn(ctx: egui::Context) -> Self {
        let (status_tx, status_rx) = channel::unbounded();
        let (evt_tx, evt_rx) = channel::unbounded();
        let shared_cache = SharedIndexCache::default();

        let (search_tx, latest_search_seq) = spawn_seq_worker(
            "zf-ui-search",
            &ctx,
            &evt_tx,
            &shared_cache,
            run_search_loop,
        );
        let (folder_tx, latest_folder_seq) = spawn_latest_worker(
            "zf-ui-folders",
            &ctx,
            &evt_tx,
            &shared_cache,
            None,
            |j: &FolderSuggestJob| j.seq,
            handle_folder_suggest_job,
        );
        let (path_check_tx, latest_path_check_seq) = spawn_latest_worker(
            "zf-ui-paths",
            &ctx,
            &evt_tx,
            &shared_cache,
            None,
            |j: &PathCheckJob| j.seq,
            handle_path_check_job,
        );
        let (stats_tx, latest_stats_seq) = spawn_latest_worker(
            "zf-ui-stats",
            &ctx,
            &evt_tx,
            &shared_cache,
            Some((
                WorkerKind::Stats,
                "Storage stats worker recovered from an internal error",
            )),
            |j: &StatsJob| j.seq,
            handle_stats_job,
        );
        let (content_tx, latest_content_seq) = spawn_latest_worker(
            "zf-ui-content",
            &ctx,
            &evt_tx,
            &shared_cache,
            Some((
                WorkerKind::Content,
                "Content search worker recovered from an internal error",
            )),
            |j: &ContentJob| j.seq,
            handle_content_job,
        );
        let (preview_tx, latest_preview_seq) = spawn_seq_worker_with_stack(
            "zf-ui-preview",
            PREVIEW_WORKER_STACK_BYTES,
            &ctx,
            &evt_tx,
            &shared_cache,
            run_preview_supervisor,
        );

        let (st_evt, ctx_bg) = (evt_tx.clone(), ctx.clone());
        if !spawn_worker_thread("zf-ui-status", move || {
            run_status_loop(status_rx, st_evt, ctx_bg, shared_cache)
        }) {
            emit(
                &evt_tx,
                &ctx,
                WorkerEvt::ActionWarning("Failed starting status worker".into()),
            );
        }

        Self {
            search_tx,
            folder_tx,
            path_check_tx,
            stats_tx,
            preview_tx,
            content_tx,
            status_tx,
            evt_tx,
            evt_rx,
            latest_search_seq,
            latest_folder_seq,
            latest_path_check_seq,
            latest_stats_seq,
            latest_preview_seq,
            latest_content_seq,
        }
    }
}

pub fn spawn_hash_check(
    job_id: u64,
    key: (String, u64, i64),
    cancel: Arc<AtomicBool>,
    evt_tx: channel::Sender<WorkerEvt>,
    ctx: egui::Context,
) {
    let failed = WorkerEvt::HashComputed {
        job_id,
        key: key.clone(),
        result: Err("The checksum could not be computed".into()),
    };
    spawn_reporting(
        "zf-ui-hash",
        WORKER_STACK_BYTES,
        (evt_tx, ctx),
        failed,
        move |send| {
            let result = compute_file_sha256_cancellable(&key.0, &cancel);
            if !cancel.load(Ordering::Relaxed) {
                send(WorkerEvt::HashComputed {
                    job_id,
                    key,
                    result,
                });
            }
        },
    );
}

/// Snapshots every path of a pending Move to Trash on its own thread, so neither a huge selection
/// nor a hung mount can stall the window. `known` holds snapshots already taken by Free Up Space.
pub fn spawn_trash_guards(
    seq: u64,
    paths: Vec<String>,
    known: HashMap<String, TrashGuard>,
    cancel: Arc<AtomicBool>,
    evt_tx: channel::Sender<WorkerEvt>,
    ctx: egui::Context,
) {
    let failed = WorkerEvt::TrashGuardsReady {
        seq,
        result: Err("the check could not be completed".into()),
    };
    spawn_reporting(
        "zf-ui-guards",
        WORKER_STACK_BYTES,
        (evt_tx, ctx),
        failed,
        move |send| {
            let mut guards = TrashGuards::default();
            for path in paths {
                if cancel.load(Ordering::Relaxed) {
                    return;
                }
                if let Some(guard) = known.get(&path) {
                    guards.files.insert(path, guard.clone());
                } else {
                    let entry = snapshot_entry(Path::new(&path)).unwrap_or(ExpectedSelf::Missing);
                    guards.dir_count += usize::from(matches!(entry, ExpectedSelf::Dir { .. }));
                    guards.files.insert(path, TrashGuard::self_only(entry));
                }
            }
            if !cancel.load(Ordering::Relaxed) {
                send(WorkerEvt::TrashGuardsReady {
                    seq,
                    result: Ok(guards),
                });
            }
        },
    );
}

pub fn spawn_compare_files(
    job_id: u64,
    paths: Vec<String>,
    cancel: Arc<AtomicBool>,
    evt_tx: channel::Sender<WorkerEvt>,
    ctx: egui::Context,
) {
    let failed = WorkerEvt::CompareComputed {
        job_id,
        paths: paths.clone(),
        summary: "Comparison stopped unexpectedly".into(),
        identical: false,
    };
    spawn_reporting(
        "zf-ui-cmp",
        WORKER_STACK_BYTES,
        (evt_tx, ctx),
        failed,
        move |send| {
            if paths.len() < 2 {
                return;
            }
            let (summary, identical) = match compare_files_cancellable(&paths, &cancel) {
                Ok(outcome) => (outcome.summary, outcome.identical),
                Err(e) => (format!("Comparison stopped: {e}"), false),
            };
            if !cancel.load(Ordering::Relaxed) {
                send(WorkerEvt::CompareComputed {
                    job_id,
                    paths,
                    summary,
                    identical,
                });
            }
        },
    );
}

pub fn spawn_verify_redundant(
    job_id: u64,
    candidate_groups: Vec<Vec<String>>,
    cancel: Arc<AtomicBool>,
    evt_tx: channel::Sender<WorkerEvt>,
    ctx: egui::Context,
) {
    let verified = move |res: Result<RedundantVerifyOutcome, String>| {
        let (out, error) = match res {
            Ok(out) => (out, None),
            Err(e) => (RedundantVerifyOutcome::default(), Some(e)),
        };
        WorkerEvt::RedundantVerified {
            job_id,
            redundant_paths: out.redundant_paths,
            verified_guards: out.verified_guards,
            group_count: out.group_count,
            error,
        }
    };
    let failed = verified(Err("the check could not be completed".into()));
    spawn_reporting(
        "zf-ui-dup",
        WORKER_STACK_BYTES,
        (evt_tx, ctx),
        failed,
        move |send| {
            let res = verify_redundant_candidate_groups(&candidate_groups, &cancel);
            if !cancel.load(Ordering::Relaxed) {
                send(verified(res));
            }
        },
    );
}

#[inline]
fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let (hb, nb) = (haystack.as_bytes(), needle.as_bytes());
    nb.is_empty() || hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb))
}

#[inline]
fn is_daemon_busy_or_refused(err: &str) -> bool {
    contains_ascii_ci(err, "busy")
        || contains_ascii_ci(err, "permission denied")
        || contains_ascii_ci(err, "requires root")
}

#[allow(clippy::large_enum_variant)]
#[cfg_attr(not(unix), allow(dead_code))]
enum DaemonCall {
    Ok(Response),
    TimeoutOrIo,
    Unreachable,
    ConnectFailed(String),
    /// The caller gave up waiting; it checks the same condition again before reporting anything.
    Cancelled,
}

/// `zenfindd` listens on a Unix socket, so elsewhere every search reads the saved index file.
#[cfg(not(unix))]
fn send_request(_: &Path, _: &Request, _: Duration) -> std::io::Result<Response> {
    Err(std::io::ErrorKind::NotFound.into())
}

#[cfg(not(unix))]
fn call_daemon(_: &Path, _: &Request, _: Duration) -> DaemonCall {
    DaemonCall::Unreachable
}

#[cfg(not(unix))]
fn call_daemon_cancellable(
    _: &Path,
    _: &Request,
    _: Duration,
    cancel: &dyn Fn() -> bool,
) -> DaemonCall {
    if cancel() {
        DaemonCall::Cancelled
    } else {
        DaemonCall::Unreachable
    }
}

#[cfg(unix)]
fn call_daemon(sock: &Path, req: &Request, timeout: Duration) -> DaemonCall {
    let mut stream = match std::os::unix::net::UnixStream::connect(sock) {
        Ok(s) => s,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            return DaemonCall::Unreachable;
        }
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::Interrupted
            ) =>
        {
            return DaemonCall::TimeoutOrIo;
        }
        Err(e) => return DaemonCall::ConnectFailed(e.to_string()),
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    if zenfind_core::protocol::write_frame(&mut stream, req).is_err() {
        return DaemonCall::TimeoutOrIo;
    }
    zenfind_core::protocol::read_frame(&mut stream).map_or(DaemonCall::TimeoutOrIo, DaemonCall::Ok)
}

/// [`call_daemon`] that hangs up as soon as `cancel()` turns true.
#[cfg(unix)]
fn call_daemon_cancellable(
    sock: &Path,
    req: &Request,
    timeout: Duration,
    cancel: &dyn Fn() -> bool,
) -> DaemonCall {
    use std::io::ErrorKind;
    match send_request_cancellable(sock, req, timeout, cancel) {
        Ok(resp) => DaemonCall::Ok(resp),
        Err(_) if cancel() => DaemonCall::Cancelled,
        Err(e) => match e.kind() {
            ErrorKind::NotFound | ErrorKind::ConnectionRefused => DaemonCall::Unreachable,
            ErrorKind::PermissionDenied => DaemonCall::ConnectFailed(e.to_string()),
            _ => DaemonCall::TimeoutOrIo,
        },
    }
}

enum RpcOutcome<T> {
    Live(Result<T, String>),
    Mmap {
        val: T,
        source: ResultSource,
        entries: u64,
    },
    BusyDeferred,
    BusyNoIndex,
    NoIndex,
}

fn reply_or_mmap<T>(
    cache: &SharedIndexCache,
    reply: DaemonCall,
    allow_mmap_on_busy: bool,
    extract: impl FnOnce(Response) -> Option<T>,
    compute: impl FnOnce(&MmapIndex) -> T,
) -> RpcOutcome<T> {
    let daemon_busy = match reply {
        DaemonCall::Ok(Response::Error(err)) if is_daemon_busy_or_refused(&err) => {
            contains_ascii_ci(&err, "busy")
        }
        DaemonCall::Ok(Response::Error(err)) => {
            cache.clear();
            return RpcOutcome::Live(Err(err));
        }
        DaemonCall::Ok(resp) => match extract(resp) {
            Some(val) => {
                cache.clear();
                return RpcOutcome::Live(Ok(val));
            }
            None => false,
        },
        DaemonCall::Cancelled => return RpcOutcome::BusyDeferred,
        DaemonCall::TimeoutOrIo => true,
        DaemonCall::Unreachable | DaemonCall::ConnectFailed(_) => false,
    };
    if daemon_busy && !allow_mmap_on_busy {
        return RpcOutcome::BusyDeferred;
    }
    match cache.with_index(&preferred_index_path(), |idx| {
        let source = ResultSource::OfflineIndex {
            built_unix_sec: idx.header.built_unix_sec,
        };
        let entries = idx.entry_count() as u64;
        RpcOutcome::Mmap {
            val: compute(idx),
            source,
            entries,
        }
    }) {
        Ok(out) => out,
        Err(_) if daemon_busy => RpcOutcome::BusyNoIndex,
        Err(_) => RpcOutcome::NoIndex,
    }
}

const BUSY_NO_INDEX_MSG: &str = "Live daemon is busy and no local index snapshot is available yet";

enum QueryOutcome {
    Ok(SearchResponse, ResultSource),
    BusyDeferred,
    Err {
        error: Option<String>,
        source: ResultSource,
        indexed_total: u64,
    },
}

fn exec_query_daemon_or_mmap(
    cache: &SharedIndexCache,
    query: &str,
    modes: QueryModes,
    opts: SearchOptions,
    timeout: Duration,
    allow_mmap_on_busy: bool,
    cancelled: &dyn Fn() -> bool,
) -> QueryOutcome {
    let req = Request::QueryRawHits(QueryParams::new(query, modes, &opts));
    let reply = call_daemon_cancellable(&preferred_socket_path(), &req, timeout, cancelled);
    match reply_or_mmap(
        cache,
        reply,
        allow_mmap_on_busy,
        |r| match r {
            Response::Query(q) => Some(Ok(q)),
            _ => None,
        },
        |idx| {
            let parsed = ParsedQuery::parse_with_modes(query, modes);
            if let Some(err) = parsed.error {
                Err(err)
            } else {
                Ok(execute_mmap_search(idx, &parsed, &opts))
            }
        },
    ) {
        RpcOutcome::Live(Ok(Ok(q))) => QueryOutcome::Ok(q, ResultSource::LiveDaemon),
        RpcOutcome::Live(Err(e) | Ok(Err(e))) => QueryOutcome::Err {
            error: Some(e),
            source: ResultSource::LiveDaemon,
            indexed_total: 0,
        },
        RpcOutcome::Mmap {
            val: Ok(q), source, ..
        } => QueryOutcome::Ok(q, source),
        RpcOutcome::Mmap {
            val: Err(e),
            source,
            entries,
        } => QueryOutcome::Err {
            error: Some(e),
            source,
            indexed_total: entries,
        },
        RpcOutcome::BusyDeferred => QueryOutcome::BusyDeferred,
        RpcOutcome::BusyNoIndex => QueryOutcome::Err {
            error: Some(BUSY_NO_INDEX_MSG.into()),
            source: ResultSource::LiveDaemon,
            indexed_total: 0,
        },
        RpcOutcome::NoIndex => QueryOutcome::Err {
            error: None,
            source: ResultSource::NoIndex,
            indexed_total: 0,
        },
    }
}

fn fetch_dir_stats(
    cache: &SharedIndexCache,
    root_dir: &str,
    include_hidden: bool,
    skip_ignored: bool,
    top_n: usize,
    timeout: Duration,
    cancelled: &dyn Fn() -> bool,
) -> (Result<DirStats, String>, ResultSource) {
    match fetch_dir_stats_opts(
        cache,
        root_dir,
        include_hidden,
        skip_ignored,
        top_n,
        timeout,
        true,
        cancelled,
    ) {
        Some(pair) => pair,
        None => (Err(BUSY_NO_INDEX_MSG.into()), ResultSource::LiveDaemon),
    }
}

#[allow(clippy::too_many_arguments)]
fn fetch_dir_stats_opts(
    cache: &SharedIndexCache,
    root_dir: &str,
    include_hidden: bool,
    skip_ignored: bool,
    top_n: usize,
    timeout: Duration,
    allow_mmap_on_busy: bool,
    cancelled: &dyn Fn() -> bool,
) -> Option<(Result<DirStats, String>, ResultSource)> {
    let req = Request::Stats {
        root_dir: root_dir.to_string(),
        include_hidden,
        skip_ignored,
        top_n,
    };
    let reply = call_daemon_cancellable(&preferred_socket_path(), &req, timeout, cancelled);
    match reply_or_mmap(
        cache,
        reply,
        allow_mmap_on_busy,
        |r| match r {
            Response::Stats(st) => Some(Ok(st)),
            _ => None,
        },
        |idx| compute_dir_stats(idx, root_dir, include_hidden, skip_ignored, top_n),
    ) {
        RpcOutcome::Live(Ok(res)) => Some((res, ResultSource::LiveDaemon)),
        RpcOutcome::Live(Err(e)) => Some((Err(e), ResultSource::LiveDaemon)),
        RpcOutcome::Mmap { val, source, .. } => Some((val, source)),
        RpcOutcome::BusyDeferred => None,
        RpcOutcome::BusyNoIndex => Some((Err(BUSY_NO_INDEX_MSG.into()), ResultSource::LiveDaemon)),
        RpcOutcome::NoIndex => Some((Err("No index loaded yet".into()), ResultSource::NoIndex)),
    }
}

/// Validates regex syntax using the engine's real `RegexBuilder`, handling quoted
/// `regex:"^(my notes)"` tokens cleanly!
pub fn validate_query_syntax(raw_user_query: &str, modes: QueryModes) -> Option<String> {
    let trimmed = raw_user_query.trim();
    if trimmed.is_empty() {
        return None;
    }
    if modes.regex_mode {
        return compile_regex_check(trimmed).err();
    }
    extract_regex_tokens(trimmed)
        .into_iter()
        .filter(|p| !p.is_empty())
        .find_map(|pat| compile_regex_check(&pat).err())
}

pub fn compile_regex_check(pat: &str) -> Result<(), String> {
    if pat.len() > 8_192 {
        return Err("Regular expression exceeds 8 KB pattern limit".into());
    }
    regex::bytes::RegexBuilder::new(pat)
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .build()
        .map(|_| ())
        .map_err(|e| {
            let full = e.to_string();
            if contains_ascii_ci(&full, "compiledtoobig")
                || contains_ascii_ci(&full, "exceeds size limit")
            {
                return "Pattern exceeds 1 MB state limit — try [A-Za-z0-9_] instead of \\w or a smaller {m,n} repeat"
                    .into();
            }
            full.lines()
                .last()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Invalid regular expression")
                .to_string()
        })
}

/// `zrg` runs content patterns and has Unicode tables (`\p{Greek}`) that this build of `regex` lacks,
/// so an error about those does not make the pattern invalid.
fn check_content_pattern(pat: &str) -> Result<(), String> {
    compile_regex_check(pat).or_else(|e| {
        if e.contains("Unicode") {
            Ok(())
        } else {
            Err(e)
        }
    })
}

fn extract_regex_tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let tok_start = i;
        let mut in_quotes = false;
        while i < bytes.len() {
            if bytes[i] == b'"' {
                in_quotes = !in_quotes;
            } else if !in_quotes && bytes[i].is_ascii_whitespace() {
                break;
            }
            i += 1;
        }
        if let Some(raw_pat) = s[tok_start..i]
            .strip_prefix("!regex:")
            .or_else(|| s[tok_start..i].strip_prefix("regex:"))
        {
            let unquoted = raw_pat
                .strip_prefix('"')
                .and_then(|r| r.strip_suffix('"'))
                .unwrap_or(raw_pat);
            out.push(unquoted.to_string());
        }
    }
    out
}

fn empty_search_response(indexed_total: u64) -> SearchResponse {
    SearchResponse {
        total_matches: 0,
        elapsed_us: 0,
        indexed_total,
        hits: Vec::new(),
    }
}

fn run_search_loop(
    rx: channel::Receiver<SearchJob>,
    tx: channel::Sender<WorkerEvt>,
    ctx: egui::Context,
    latest_seq: Arc<AtomicU64>,
    cache: SharedIndexCache,
) {
    let panic_meta = Some((
        WorkerKind::Search,
        "Search worker recovered from an internal error",
    ));
    while let Ok(mut job) = rx.recv() {
        while let Ok(next) = rx.try_recv() {
            if job.append || next.append {
                run_guarded_job(job.seq, &latest_seq, panic_meta, &tx, &ctx, || {
                    handle_search_job(job, &cache, &tx, &ctx, &latest_seq);
                });
            }
            job = next;
        }
        run_guarded_job(job.seq, &latest_seq, panic_meta, &tx, &ctx, || {
            handle_search_job(job, &cache, &tx, &ctx, &latest_seq);
        });
    }
}

fn handle_search_job(
    job: SearchJob,
    cache: &SharedIndexCache,
    tx: &channel::Sender<WorkerEvt>,
    ctx: &egui::Context,
    latest_seq: &AtomicU64,
) {
    let cancelled = || job.seq < latest_seq.load(Ordering::Acquire);
    let timeout = if job.is_heavy_dupe {
        Duration::from_secs(10)
    } else if job.background_refresh {
        Duration::from_secs(3)
    } else {
        Duration::from_millis(900)
    };
    let outcome = exec_query_daemon_or_mmap(
        cache,
        &job.query,
        job.modes,
        SearchOptions {
            sort: job.sort,
            limit: job.limit,
            offset: job.offset,
            include_hidden: job.include_hidden,
            skip_ignored: job.skip_ignored,
        },
        timeout,
        !job.background_refresh,
        &cancelled,
    );
    if cancelled() {
        return;
    }
    let evt = match outcome {
        QueryOutcome::Ok(response, source) => WorkerEvt::SearchResult {
            seq: job.seq,
            append: job.append,
            background_refresh: job.background_refresh,
            response,
            source,
        },
        QueryOutcome::BusyDeferred => WorkerEvt::BackgroundRefreshDeferred {
            seq: job.seq,
            is_stats: false,
        },
        QueryOutcome::Err {
            error: Some(message),
            source,
            indexed_total,
        } => WorkerEvt::SearchError {
            seq: job.seq,
            append: job.append,
            background_refresh: job.background_refresh,
            source,
            indexed_total,
            message,
        },
        QueryOutcome::Err {
            error: None,
            source,
            indexed_total,
        } if job.append || job.background_refresh => WorkerEvt::SearchError {
            seq: job.seq,
            append: job.append,
            background_refresh: job.background_refresh,
            source,
            indexed_total,
            message: "Index unavailable during refresh".into(),
        },
        QueryOutcome::Err {
            error: None,
            source,
            indexed_total,
        } => WorkerEvt::SearchResult {
            seq: job.seq,
            append: false,
            background_refresh: false,
            response: empty_search_response(indexed_total),
            source,
        },
    };
    emit(tx, ctx, evt);
}

fn handle_stats_job(
    job: StatsJob,
    cache: &SharedIndexCache,
    tx: &channel::Sender<WorkerEvt>,
    ctx: &egui::Context,
    latest_seq: &AtomicU64,
) {
    let cancelled = || job.seq < latest_seq.load(Ordering::Acquire);
    let stats = fetch_dir_stats_opts(
        cache,
        &job.root_dir,
        job.include_hidden,
        job.skip_ignored,
        16,
        Duration::from_secs(4),
        !job.background,
        &cancelled,
    );
    if cancelled() {
        return;
    }
    let evt = match stats {
        Some((result, source)) => WorkerEvt::StatsResult {
            seq: job.seq,
            result,
            source,
        },
        None => WorkerEvt::BackgroundRefreshDeferred {
            seq: job.seq,
            is_stats: true,
        },
    };
    emit(tx, ctx, evt);
}

/// Preview supervisor: delegates blocking filesystem reads to an inner reader thread
/// with a 3-second timeout so hung NFS/FUSE mounts never stall subsequent previews.
const MAX_PREVIEW_THREADS: usize = 2;
const MAX_DETACHED_PREVIEW_THREADS: usize = 6;
const PREVIEW_JOB_TIMEOUT: Duration =
    Duration::from_secs(if cfg!(debug_assertions) { 15 } else { 3 });

type PreviewReaderResult = Result<(LoadedPreview, Option<egui::ColorImage>), ()>;

struct PreviewDone {
    worker_id: u64,
    seq: u64,
    path: String,
    focus_line: Option<usize>,
    canceled: bool,
    outcome: PreviewReaderResult,
}

struct InFlightPreview {
    worker_id: u64,
    seq: u64,
    started_at: Instant,
    detached: bool,
}

fn promote_timed_out_preview_slots(in_flight: &mut [InFlightPreview]) {
    for slot in in_flight {
        if !slot.detached && slot.started_at.elapsed() >= PREVIEW_JOB_TIMEOUT {
            slot.detached = true;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_or_queue_preview(
    job: PreviewJob,
    cache: &SharedIndexCache,
    in_flight: &mut Vec<InFlightPreview>,
    next_worker_id: &mut u64,
    done_tx: &channel::Sender<PreviewDone>,
    evt_tx: &channel::Sender<WorkerEvt>,
    ctx: &egui::Context,
    active_cancel: &mut Option<Arc<AtomicBool>>,
    current_target: &mut Option<(PreviewJob, Instant)>,
    pending_job: &mut Option<PreviewJob>,
) {
    promote_timed_out_preview_slots(in_flight);
    let active_count = in_flight.iter().filter(|s| !s.detached).count();
    let can_spawn =
        active_count < MAX_PREVIEW_THREADS && in_flight.len() < MAX_DETACHED_PREVIEW_THREADS;
    if !can_spawn {
        *current_target = Some((job.clone(), Instant::now()));
        *pending_job = Some(job);
        return;
    }

    let worker_id = *next_worker_id;
    *next_worker_id += 1;
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_bg = Arc::clone(&cancel);
    let cache_bg = cache.clone();
    let done_bg = done_tx.clone();
    let job_bg = job.clone();

    if spawn_preview_worker_thread("zf-ui-prev-io", move || {
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            load_preview(&job_bg.path, job_bg.focus_line, &cancel_bg, |dir| {
                fetch_dir_stats(
                    &cache_bg,
                    dir,
                    job_bg.include_hidden,
                    job_bg.skip_ignored,
                    8,
                    Duration::from_millis(800),
                    &|| cancel_bg.load(Ordering::Relaxed),
                )
                .0
                .ok()
            })
        }))
        .map_err(|_| ());
        let canceled = cancel_bg.load(Ordering::Relaxed);
        let _ = done_bg.send(PreviewDone {
            worker_id,
            seq: job_bg.seq,
            path: job_bg.path,
            focus_line: job_bg.focus_line,
            canceled,
            outcome,
        });
    }) {
        let now = Instant::now();
        in_flight.push(InFlightPreview {
            worker_id,
            seq: job.seq,
            started_at: now,
            detached: false,
        });
        *active_cancel = Some(cancel);
        *current_target = Some((job, now));
        *pending_job = None;
    } else {
        *current_target = None;
        emit(
            evt_tx,
            ctx,
            WorkerEvt::WorkerPanic {
                kind: WorkerKind::Preview,
                seq: job.seq,
                message: "Failed to start preview worker thread".into(),
            },
        );
    }
}

fn run_preview_supervisor(
    rx: channel::Receiver<PreviewJob>,
    tx: channel::Sender<WorkerEvt>,
    ctx: egui::Context,
    latest_seq: Arc<AtomicU64>,
    cache: SharedIndexCache,
) {
    let (done_tx, done_rx) = channel::unbounded::<PreviewDone>();
    let mut in_flight: Vec<InFlightPreview> = Vec::with_capacity(MAX_DETACHED_PREVIEW_THREADS);
    let mut next_worker_id = 1u64;
    let mut active_cancel: Option<Arc<AtomicBool>> = None;
    let mut current_target: Option<(PreviewJob, Instant)> = None;
    let mut pending_job: Option<PreviewJob> = None;

    loop {
        let mut next_wait: Option<Duration> = current_target
            .as_ref()
            .map(|(_, started)| PREVIEW_JOB_TIMEOUT.saturating_sub(started.elapsed()));
        for slot in in_flight.iter().filter(|s| !s.detached) {
            let rem = PREVIEW_JOB_TIMEOUT.saturating_sub(slot.started_at.elapsed());
            next_wait = Some(next_wait.map_or(rem, |cur| cur.min(rem)));
        }
        let timeout_rx = next_wait.map_or_else(channel::never, channel::after);

        channel::select! {
            recv(rx) -> msg => {
                let Ok(mut newest) = msg else { break };
                while let Ok(next) = rx.try_recv() {
                    newest = next;
                }
                if let Some(old_cancel) = active_cancel.take() {
                    old_cancel.store(true, Ordering::Relaxed);
                }
                pending_job = None;
                current_target = None;
                if newest.seq >= latest_seq.load(Ordering::Acquire) {
                    dispatch_or_queue_preview(
                        newest,
                        &cache,
                        &mut in_flight,
                        &mut next_worker_id,
                        &done_tx,
                        &tx,
                        &ctx,
                        &mut active_cancel,
                        &mut current_target,
                        &mut pending_job,
                    );
                }
            }
            recv(done_rx) -> msg => {
                let Ok(done) = msg else { continue };
                in_flight.retain(|s| s.worker_id != done.worker_id);
                if let Some(next_job) = pending_job.take() {
                    if next_job.seq >= latest_seq.load(Ordering::Acquire) {
                        dispatch_or_queue_preview(
                            next_job,
                            &cache,
                            &mut in_flight,
                            &mut next_worker_id,
                            &done_tx,
                            &tx,
                            &ctx,
                            &mut active_cancel,
                            &mut current_target,
                            &mut pending_job,
                        );
                    } else {
                        current_target = None;
                    }
                }
                if !done.canceled
                    && current_target.as_ref().is_some_and(|(j, _)| j.seq == done.seq)
                {
                    current_target = None;
                    active_cancel = None;
                    if done.seq >= latest_seq.load(Ordering::Acquire) {
                        match done.outcome {
                            Ok((loaded, image)) => emit(
                                &tx,
                                &ctx,
                                WorkerEvt::PreviewLoaded {
                                    seq: done.seq,
                                    path: done.path,
                                    focus_line: done.focus_line,
                                    loaded,
                                    image,
                                },
                            ),
                            Err(()) => emit(
                                &tx,
                                &ctx,
                                WorkerEvt::WorkerPanic {
                                    kind: WorkerKind::Preview,
                                    seq: done.seq,
                                    message: "Preview worker recovered from an internal error"
                                        .into(),
                                },
                            ),
                        }
                    }
                }
            }
            recv(timeout_rx) -> _ => {
                promote_timed_out_preview_slots(&mut in_flight);
                let active_count = in_flight.iter().filter(|s| !s.detached).count();
                if active_count < MAX_PREVIEW_THREADS
                    && in_flight.len() < MAX_DETACHED_PREVIEW_THREADS
                    && let Some(next_job) = pending_job.take()
                {
                    if next_job.seq >= latest_seq.load(Ordering::Acquire) {
                        dispatch_or_queue_preview(
                            next_job,
                            &cache,
                            &mut in_flight,
                            &mut next_worker_id,
                            &done_tx,
                            &tx,
                            &ctx,
                            &mut active_cancel,
                            &mut current_target,
                            &mut pending_job,
                        );
                    } else {
                        current_target = None;
                    }
                    continue;
                }
                if current_target
                    .as_ref()
                    .is_some_and(|(_, started)| started.elapsed() >= PREVIEW_JOB_TIMEOUT)
                    && let Some((timed_out, _)) = current_target.take()
                {
                    for slot in &mut in_flight {
                        if slot.seq == timed_out.seq {
                            slot.detached = true;
                        }
                    }
                    if let Some(old_cancel) = active_cancel.take() {
                        old_cancel.store(true, Ordering::Relaxed);
                    }
                    pending_job = None;
                    if timed_out.seq >= latest_seq.load(Ordering::Acquire) {
                        emit(
                            &tx,
                            &ctx,
                            WorkerEvt::PreviewLoaded {
                                seq: timed_out.seq,
                                path: timed_out.path,
                                focus_line: timed_out.focus_line,
                                loaded: LoadedPreview {
                                    meta: PreviewMeta::default(),
                                    body: PreviewBody::Special(
                                        "Preview timed out after 3 seconds (file or drive busy)."
                                            .into(),
                                    ),
                                },
                                image: None,
                            },
                        );
                    }
                }
            }
        }
    }
}

fn handle_content_job(
    job: ContentJob,
    cache: &SharedIndexCache,
    tx: &channel::Sender<WorkerEvt>,
    ctx: &egui::Context,
    latest_seq: &AtomicU64,
) {
    if job.is_regex
        && let Err(e) = check_content_pattern(&job.pattern)
    {
        emit(
            tx,
            ctx,
            WorkerEvt::ContentResult {
                seq: job.seq,
                result: Err(format!("Invalid pattern: {e}")),
            },
        );
        return;
    }
    let effective_pattern = if job.is_regex {
        job.pattern.clone()
    } else {
        regex::escape(&job.pattern)
    };
    let req = Request::ContentSearch {
        query: job.query.clone(),
        modes: job.modes,
        pattern: effective_pattern.clone(),
        case_sensitive: job.modes.match_case,
        max_files: CONTENT_MAX_FILES,
        max_hits: CONTENT_MAX_HITS,
        max_hits_per_file: Some(CONTENT_MAX_HITS_PER_FILE),
        include_hidden: job.include_hidden,
        skip_ignored: job.skip_ignored,
    };
    // A newer search, clearing the pattern, or Stop all advance `latest_seq`.
    let seq = job.seq;
    let cancelled = || seq < latest_seq.load(Ordering::Acquire);
    let reply = call_daemon_cancellable(
        &preferred_socket_path(),
        &req,
        Duration::from_secs(12),
        &cancelled,
    );
    if cancelled() {
        return;
    }
    let result = match reply_or_mmap(
        cache,
        reply,
        true,
        |r| match r {
            Response::Content(c) => Some(Ok(c)),
            _ => None,
        },
        |idx| {
            let parsed = ParsedQuery::parse_with_modes(&job.query, job.modes);
            search_indexed_contents_cancellable(
                idx,
                None,
                &parsed,
                &effective_pattern,
                job.modes.match_case,
                job.include_hidden,
                job.skip_ignored,
                CONTENT_MAX_FILES,
                CONTENT_MAX_HITS_PER_FILE,
                CONTENT_MAX_HITS,
                &cancelled,
            )
            .map_err(|e| e.to_string())
        },
    ) {
        RpcOutcome::Live(Ok(res)) | RpcOutcome::Mmap { val: res, .. } => res,
        RpcOutcome::Live(Err(e)) => Err(e),
        RpcOutcome::BusyDeferred | RpcOutcome::BusyNoIndex => {
            Err("Index is busy — try again in a moment".into())
        }
        RpcOutcome::NoIndex => Err("No index loaded yet".into()),
    };
    if !cancelled() {
        emit(tx, ctx, WorkerEvt::ContentResult { seq, result });
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct StatusSnapshotSig {
    daemon: Option<(u32, u64, u64, usize, i64, u64, bool)>,
    watcher: Option<(bool, usize, usize, bool, bool, bool)>,
    watch_source: String,
    daemon_busy: bool,
    offline: (u64, i64),
}

impl StatusSnapshotSig {
    fn from_snapshot(
        daemon: Option<&DaemonStatus>,
        daemon_busy: bool,
        offline_entries: u64,
        offline_built_sec: i64,
    ) -> Self {
        let Some(d) = daemon else {
            return Self {
                daemon_busy,
                offline: (offline_entries, offline_built_sec),
                ..Self::default()
            };
        };
        let w = &d.watcher;
        Self {
            daemon: Some((
                d.pid,
                d.entry_count,
                d.dir_count,
                d.live_delta_entries / 64,
                d.built_unix_sec,
                d.build_generation,
                d.indexing_in_progress,
            )),
            watcher: Some((
                w.active,
                w.watched_dirs,
                w.watch_cap,
                w.watch_cap_hit,
                w.arming,
                w.needs_reconcile,
            )),
            watch_source: w.watch_limit_source.clone(),
            daemon_busy,
            offline: (0, 0),
        }
    }
}

struct StatusPoller {
    cache: SharedIndexCache,
    tx: channel::Sender<WorkerEvt>,
    ctx: egui::Context,
    last_sig: Option<StatusSnapshotSig>,
    unchanged_ticks: u32,
    indexing_fast: bool,
    daemon_reindex_watch_until: Option<Instant>,
}

impl StatusPoller {
    fn emit(&self, evt: WorkerEvt) {
        emit(&self.tx, &self.ctx, evt);
    }

    fn poll(&mut self, sock: &Path, idx_path: &Path, force_emit: bool) {
        let (daemon, daemon_busy) =
            match call_daemon(sock, &Request::Status, Duration::from_millis(800)) {
                DaemonCall::Ok(Response::Status(s)) => {
                    self.cache.clear();
                    (Some(s), false)
                }
                DaemonCall::Ok(Response::Error(err)) if contains_ascii_ci(&err, "busy") => {
                    (None, true)
                }
                DaemonCall::TimeoutOrIo => (None, true),
                _ => (None, false),
            };
        let (offline_entries, offline_built_sec) = if daemon.is_none() && !daemon_busy {
            MmapIndex::read_header_meta(idx_path).map_or((0, 0), |(h, _)| {
                (u64::from(h.entry_count), h.built_unix_sec)
            })
        } else {
            (0, 0)
        };

        let prev_gen = self.last_sig.as_ref().and_then(|s| s.daemon.map(|t| t.5));
        let gen_advanced =
            prev_gen.is_some_and(|pg| daemon.as_ref().is_some_and(|d| d.build_generation != pg));
        let reindex_watch_active = if let Some(until) = self.daemon_reindex_watch_until {
            if daemon.as_ref().is_some_and(|d| d.indexing_in_progress)
                || gen_advanced
                || Instant::now() > until
            {
                self.daemon_reindex_watch_until = None;
                false
            } else {
                true
            }
        } else {
            false
        };
        self.indexing_fast = reindex_watch_active
            || daemon
                .as_ref()
                .is_some_and(|d| d.indexing_in_progress || d.watcher.arming);
        let sig = StatusSnapshotSig::from_snapshot(
            daemon.as_ref(),
            daemon_busy,
            offline_entries,
            offline_built_sec,
        );
        let changed = self.last_sig.as_ref() != Some(&sig);
        if changed {
            self.last_sig = Some(sig);
            self.unchanged_ticks = 0;
        } else {
            self.unchanged_ticks = self.unchanged_ticks.saturating_add(1);
        }
        if changed || force_emit || reindex_watch_active {
            self.emit(WorkerEvt::Status {
                daemon,
                daemon_busy,
                offline_entries,
                offline_built_sec,
            });
        }
    }
    fn handle_event(&mut self, evt: Option<StatusJob>, local_reindex: &Arc<AtomicU64>) {
        let sock = preferred_socket_path();
        let idx_path = preferred_index_path();
        match evt {
            None => self.poll(&sock, &idx_path, false),
            Some(StatusJob::Kick) => {
                let was_backed_off = self.unchanged_ticks >= 10;
                self.unchanged_ticks = 0;
                if was_backed_off || self.last_sig.is_none() {
                    self.poll(&sock, &idx_path, false);
                }
            }
            Some(StatusJob::Refresh) => {
                let is_initial = self.last_sig.is_none();
                self.unchanged_ticks = 0;
                self.poll(&sock, &idx_path, is_initial);
            }
            Some(StatusJob::SetWatchLimit(spec)) => {
                let parsed = match parse_watch_limit_spec(&spec) {
                    Ok(p) => p,
                    Err(e) => {
                        self.emit(WorkerEvt::WatchLimitUpdated {
                            ok: false,
                            message: format!("Invalid watch limit: {e}"),
                        });
                        return;
                    }
                };
                if let Err(e) = save_watch_limit_spec(&spec) {
                    self.emit(WorkerEvt::WatchLimitUpdated {
                        ok: false,
                        message: format!("Failed saving watch limit: {e}"),
                    });
                    return;
                }
                let req = Request::SetWatchLimit { spec: spec.clone() };
                let (ok, message) = match send_request(&sock, &req, Duration::from_secs(2)) {
                    Ok(Response::Ack(msg)) => {
                        self.cache.clear();
                        (true, msg)
                    }
                    Ok(Response::Error(err)) => (false, format!("Watch limit refused: {err}")),
                    Ok(_) => (true, format!("Saved watch limit ({spec})")),
                    Err(_) => {
                        let eff = resolve_watch_cap(
                            read_kernel_max_watches(),
                            zenfind_core::system_ram_mib(),
                            parsed,
                        );
                        let n = zenfind_core::format_count(eff as u64);
                        (
                            true,
                            format!("Saved watch limit ({n} folders; applies when zenfindd runs)"),
                        )
                    }
                };
                self.unchanged_ticks = 0;
                self.poll(&sock, &idx_path, true);
                self.emit(WorkerEvt::WatchLimitUpdated { ok, message });
            }
            Some(StatusJob::TrashPaths { paths, guards }) => {
                let failed = paths
                    .iter()
                    .map(|p| (p.clone(), "Moving to Trash stopped unexpectedly".into()))
                    .collect();
                spawn_reporting(
                    "zf-ui-trash",
                    WORKER_STACK_BYTES,
                    (self.tx.clone(), self.ctx.clone()),
                    WorkerEvt::TrashFinished(TrashOutcome {
                        moved: Vec::new(),
                        failed,
                    }),
                    move |send| {
                        let outcome = move_paths_to_trash_guarded(&paths, &guards);
                        send(WorkerEvt::TrashFinished(outcome));
                    },
                );
            }
            Some(StatusJob::TriggerReindex) => self.trigger_reindex(&sock, local_reindex),
        }
    }

    fn trigger_reindex(&mut self, sock: &Path, local_reindex: &Arc<AtomicU64>) {
        self.unchanged_ticks = 0;
        if is_test_action_intercept_enabled() {
            let _ = self.tx.send(WorkerEvt::ReindexStarted {
                message: "Indexing drives in background...".into(),
            });
            self.emit(WorkerEvt::ReindexFinished {
                ok: true,
                message: "Index refreshed".into(),
            });
            return;
        }
        let req = Request::Reindex {
            roots: Vec::new(),
            excludes: Vec::new(),
        };
        match call_daemon(sock, &req, Duration::from_secs(2)) {
            DaemonCall::Ok(Response::Ack(msg)) => {
                self.indexing_fast = true;
                self.daemon_reindex_watch_until = Some(Instant::now() + Duration::from_secs(10));
                self.emit(WorkerEvt::ReindexStarted { message: msg });
                return;
            }
            DaemonCall::Ok(Response::Error(err)) => {
                let message = if contains_ascii_ci(&err, "busy") {
                    "Search service busy; reindex not started".into()
                } else {
                    format!("Reindex refused: {err}")
                };
                self.emit(WorkerEvt::ReindexFinished { ok: false, message });
                return;
            }
            DaemonCall::TimeoutOrIo | DaemonCall::Ok(_) => {
                // Daemon socket is alive and busy: NEVER fall through to a competing local scan!
                self.emit(WorkerEvt::ReindexFinished {
                    ok: false,
                    message: "Search service busy; reindex not started".into(),
                });
                return;
            }
            DaemonCall::ConnectFailed(err) => {
                self.emit(WorkerEvt::ReindexFinished {
                    ok: false,
                    message: format!("Cannot connect to search service: {err}"),
                });
                return;
            }
            DaemonCall::Unreachable | DaemonCall::Cancelled => {}
        }
        if local_reindex
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let (tx_bg, ctx_bg, guard) = (self.tx.clone(), self.ctx.clone(), Arc::clone(local_reindex));
        if spawn_worker_thread("zf-ui-reindex", move || {
            let zf = find_sibling_binary(&format!("zf{}", std::env::consts::EXE_SUFFIX))
                .unwrap_or_else(|| PathBuf::from("zf"));
            let ok = Command::new(zf)
                .arg("--reindex")
                .stdin(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            guard.store(0, Ordering::Release);
            let message = if ok {
                "Index refreshed"
            } else {
                "Reindex failed; run zf --doctor for details"
            }
            .into();
            emit(&tx_bg, &ctx_bg, WorkerEvt::ReindexFinished { ok, message });
        }) {
            self.emit(WorkerEvt::ReindexStarted {
                message: "Building offline index in background...".into(),
            });
        } else {
            local_reindex.store(0, Ordering::Release);
            self.emit(WorkerEvt::ReindexFinished {
                ok: false,
                message: "Failed to start background reindex worker".into(),
            });
        }
    }
}

fn run_status_loop(
    rx: channel::Receiver<StatusJob>,
    tx: channel::Sender<WorkerEvt>,
    ctx: egui::Context,
    cache: SharedIndexCache,
) {
    let local_reindex_running = Arc::new(AtomicU64::new(0));
    let mut poller = StatusPoller {
        cache,
        tx,
        ctx,
        last_sig: None,
        unchanged_ticks: 0,
        indexing_fast: false,
        daemon_reindex_watch_until: None,
    };

    loop {
        let wait_dur = if poller.indexing_fast || local_reindex_running.load(Ordering::Acquire) != 0
        {
            Duration::from_secs(1)
        } else if poller.unchanged_ticks >= 10 {
            Duration::from_secs(10)
        } else {
            Duration::from_secs(3)
        };

        let next_evt = match rx.recv_timeout(wait_dur) {
            Ok(job) => Some(job),
            Err(channel::RecvTimeoutError::Timeout) => None,
            Err(channel::RecvTimeoutError::Disconnected) => break,
        };

        let _ = catch_unwind(AssertUnwindSafe(|| {
            poller.handle_event(next_evt, &local_reindex_running);
        }));
    }
}

fn handle_path_check_job(
    job: PathCheckJob,
    _cache: &SharedIndexCache,
    tx: &channel::Sender<WorkerEvt>,
    ctx: &egui::Context,
    _latest_seq: &AtomicU64,
) {
    let is_dir = Path::new(&job.path).is_dir();
    emit(
        tx,
        ctx,
        WorkerEvt::PathChecked {
            seq: job.seq,
            path: job.path,
            is_dir,
        },
    );
}

fn handle_folder_suggest_job(
    job: FolderSuggestJob,
    cache: &SharedIndexCache,
    tx: &channel::Sender<WorkerEvt>,
    ctx: &egui::Context,
    latest_seq: &AtomicU64,
) {
    let cancelled = || job.seq < latest_seq.load(Ordering::Acquire);
    let trimmed = job.needle.trim();
    if trimmed.is_empty() {
        emit(
            tx,
            ctx,
            WorkerEvt::FolderSuggestions {
                seq: job.seq,
                paths: Vec::new(),
            },
        );
        return;
    }

    let expanded = zenfind_core::index::expand_tilde(trimmed);
    let q_str = if (trimmed.starts_with('/') || trimmed.starts_with("~/"))
        && expanded.ends_with('/')
        && expanded.len() > 1
    {
        format!(
            "folder: parent:\"{}\"",
            expanded.trim_end_matches('/').replace('"', "\"\"")
        )
    } else if trimmed.starts_with('/') || trimmed.starts_with("~/") {
        format!("folder: path:\"{}\"", expanded.replace('"', "\"\""))
    } else {
        format!("folder: \"{}\"", trimmed.replace('"', "\"\""))
    };

    let mut paths: Vec<String> = match exec_query_daemon_or_mmap(
        cache,
        &q_str,
        QueryModes::default(),
        SearchOptions {
            sort: SortBy::Relevance,
            limit: 24,
            offset: 0,
            include_hidden: job.include_hidden,
            skip_ignored: job.skip_ignored,
        },
        Duration::from_millis(450),
        true,
        &cancelled,
    ) {
        QueryOutcome::Ok(resp, _) => resp.hits.into_iter().map(|h| h.path).collect(),
        QueryOutcome::BusyDeferred | QueryOutcome::Err { .. } => Vec::new(),
    };
    if cancelled() {
        return;
    }

    let typed = Path::new(expanded.as_ref());
    if typed.is_absolute() && typed.is_dir() {
        let clean_exact = if expanded.len() > 1 {
            expanded.trim_end_matches('/').to_string()
        } else {
            "/".into()
        };
        paths.retain(|p| p != &clean_exact);
        paths.insert(0, clean_exact);
    }
    paths.truncate(20);
    emit(
        tx,
        ctx,
        WorkerEvt::FolderSuggestions {
            seq: job.seq,
            paths,
        },
    );
}

/// Spawns the user's native desktop directory chooser (`kdialog` on KDE, `zenity` on GTK)
/// on a detached background thread when the user explicitly clicks `Browse…`.
pub fn spawn_native_folder_dialog(
    start_dir: Option<String>,
    evt_tx: channel::Sender<WorkerEvt>,
    ctx: egui::Context,
) {
    if is_test_action_intercept_enabled() {
        return;
    }
    let failed = WorkerEvt::ActionWarning("The folder window could not be opened".into());
    spawn_reporting(
        "zf-ui-dir-dialog",
        WORKER_STACK_BYTES,
        (evt_tx, ctx),
        failed,
        move |send| {
            let start = start_dir
                .filter(|s| !s.is_empty() && Path::new(s).is_dir())
                .or_else(|| {
                    zenfind_core::paths::home_dir().map(|p| p.to_string_lossy().into_owned())
                })
                .unwrap_or_else(|| "/".into());

            let run_picker = |bin: &str, args: &[&str]| -> Option<Option<String>> {
                let out = Command::new(bin)
                    .args(args)
                    .stdin(Stdio::null())
                    .output()
                    .ok()?;
                if !out.status.success() {
                    return Some(None);
                }
                // Only the line break the picker adds goes: folder names may end in spaces.
                let s = String::from_utf8_lossy(&out.stdout);
                let s = s.strip_suffix('\n').unwrap_or(&s).to_string();
                Some((!s.is_empty() && Path::new(&s).is_dir()).then_some(s))
            };

            let filename_arg = format!("--filename={}/", start.trim_end_matches('/'));
            let kd_args = [
                "--title",
                "Choose Folder to Search In",
                "--getexistingdirectory",
                &start,
            ];
            let zn_args = [
                "--file-selection",
                "--directory",
                "--title=Choose Folder to Search In",
                &filename_arg,
            ];
            let is_kde = std::env::var("XDG_CURRENT_DESKTOP")
                .unwrap_or_default()
                .to_ascii_uppercase()
                .contains("KDE");
            let (first, second) = if is_kde {
                (("kdialog", &kd_args[..]), ("zenity", &zn_args[..]))
            } else {
                (("zenity", &zn_args[..]), ("kdialog", &kd_args[..]))
            };

            match run_picker(first.0, first.1).or_else(|| run_picker(second.0, second.1)) {
                Some(Some(dir)) => send(WorkerEvt::FolderPicked(dir)),
                Some(None) => {}
                None => send(WorkerEvt::ActionWarning(
                    "Install kdialog or zenity to use Browse, or type any folder name above".into(),
                )),
            }
        },
    );
}

/// Looks up which of the usual folders exist below `home`, where one may be a hung network mount.
pub fn spawn_common_folders(home: String, evt_tx: channel::Sender<WorkerEvt>, ctx: egui::Context) {
    spawn_reporting(
        "zf-ui-home",
        WORKER_STACK_BYTES,
        (evt_tx, ctx),
        WorkerEvt::CommonFolders(Vec::new()),
        move |send| {
            let found = [
                ("Home", ""),
                ("Desktop", "/Desktop"),
                ("Downloads", "/Downloads"),
                ("Documents", "/Documents"),
                ("Projects", "/Projects"),
                ("workspace", "/workspace"),
                ("Pictures", "/Pictures"),
            ]
            .into_iter()
            .map(|(label, rel)| (label.to_string(), format!("{home}{rel}")))
            .filter(|(_, path)| Path::new(path).is_dir())
            .collect();
            send(WorkerEvt::CommonFolders(found));
        },
    );
}

/// Creates `name` in `dir` with `data`, adding a number when that name is taken. Never replaces a file,
/// and removes what it wrote if the disk fills up.
fn write_new_file(dir: &Path, name: &str, data: &[u8]) -> std::io::Result<PathBuf> {
    use std::io::Write;
    let (stem, ext) = name.rsplit_once('.').unwrap_or((name, "csv"));
    let mut n = 1;
    loop {
        let dest = if n == 1 {
            dir.join(name)
        } else {
            dir.join(format!("{stem}-{n}.{ext}"))
        };
        match std::fs::File::create_new(&dest) {
            Ok(mut file) => {
                return match file.write_all(data) {
                    Ok(()) => Ok(dest),
                    Err(e) => {
                        let _ = std::fs::remove_file(&dest);
                        Err(e)
                    }
                };
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 1_000 => n += 1,
            Err(e) => return Err(e),
        }
    }
}

/// Writes `csv` to `name` in the user's Downloads or Desktop folder. `what` words the confirmation.
pub fn spawn_export_csv(
    name: String,
    csv: String,
    what: String,
    evt_tx: channel::Sender<WorkerEvt>,
    ctx: egui::Context,
) {
    let failed = WorkerEvt::ExportFinished(Err("Export stopped unexpectedly".into()));
    spawn_reporting(
        "zf-ui-export",
        WORKER_STACK_BYTES,
        (evt_tx, ctx),
        failed,
        move |send| {
            send(WorkerEvt::ExportFinished(
                write_new_file(&resolve_export_dir(), &name, csv.as_bytes())
                    .map(|dest| (what, dest.to_string_lossy().into_owned()))
                    .map_err(|e| format!("Export failed: {e}")),
            ));
        },
    );
}

pub fn spawn_encode_clipboard_png(
    path: String,
    name: String,
    evt_tx: channel::Sender<WorkerEvt>,
    ctx: egui::Context,
) {
    let failed = WorkerEvt::ClipboardPngReady(Err("The image could not be copied".into()));
    spawn_reporting(
        "zf-ui-clip-png",
        PREVIEW_WORKER_STACK_BYTES,
        (evt_tx, ctx),
        failed,
        move |send| {
            let res = crate::preview::encode_image_file_as_png(&path).map(|bytes| (name, bytes));
            send(WorkerEvt::ClipboardPngReady(res));
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_patterns_may_use_unicode_tables_only_zrg_has() {
        for ok in [r"\p{Greek}+", r"\p{Lu}\w", r"(?i)caf\u{e9}", r"\bfn\b"] {
            assert_eq!(check_content_pattern(ok), Ok(()), "{ok}");
        }
        for bad in ["[a", "(", "a{3,1}"] {
            assert!(check_content_pattern(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_job_that_panics_still_reports_and_a_finished_one_reports_once() {
        let (tx, rx) = channel::unbounded();
        for crash in [true, false] {
            spawn_reporting(
                "zf-ui-test",
                WORKER_STACK_BYTES,
                (tx.clone(), egui::Context::default()),
                WorkerEvt::ActionWarning("failed".into()),
                move |send| {
                    assert!(!crash, "expected by this test");
                    send(WorkerEvt::ActionWarning("done".into()));
                },
            );
            let want = if crash { "failed" } else { "done" };
            match rx.recv_timeout(Duration::from_secs(10)) {
                Ok(WorkerEvt::ActionWarning(msg)) => assert_eq!(msg, want),
                _ => panic!("no report for crash={crash}"),
            }
        }
        drop(tx);
        assert!(rx.recv_timeout(Duration::from_secs(10)).is_err());
    }

    #[test]
    fn exports_never_replace_an_earlier_file() {
        let dir = zenfind_core::TestScratchDir::new("zf-ui-worker", "export");
        let first = write_new_file(&dir, "hits.csv", b"one").unwrap();
        let second = write_new_file(&dir, "hits.csv", b"two").unwrap();
        let (a, b) = (std::fs::read(&first), std::fs::read(&second));
        assert_eq!((a.unwrap(), b.unwrap()), (b"one".to_vec(), b"two".to_vec()));
        assert_eq!(second, dir.join("hits-2.csv"));
    }

    #[cfg(unix)]
    #[test]
    fn a_superseded_request_hangs_up_on_a_silent_daemon_and_skips_the_local_index() {
        let dir = zenfind_core::TestScratchDir::new("zf-ui-worker", "cancel");
        let sock = dir.join("d.sock");
        // Accepts connections into its backlog and never answers.
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let req = Request::Stats {
            root_dir: "/".into(),
            include_hidden: true,
            skip_ignored: false,
            top_n: 1,
        };
        let latest = AtomicU64::new(1);
        let started = Instant::now();
        let reply = thread::scope(|s| {
            s.spawn(|| {
                thread::sleep(Duration::from_millis(60));
                latest.store(2, Ordering::Release);
            });
            call_daemon_cancellable(&sock, &req, Duration::from_secs(10), &|| {
                1 < latest.load(Ordering::Acquire)
            })
        });
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(matches!(reply, DaemonCall::Cancelled));
        let outcome = reply_or_mmap(
            &SharedIndexCache::default(),
            reply,
            true,
            |_| None::<()>,
            |_| unreachable!("a superseded request must not search the local index"),
        );
        assert!(matches!(outcome, RpcOutcome::BusyDeferred));
    }

    #[test]
    fn timed_out_preview_slots_detach_without_starving_fresh_local_previews() {
        let stalled_since = Instant::now() - PREVIEW_JOB_TIMEOUT - Duration::from_millis(50);
        let mut slots = vec![
            InFlightPreview {
                worker_id: 1,
                seq: 1,
                started_at: stalled_since,
                detached: false,
            },
            InFlightPreview {
                worker_id: 2,
                seq: 2,
                started_at: stalled_since,
                detached: false,
            },
        ];

        promote_timed_out_preview_slots(&mut slots);
        let active_threads = slots.iter().filter(|s| !s.detached).count();
        assert_eq!(active_threads, 0);
        assert!(active_threads < MAX_PREVIEW_THREADS);
        assert!(slots.len() < MAX_DETACHED_PREVIEW_THREADS);
    }
}
