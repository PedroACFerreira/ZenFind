//! Five-thread isolated background worker pool (`zf-ui-search`, `zf-ui-stats`, `zf-ui-preview`,
//! `zf-ui-content`, `zf-ui-status`):
//! - Dedicated `stats` thread so whole-disk Storage stats never block interactive typing
//! - Extended daemon timeout for `dupe:` / `sizedupe:` + explicit `OfflineIndex` provenance
//! - Real `regex::RegexBuilder` validation with quote-aware `regex:` parsing
//! - 3s hung-mount preview supervisor that isolates stalled drives and spawns a fresh reader
//! - Non-blocking Trash execution and cancellable SHA-256 verification.

use std::os::unix::net::UnixStream;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use crossbeam_channel as channel;
use eframe::egui;
use zenfind_core::paths::{find_sibling_binary, preferred_index_path, preferred_socket_path};
use zenfind_core::protocol::{DaemonStatus, LocalIndexCache, Request, Response};
use zenfind_core::query::{ParsedQuery, QueryModes, SortBy};
use zenfind_core::search::{
    DirStats, SearchOptions, SearchResponse, compute_dir_stats, execute_mmap_search,
};
use zenfind_core::zengrep::{ContentSearchResult, search_indexed_contents};

use crate::desktop::{
    TrashOutcome, compute_file_sha256_cancellable, is_test_action_intercept_enabled,
    move_paths_to_trash,
};
use crate::preview::{LoadedPreview, PreviewBody, PreviewMeta, load_preview};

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
    pub is_heavy_dupe: bool,
    pub include_hidden: bool,
    pub skip_ignored: bool,
}

pub struct StatsJob {
    pub seq: u64,
    pub root_dir: String,
    pub include_hidden: bool,
    pub skip_ignored: bool,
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

pub enum StatusJob {
    Refresh,
    TriggerReindex,
    TrashPaths(Vec<String>),
}

pub enum WorkerEvt {
    SearchResult {
        seq: u64,
        append: bool,
        response: SearchResponse,
        source: ResultSource,
        query_error: Option<String>,
    },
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
    },
    HashComputed {
        job_id: u64,
        key: (String, u64, i64),
        result: Result<(u64, String), String>,
    },
    HashCached {
        key: (String, u64, i64),
        hex: String,
    },
    CompareComputed {
        job_id: u64,
        paths: Vec<String>,
        summary: String,
        identical: bool,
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
    ActionWarning(String),
    WorkerPanic {
        kind: WorkerKind,
        seq: u64,
        message: String,
    },
}

pub struct WorkerPool {
    pub search_tx: channel::Sender<SearchJob>,
    pub stats_tx: channel::Sender<StatsJob>,
    pub preview_tx: channel::Sender<PreviewJob>,
    pub content_tx: channel::Sender<ContentJob>,
    pub status_tx: channel::Sender<StatusJob>,
    pub evt_tx: channel::Sender<WorkerEvt>,
    pub evt_rx: channel::Receiver<WorkerEvt>,
    pub latest_search_seq: Arc<AtomicU64>,
    pub latest_stats_seq: Arc<AtomicU64>,
    pub latest_preview_seq: Arc<AtomicU64>,
    pub latest_content_seq: Arc<AtomicU64>,
}

impl WorkerPool {
    pub fn spawn(ctx: egui::Context) -> Self {
        let (search_tx, search_rx) = channel::unbounded();
        let (stats_tx, stats_rx) = channel::unbounded();
        let (preview_tx, preview_rx) = channel::unbounded();
        let (content_tx, content_rx) = channel::unbounded();
        let (status_tx, status_rx) = channel::unbounded();
        let (evt_tx, evt_rx) = channel::unbounded();

        let latest_search_seq = Arc::new(AtomicU64::new(0));
        let latest_stats_seq = Arc::new(AtomicU64::new(0));
        let latest_preview_seq = Arc::new(AtomicU64::new(0));
        let latest_content_seq = Arc::new(AtomicU64::new(0));

        {
            let tx = evt_tx.clone();
            let c = ctx.clone();
            let latest = Arc::clone(&latest_search_seq);
            let _ = thread::Builder::new()
                .name("zf-ui-search".into())
                .spawn(move || run_search_loop(search_rx, tx, c, latest));
        }
        {
            let tx = evt_tx.clone();
            let c = ctx.clone();
            let latest = Arc::clone(&latest_stats_seq);
            let _ = thread::Builder::new()
                .name("zf-ui-stats".into())
                .spawn(move || run_stats_loop(stats_rx, tx, c, latest));
        }
        {
            let tx = evt_tx.clone();
            let c = ctx.clone();
            let latest = Arc::clone(&latest_preview_seq);
            let _ = thread::Builder::new()
                .name("zf-ui-preview".into())
                .spawn(move || run_preview_supervisor(preview_rx, tx, c, latest));
        }
        {
            let tx = evt_tx.clone();
            let c = ctx.clone();
            let latest = Arc::clone(&latest_content_seq);
            let _ = thread::Builder::new()
                .name("zf-ui-content".into())
                .spawn(move || run_content_loop(content_rx, tx, c, latest));
        }
        {
            let tx = evt_tx.clone();
            let c = ctx;
            let _ = thread::Builder::new()
                .name("zf-ui-status".into())
                .spawn(move || run_status_loop(status_rx, tx, c));
        }

        Self {
            search_tx,
            stats_tx,
            preview_tx,
            content_tx,
            status_tx,
            evt_tx,
            evt_rx,
            latest_search_seq,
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
    let _ = thread::Builder::new()
        .name("zf-ui-hash".into())
        .spawn(move || {
            let result = compute_file_sha256_cancellable(&key.0, &cancel);
            if !cancel.load(Ordering::Relaxed) {
                let _ = evt_tx.send(WorkerEvt::HashComputed {
                    job_id,
                    key,
                    result,
                });
                ctx.request_repaint();
            }
        });
}

pub fn spawn_compare_files(
    job_id: u64,
    items: Vec<(String, u64, i64)>,
    cancel: Arc<AtomicBool>,
    evt_tx: channel::Sender<WorkerEvt>,
    ctx: egui::Context,
) {
    let _ = thread::Builder::new()
        .name("zf-ui-cmp".into())
        .spawn(move || {
            if items.len() < 2 {
                return;
            }
            let paths: Vec<String> = items.iter().map(|(p, _, _)| p.clone()).collect();
            let mut live_sizes = Vec::with_capacity(items.len());
            for (p, fallback_sz, _) in &items {
                let sz = std::fs::metadata(p)
                    .map(|m| m.len())
                    .unwrap_or(*fallback_sz);
                live_sizes.push(sz);
            }
            let first_size = live_sizes[0];
            if live_sizes.iter().any(|&sz| sz != first_size) {
                let _ = evt_tx.send(WorkerEvt::CompareComputed {
                    job_id,
                    paths,
                    summary: format!(
                        "Different contents (file sizes differ across {} selected files)",
                        items.len()
                    ),
                    identical: false,
                });
                ctx.request_repaint();
                return;
            }
            let mut first_hex: Option<String> = None;
            for (path, sz, mtime) in items {
                match compute_file_sha256_cancellable(&path, &cancel) {
                    Ok((_, hex)) => {
                        let _ = evt_tx.send(WorkerEvt::HashCached {
                            key: (path, sz, mtime),
                            hex: hex.clone(),
                        });
                        if let Some(ref expected) = first_hex {
                            if expected != &hex {
                                let _ = evt_tx.send(WorkerEvt::CompareComputed {
                                    job_id,
                                    paths,
                                    summary: "Different contents (SHA-256 digests do not match)"
                                        .into(),
                                    identical: false,
                                });
                                ctx.request_repaint();
                                return;
                            }
                        } else {
                            first_hex = Some(hex);
                        }
                    }
                    Err(e) => {
                        if !cancel.load(Ordering::Relaxed) {
                            let _ = evt_tx.send(WorkerEvt::CompareComputed {
                                job_id,
                                paths,
                                summary: format!("Comparison stopped: {e}"),
                                identical: false,
                            });
                            ctx.request_repaint();
                        }
                        return;
                    }
                }
            }
            if let Some(hex) = first_hex
                && !cancel.load(Ordering::Relaxed)
            {
                let short = &hex[..12.min(hex.len())];
                let _ = evt_tx.send(WorkerEvt::CompareComputed {
                    job_id,
                    paths,
                    summary: format!("Identical contents verified (SHA-256 {short}…)"),
                    identical: true,
                });
                ctx.request_repaint();
            }
        });
}

#[allow(clippy::large_enum_variant)]
enum DaemonCall {
    Ok(Response),
    TimeoutOrIo,
    Unreachable,
}

fn call_daemon(sock: &Path, req: &Request, timeout: Duration) -> DaemonCall {
    if !sock.exists() {
        return DaemonCall::Unreachable;
    }
    match UnixStream::connect(sock) {
        Ok(mut stream) => {
            let _ = stream.set_read_timeout(Some(timeout));
            let _ = stream.set_write_timeout(Some(timeout));
            if zenfind_core::protocol::write_frame(&mut stream, req).is_err() {
                return DaemonCall::TimeoutOrIo;
            }
            match zenfind_core::protocol::read_frame(&mut stream) {
                Ok(resp) => DaemonCall::Ok(resp),
                Err(_) => DaemonCall::TimeoutOrIo,
            }
        }
        Err(_) => DaemonCall::Unreachable,
    }
}

fn detect_current_source(
    sock: &Path,
    idx_path: &Path,
    cache: &mut LocalIndexCache,
) -> ResultSource {
    if sock.exists() && UnixStream::connect(sock).is_ok() {
        ResultSource::LiveDaemon
    } else if let Ok(idx) = cache.get_or_open(idx_path) {
        ResultSource::OfflineIndex {
            built_unix_sec: idx.header.built_unix_sec,
        }
    } else {
        ResultSource::NoIndex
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
    for pat in extract_regex_tokens(trimmed) {
        if !pat.is_empty()
            && let Err(e) = compile_regex_check(&pat)
        {
            return Some(e);
        }
    }
    None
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
            let msg = e.to_string();
            msg.lines()
                .last()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Invalid regular expression")
                .to_string()
        })
}

/// Quote-aware scan of `regex:<pat>` and `!regex:<pat>` tokens so spaces inside `regex:"^(my notes)"` stay intact.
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
        let tok = &s[tok_start..i];
        let rest = tok
            .strip_prefix("!regex:")
            .or_else(|| tok.strip_prefix("regex:"));
        if let Some(raw_pat) = rest {
            let unquoted = raw_pat
                .strip_prefix('"')
                .and_then(|r| r.strip_suffix('"'))
                .unwrap_or(raw_pat);
            out.push(unquoted.to_string());
        }
    }
    out
}

/// Escapes regex metacharacters when `"Inside files"` runs in default literal mode.
pub fn escape_regex_literal(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn run_search_loop(
    rx: channel::Receiver<SearchJob>,
    tx: channel::Sender<WorkerEvt>,
    ctx: egui::Context,
    latest_seq: Arc<AtomicU64>,
) {
    let mut cache = LocalIndexCache::default();
    while let Ok(mut job) = rx.recv() {
        while let Ok(next) = rx.try_recv() {
            if !job.append && !next.append {
                job = next;
            } else {
                handle_search_job_guarded(job, &mut cache, &tx, &ctx, &latest_seq);
                job = next;
            }
        }
        handle_search_job_guarded(job, &mut cache, &tx, &ctx, &latest_seq);
    }
}

fn handle_search_job_guarded(
    job: SearchJob,
    cache: &mut LocalIndexCache,
    tx: &channel::Sender<WorkerEvt>,
    ctx: &egui::Context,
    latest_seq: &AtomicU64,
) {
    let seq = job.seq;
    // Skip BOTH outdated full queries AND outdated `LoadMore` (`append: true`) jobs!
    if seq < latest_seq.load(Ordering::Acquire) {
        return;
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let sock = preferred_socket_path();
        let idx_path = preferred_index_path();

        let timeout = if job.is_heavy_dupe {
            Duration::from_secs(10)
        } else {
            Duration::from_millis(900)
        };

        match call_daemon(
            &sock,
            &Request::Query {
                query: job.query.clone(),
                modes: job.modes,
                sort: job.sort,
                limit: job.limit,
                offset: job.offset,
                include_hidden: job.include_hidden,
                skip_ignored: job.skip_ignored,
            },
            timeout,
        ) {
            DaemonCall::Ok(Response::Query(q)) => {
                cache.clear();
                let _ = tx.send(WorkerEvt::SearchResult {
                    seq,
                    append: job.append,
                    response: q,
                    source: ResultSource::LiveDaemon,
                    query_error: None,
                });
                ctx.request_repaint();
                return;
            }
            DaemonCall::Ok(Response::Error(err)) => {
                cache.clear();
                let _ = tx.send(WorkerEvt::SearchResult {
                    seq,
                    append: false,
                    response: SearchResponse {
                        total_matches: 0,
                        elapsed_us: 0,
                        indexed_total: 0,
                        hits: Vec::new(),
                    },
                    source: ResultSource::LiveDaemon,
                    query_error: Some(err),
                });
                ctx.request_repaint();
                return;
            }
            DaemonCall::Ok(_) => {}
            DaemonCall::TimeoutOrIo => {
                // Daemon is reachable (`LiveDaemon`), NOT offline: fall back to mmap for the data
                // while keeping `ResultSource::LiveDaemon` so the footer never falsely claims "Offline index"!
                if let Ok(idx) = cache.get_or_open(&idx_path) {
                    let parsed = ParsedQuery::parse_with_modes(&job.query, job.modes);
                    if let Some(err) = parsed.error {
                        let _ = tx.send(WorkerEvt::SearchResult {
                            seq,
                            append: false,
                            response: SearchResponse {
                                total_matches: 0,
                                elapsed_us: 0,
                                indexed_total: 0,
                                hits: Vec::new(),
                            },
                            source: ResultSource::LiveDaemon,
                            query_error: Some(err),
                        });
                    } else {
                        let response = execute_mmap_search(
                            &idx,
                            &parsed,
                            &SearchOptions {
                                sort: job.sort,
                                limit: job.limit,
                                offset: job.offset,
                                include_hidden: job.include_hidden,
                                skip_ignored: job.skip_ignored,
                            },
                        );
                        let _ = tx.send(WorkerEvt::SearchResult {
                            seq,
                            append: job.append,
                            response,
                            source: ResultSource::LiveDaemon,
                            query_error: None,
                        });
                    }
                } else {
                    let _ = tx.send(WorkerEvt::SearchResult {
                        seq,
                        append: false,
                        response: SearchResponse {
                            total_matches: 0,
                            elapsed_us: 0,
                            indexed_total: 0,
                            hits: Vec::new(),
                        },
                        source: ResultSource::LiveDaemon,
                        query_error: Some(
                            "Live daemon is busy and no local index snapshot is available yet"
                                .into(),
                        ),
                    });
                }
                ctx.request_repaint();
                return;
            }
            DaemonCall::Unreachable => {}
        }

        if let Ok(idx) = cache.get_or_open(&idx_path) {
            let built_unix_sec = idx.header.built_unix_sec;
            let parsed = ParsedQuery::parse_with_modes(&job.query, job.modes);
            if let Some(err) = parsed.error {
                let _ = tx.send(WorkerEvt::SearchResult {
                    seq,
                    append: false,
                    response: SearchResponse {
                        total_matches: 0,
                        elapsed_us: 0,
                        indexed_total: idx.entry_count() as u64,
                        hits: Vec::new(),
                    },
                    source: ResultSource::OfflineIndex { built_unix_sec },
                    query_error: Some(err),
                });
            } else {
                let response = execute_mmap_search(
                    &idx,
                    &parsed,
                    &SearchOptions {
                        sort: job.sort,
                        limit: job.limit,
                        offset: job.offset,
                        include_hidden: job.include_hidden,
                        skip_ignored: job.skip_ignored,
                    },
                );
                let _ = tx.send(WorkerEvt::SearchResult {
                    seq,
                    append: job.append,
                    response,
                    source: ResultSource::OfflineIndex { built_unix_sec },
                    query_error: None,
                });
            }
        } else {
            let _ = tx.send(WorkerEvt::SearchResult {
                seq,
                append: false,
                response: SearchResponse {
                    total_matches: 0,
                    elapsed_us: 0,
                    indexed_total: 0,
                    hits: Vec::new(),
                },
                source: ResultSource::NoIndex,
                query_error: None,
            });
        }
        ctx.request_repaint();
    }));

    if res.is_err() {
        let _ = tx.send(WorkerEvt::WorkerPanic {
            kind: WorkerKind::Search,
            seq,
            message: "Search worker recovered from an internal error".into(),
        });
        ctx.request_repaint();
    }
}

fn run_stats_loop(
    rx: channel::Receiver<StatsJob>,
    tx: channel::Sender<WorkerEvt>,
    ctx: egui::Context,
    latest_seq: Arc<AtomicU64>,
) {
    let mut cache = LocalIndexCache::default();
    while let Ok(mut job) = rx.recv() {
        while let Ok(next) = rx.try_recv() {
            job = next;
        }
        let seq = job.seq;
        if seq < latest_seq.load(Ordering::Acquire) {
            continue;
        }
        let res = catch_unwind(AssertUnwindSafe(|| {
            let sock = preferred_socket_path();
            let idx_path = preferred_index_path();

            match call_daemon(
                &sock,
                &Request::Stats {
                    root_dir: job.root_dir.clone(),
                    include_hidden: job.include_hidden,
                    skip_ignored: job.skip_ignored,
                    top_n: 16,
                },
                Duration::from_secs(4),
            ) {
                DaemonCall::Ok(Response::Stats(st)) => {
                    cache.clear();
                    let _ = tx.send(WorkerEvt::StatsResult {
                        seq,
                        result: Ok(st),
                        source: ResultSource::LiveDaemon,
                    });
                    ctx.request_repaint();
                    return;
                }
                DaemonCall::Ok(Response::Error(e)) => {
                    let _ = tx.send(WorkerEvt::StatsResult {
                        seq,
                        result: Err(e),
                        source: ResultSource::LiveDaemon,
                    });
                    ctx.request_repaint();
                    return;
                }
                DaemonCall::TimeoutOrIo => {
                    let result = match cache.get_or_open(&idx_path) {
                        Ok(idx) => compute_dir_stats(
                            &idx,
                            &job.root_dir,
                            job.include_hidden,
                            job.skip_ignored,
                            16,
                        ),
                        Err(_) => Err(
                            "Live daemon is busy and no local index snapshot is available yet"
                                .into(),
                        ),
                    };
                    let _ = tx.send(WorkerEvt::StatsResult {
                        seq,
                        result,
                        source: ResultSource::LiveDaemon,
                    });
                    ctx.request_repaint();
                    return;
                }
                DaemonCall::Ok(_) | DaemonCall::Unreachable => {}
            }

            if let Ok(idx) = cache.get_or_open(&idx_path) {
                let built_unix_sec = idx.header.built_unix_sec;
                let result = compute_dir_stats(
                    &idx,
                    &job.root_dir,
                    job.include_hidden,
                    job.skip_ignored,
                    16,
                );
                let _ = tx.send(WorkerEvt::StatsResult {
                    seq,
                    result,
                    source: ResultSource::OfflineIndex { built_unix_sec },
                });
            } else {
                let _ = tx.send(WorkerEvt::StatsResult {
                    seq,
                    result: Err("No index loaded yet".into()),
                    source: ResultSource::NoIndex,
                });
            }
            ctx.request_repaint();
        }));

        if res.is_err() {
            let _ = tx.send(WorkerEvt::WorkerPanic {
                kind: WorkerKind::Stats,
                seq,
                message: "Storage stats worker recovered from an internal error".into(),
            });
            ctx.request_repaint();
        }
    }
}

/// Preview supervisor: delegates blocking filesystem reads to an inner reader thread
/// with a 3-second timeout. If a hung NFS/FUSE mount stalls the reader, the supervisor immediately
/// reports `"This drive is not responding"` and spawns a fresh reader for subsequent files!
fn run_preview_supervisor(
    rx: channel::Receiver<PreviewJob>,
    tx: channel::Sender<WorkerEvt>,
    ctx: egui::Context,
    latest_seq: Arc<AtomicU64>,
) {
    let mut reader = spawn_preview_reader();
    while let Ok(mut job) = rx.recv() {
        while let Ok(next) = rx.try_recv() {
            job = next;
        }
        let seq = job.seq;
        if seq < latest_seq.load(Ordering::Acquire) {
            continue;
        }
        if reader.job_tx.send(job.clone()).is_err() {
            reader = spawn_preview_reader();
            let _ = reader.job_tx.send(job.clone());
        }
        match reader.res_rx.recv_timeout(Duration::from_secs(3)) {
            Ok(Ok(loaded)) => {
                if seq >= latest_seq.load(Ordering::Acquire) {
                    let _ = tx.send(WorkerEvt::PreviewLoaded {
                        seq,
                        path: job.path,
                        focus_line: job.focus_line,
                        loaded,
                    });
                    ctx.request_repaint();
                }
            }
            Ok(Err(())) => {
                let _ = tx.send(WorkerEvt::WorkerPanic {
                    kind: WorkerKind::Preview,
                    seq,
                    message: "Preview worker recovered from an internal error".into(),
                });
                ctx.request_repaint();
            }
            Err(channel::RecvTimeoutError::Timeout) => {
                // Abandon stalled reader thread and spin up a clean replacement.
                reader = spawn_preview_reader();
                if seq >= latest_seq.load(Ordering::Acquire) {
                    let _ = tx.send(WorkerEvt::PreviewLoaded {
                        seq,
                        path: job.path,
                        focus_line: job.focus_line,
                        loaded: LoadedPreview {
                            meta: PreviewMeta::default(),
                            body: PreviewBody::Special(
                                "This drive did not respond within 3 seconds.".into(),
                            ),
                        },
                    });
                    ctx.request_repaint();
                }
            }
            Err(channel::RecvTimeoutError::Disconnected) => {
                reader = spawn_preview_reader();
            }
        }
    }
}

struct PreviewReaderHandle {
    job_tx: channel::Sender<PreviewJob>,
    res_rx: channel::Receiver<Result<LoadedPreview, ()>>,
}

fn spawn_preview_reader() -> PreviewReaderHandle {
    let (job_tx, job_rx) = channel::bounded::<PreviewJob>(1);
    let (res_tx, res_rx) = channel::bounded::<Result<LoadedPreview, ()>>(1);
    let _ = thread::Builder::new()
        .name("zf-ui-prev-io".into())
        .spawn(move || {
            let mut cache = LocalIndexCache::default();
            while let Ok(job) = job_rx.recv() {
                let outcome = catch_unwind(AssertUnwindSafe(|| {
                    let sock = preferred_socket_path();
                    let idx_path = preferred_index_path();
                    let include_hidden = job.include_hidden;
                    let skip_ignored = job.skip_ignored;
                    load_preview(&job.path, job.focus_line, |dir| {
                        if let DaemonCall::Ok(Response::Stats(st)) = call_daemon(
                            &sock,
                            &Request::Stats {
                                root_dir: dir.to_string(),
                                include_hidden,
                                skip_ignored,
                                top_n: 8,
                            },
                            Duration::from_millis(800),
                        ) {
                            return Some(st);
                        }
                        cache.get_or_open(&idx_path).ok().and_then(|idx| {
                            compute_dir_stats(&idx, dir, include_hidden, skip_ignored, 8).ok()
                        })
                    })
                }))
                .map_err(|_| ());
                if res_tx.send(outcome).is_err() {
                    break;
                }
            }
        });
    PreviewReaderHandle { job_tx, res_rx }
}

fn run_content_loop(
    rx: channel::Receiver<ContentJob>,
    tx: channel::Sender<WorkerEvt>,
    ctx: egui::Context,
    latest_seq: Arc<AtomicU64>,
) {
    let mut cache = LocalIndexCache::default();
    while let Ok(mut job) = rx.recv() {
        while let Ok(next) = rx.try_recv() {
            job = next;
        }
        let seq = job.seq;
        if seq < latest_seq.load(Ordering::Acquire) {
            continue;
        }
        let res = catch_unwind(AssertUnwindSafe(|| {
            if job.is_regex
                && let Err(e) = compile_regex_check(&job.pattern)
            {
                let _ = tx.send(WorkerEvt::ContentResult {
                    seq,
                    result: Err(format!("Invalid pattern: {e}")),
                });
                ctx.request_repaint();
                return;
            }
            let effective_pattern = if job.is_regex {
                job.pattern.clone()
            } else {
                escape_regex_literal(&job.pattern)
            };
            let sock = preferred_socket_path();
            let idx_path = preferred_index_path();
            // Consistent `5` matches per file across BOTH daemon and local paths!
            let result = match call_daemon(
                &sock,
                &Request::ContentSearch {
                    query: job.query.clone(),
                    modes: job.modes,
                    pattern: effective_pattern.clone(),
                    case_sensitive: job.modes.match_case,
                    max_files: 1_200,
                    max_hits: 300,
                    max_hits_per_file: Some(4),
                    include_hidden: job.include_hidden,
                    skip_ignored: job.skip_ignored,
                },
                Duration::from_secs(12),
            ) {
                DaemonCall::Ok(Response::Content(c)) => {
                    cache.clear();
                    Ok(c)
                }
                DaemonCall::Ok(Response::Error(e)) => {
                    cache.clear();
                    Err(e)
                }
                _ => cache
                    .get_or_open(&idx_path)
                    .map_err(|_| "No index loaded yet".to_string())
                    .and_then(|idx| {
                        let parsed = ParsedQuery::parse_with_modes(&job.query, job.modes);
                        search_indexed_contents(
                            &idx,
                            None,
                            &parsed,
                            &effective_pattern,
                            job.modes.match_case,
                            job.include_hidden,
                            job.skip_ignored,
                            1_200,
                            4,
                            300,
                        )
                        .map_err(|e| e.to_string())
                    }),
            };
            if seq >= latest_seq.load(Ordering::Acquire) {
                let _ = tx.send(WorkerEvt::ContentResult { seq, result });
                ctx.request_repaint();
            }
        }));
        if res.is_err() {
            let _ = tx.send(WorkerEvt::WorkerPanic {
                kind: WorkerKind::Content,
                seq,
                message: "Content search worker recovered from an internal error".into(),
            });
            ctx.request_repaint();
        }
    }
}

fn run_status_loop(
    rx: channel::Receiver<StatusJob>,
    tx: channel::Sender<WorkerEvt>,
    ctx: egui::Context,
) {
    let mut cache = LocalIndexCache::default();
    let local_reindex_running = Arc::new(AtomicU64::new(0));
    while let Ok(job) = rx.recv() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let sock = preferred_socket_path();
            let idx_path = preferred_index_path();
            match job {
                StatusJob::Refresh => {
                    let (daemon, daemon_busy) =
                        match call_daemon(&sock, &Request::Status, Duration::from_millis(800)) {
                            DaemonCall::Ok(Response::Status(s)) => {
                                cache.clear();
                                (Some(s), false)
                            }
                            DaemonCall::TimeoutOrIo => (None, true),
                            _ => (None, false),
                        };
                    let (offline_entries, offline_built_sec) = if daemon.is_none() {
                        cache
                            .get_or_open(&idx_path)
                            .map(|m| (m.entry_count() as u64, m.header.built_unix_sec))
                            .unwrap_or((0, 0))
                    } else {
                        (0, 0)
                    };
                    let _ = tx.send(WorkerEvt::Status {
                        daemon,
                        daemon_busy,
                        offline_entries,
                        offline_built_sec,
                    });
                    ctx.request_repaint();
                }
                StatusJob::TrashPaths(paths) => {
                    let tx_bg = tx.clone();
                    let ctx_bg = ctx.clone();
                    let _ = thread::Builder::new()
                        .name("zf-ui-trash".into())
                        .spawn(move || {
                            let out = move_paths_to_trash(&paths);
                            let _ = tx_bg.send(WorkerEvt::TrashFinished(out));
                            ctx_bg.request_repaint();
                        });
                }
                StatusJob::TriggerReindex => {
                    if is_test_action_intercept_enabled() {
                        let _ = tx.send(WorkerEvt::ReindexStarted {
                            message: "Indexing drives in background...".into(),
                        });
                        let _ = tx.send(WorkerEvt::ReindexFinished {
                            ok: true,
                            message: "Index refreshed".into(),
                        });
                        ctx.request_repaint();
                        return;
                    }
                    match call_daemon(
                        &sock,
                        &Request::Reindex { roots: Vec::new() },
                        Duration::from_secs(2),
                    ) {
                        DaemonCall::Ok(Response::Ack(msg)) => {
                            let _ = tx.send(WorkerEvt::ReindexStarted { message: msg });
                            ctx.request_repaint();
                            return;
                        }
                        DaemonCall::Ok(Response::Error(err)) => {
                            let _ = tx.send(WorkerEvt::ReindexFinished {
                                ok: false,
                                message: format!("Reindex refused: {err}"),
                            });
                            ctx.request_repaint();
                            return;
                        }
                        _ => {}
                    }

                    if local_reindex_running
                        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                        .is_err()
                    {
                        return;
                    }
                    let _ = tx.send(WorkerEvt::ReindexStarted {
                        message: "Building offline index in background...".into(),
                    });
                    ctx.request_repaint();

                    let tx_bg = tx.clone();
                    let ctx_bg = ctx.clone();
                    let guard = Arc::clone(&local_reindex_running);
                    let _ = thread::Builder::new()
                        .name("zf-ui-reindex".into())
                        .spawn(move || {
                            let zf =
                                find_sibling_binary("zf").unwrap_or_else(|| PathBuf::from("zf"));
                            let ok = Command::new(zf)
                                .arg("--reindex")
                                .status()
                                .map(|s| s.success())
                                .unwrap_or(false);
                            guard.store(0, Ordering::Release);
                            let message = if ok {
                                "Index refreshed".into()
                            } else {
                                "Reindex failed; run zf --doctor for details".into()
                            };
                            let _ = tx_bg.send(WorkerEvt::ReindexFinished { ok, message });
                            ctx_bg.request_repaint();
                        });
                }
            }
        }));
    }
}

pub fn probe_initial_source() -> ResultSource {
    let sock = preferred_socket_path();
    let idx = preferred_index_path();
    let mut cache = LocalIndexCache::default();
    detect_current_source(&sock, &idx, &mut cache)
}
