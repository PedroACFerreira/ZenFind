//! Low-latency length-prefixed Unix domain socket protocol between `zenfindd` and clients (`zf`, `zenfind-ui`).

use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::format::RootMeta;
use crate::index::MmapIndex;
use crate::query::{QueryModes, SortBy};
use crate::search::{DirStats, PathsResponse, RawPathsBuf, SearchResponse};
use crate::watcher::WatcherInfo;
use crate::zengrep::ContentSearchResult;

/// Strict cap on incoming client requests (protects daemon from malicious length prefixes).
pub const MAX_REQUEST_BYTES: usize = 1 << 20;
/// Cap on single JSON response frames.
const MAX_RESPONSE_BYTES: usize = 128 * 1024 * 1024;
/// Binary framing tag (`0x01`) for single-frame zero-copy NUL-delimited `RawPathsBuf`.
const RAW_PATHS_TAG: u8 = 0x01;
/// Binary framing tag (`0x02`) for streaming multi-chunk `RawPathsBuf` (unbounded `-n 0` results!).
const RAW_PATHS_CHUNKED_TAG: u8 = 0x02;
const RAW_PATHS_HDR_LEN: usize = 1 + 8 + 8 + 8 + 4;
const SINGLE_FRAME_THRESHOLD: usize = 8 * 1024 * 1024;

fn default_true() -> bool {
    true
}

/// Single-roundtrip live-watch freshness guard for the transparent `find`/`fd` shims.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct WatchedGuard {
    /// Renamed on the wire so that an older daemon or shim, which vouches for less, refuses instead.
    #[serde(rename = "vouch_dirs")]
    pub dirs: Vec<String>,
    /// Folders the caller walks but lists nothing from: absolute paths, or names at any depth.
    #[serde(default)]
    pub filtered: Vec<String>,
    /// Mark folders in the listing with a trailing `/`.
    #[serde(default)]
    pub dir_trailing_slash: bool,
    /// Optional relative depth cap (`-maxdepth` / `--max-depth`); folders at or deeper than this are never entered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<usize>,
    /// True when the caller walks (or does not enter) every unvouched folder without filtering via `-path`.
    #[serde(default)]
    pub collapse_ignored: bool,
    /// Structured target directory scopes: applied directly to `ParsedQuery` without
    /// string expansion or whitespace trimming.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_dirs: Vec<String>,
    /// Structured excluded directory paths: applied directly to `in_dir_not` without
    /// hitting the 64 KiB text query budget.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skip_dirs: Vec<String>,
}

/// Prefix of the refusal naming the folders in the way (NUL-separated), each after a `?` (contents may
/// have changed unseen) or a `!` (this user may not open it). Everything else is vouched for, so a caller
/// that can do without them, or reads them itself, may repeat the request without `dirs`.
pub const UNVOUCHED_PREFIX: &str = "unvouched:";

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub enum Request {
    Query {
        query: String,
        #[serde(default)]
        modes: QueryModes,
        sort: SortBy,
        limit: usize,
        offset: usize,
        include_hidden: bool,
        #[serde(default)]
        skip_ignored: bool,
    },
    Paths {
        query: String,
        #[serde(default)]
        modes: QueryModes,
        sort: SortBy,
        limit: usize,
        offset: usize,
        include_hidden: bool,
        #[serde(default)]
        skip_ignored: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        require_watched: Option<WatchedGuard>,
    },
    ContentSearch {
        query: String,
        #[serde(default)]
        modes: QueryModes,
        pattern: String,
        case_sensitive: bool,
        max_files: usize,
        max_hits: usize,
        #[serde(default)]
        max_hits_per_file: Option<usize>,
        #[serde(default = "default_true")]
        include_hidden: bool,
        #[serde(default)]
        skip_ignored: bool,
    },
    Status,
    Tree {
        root_dir: String,
        max_depth: usize,
        include_hidden: bool,
        skip_ignored: bool,
        dirs_only: bool,
        show_sizes: bool,
        max_entries: usize,
    },
    Stats {
        root_dir: String,
        include_hidden: bool,
        skip_ignored: bool,
        top_n: usize,
    },
    Reindex {
        roots: Vec<String>,
    },
    Shutdown,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct DaemonStatus {
    pub pid: u32,
    pub index_path: String,
    pub index_bytes: u64,
    pub entry_count: u64,
    pub dir_count: u64,
    pub live_delta_entries: usize,
    pub live_events_total: u64,
    pub built_unix_sec: i64,
    pub simd_tier: String,
    pub watcher: WatcherInfo,
    pub roots: Vec<RootMeta>,
    pub indexing_in_progress: bool,
    pub rss_kib: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub enum Response {
    Query(SearchResponse),
    Paths(PathsResponse),
    Content(ContentSearchResult),
    Tree {
        output: String,
        dirs: usize,
        files: usize,
        truncated: bool,
        elapsed_us: u64,
    },
    Stats(DirStats),
    Status(DaemonStatus),
    Ack(String),
    Error(String),
}

/// Reusable local `.zfn` mmap cache shared by GUI and offline CLI fallback (reopens only when index changes).
#[derive(Default)]
pub struct LocalIndexCache {
    cached: Option<(PathBuf, Option<SystemTime>, u64, Arc<MmapIndex>)>,
}

impl LocalIndexCache {
    pub fn get_or_open(&mut self, path: &Path) -> io::Result<Arc<MmapIndex>> {
        let meta = std::fs::metadata(path)?;
        let mtime = meta.modified().ok();
        let len = meta.len();
        if let Some((ref cp, cm, cl, ref idx)) = self.cached
            && cp == path
            && cm == mtime
            && cl == len
        {
            return Ok(Arc::clone(idx));
        }
        let idx = Arc::new(MmapIndex::open(path)?);
        self.cached = Some((path.to_path_buf(), mtime, len, Arc::clone(&idx)));
        Ok(idx)
    }

    /// Release any fallback local mmap once `zenfindd` is reachable again.
    pub fn clear(&mut self) {
        self.cached = None;
    }
}

pub fn write_frame<T: serde::Serialize>(stream: &mut UnixStream, msg: &T) -> io::Result<()> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(&[0u8; 4]);
    serde_json::to_writer(&mut buf, msg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let payload_len = buf.len() - 4;
    let len = u32::try_from(payload_len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame too large"))?;
    buf[0..4].copy_from_slice(&len.to_le_bytes());
    stream.write_all(&buf)?;
    stream.flush()
}

#[cfg(test)]
pub fn write_raw_paths_frame(stream: &mut UnixStream, raw: &RawPathsBuf) -> io::Result<()> {
    let total_len = (RAW_PATHS_HDR_LEN + raw.data.len()) as u32;
    let mut hdr = [0u8; 4 + RAW_PATHS_HDR_LEN];
    hdr[0..4].copy_from_slice(&total_len.to_le_bytes());
    hdr[4] = RAW_PATHS_TAG;
    hdr[5..13].copy_from_slice(&raw.total_matches.to_le_bytes());
    hdr[13..21].copy_from_slice(&raw.elapsed_us.to_le_bytes());
    hdr[21..29].copy_from_slice(&raw.indexed_total.to_le_bytes());
    hdr[29..33].copy_from_slice(&(raw.count as u32).to_le_bytes());
    stream.write_all(&hdr)?;
    stream.write_all(&raw.data)?;
    stream.flush()
}

/// Stream a `Request::Paths` result onto `stream`: single-shot `0x01` frame in 1 write when the
/// entire result fits in one chunk (avoiding client thread spawn + 3 extra syscalls), upgrading
/// seamlessly to `0x02` bounded ~1 MiB chunks on multi-chunk results.
pub fn write_live_paths_streaming(
    stream: &mut UnixStream,
    live: &crate::index::LiveIndex,
    query: &crate::query::ParsedQuery,
    opts: &crate::search::SearchOptions,
    dir_trailing_slash: bool,
) -> io::Result<()> {
    struct Sink<'a> {
        stream: &'a mut UnixStream,
        hdr: [u8; 4 + RAW_PATHS_HDR_LEN],
        first_single: Option<Vec<u8>>,
        chunked_mode: bool,
        zero_count: bool,
    }
    let mut sink = Sink {
        stream,
        hdr: [0u8; 4 + RAW_PATHS_HDR_LEN],
        first_single: None,
        chunked_mode: false,
        zero_count: false,
    };

    crate::search::execute_live_paths_streaming(
        &mut sink,
        live,
        query,
        opts,
        dir_trailing_slash,
        |sk, total_matches, elapsed_us, indexed_total, count| {
            sk.hdr[5..13].copy_from_slice(&total_matches.to_le_bytes());
            sk.hdr[13..21].copy_from_slice(&elapsed_us.to_le_bytes());
            sk.hdr[21..29].copy_from_slice(&indexed_total.to_le_bytes());
            sk.hdr[29..33].copy_from_slice(&(count.min(u32::MAX as usize) as u32).to_le_bytes());
            if count == 0 {
                sk.zero_count = true;
                sk.hdr[0..4].copy_from_slice(&(RAW_PATHS_HDR_LEN as u32).to_le_bytes());
                sk.hdr[4] = RAW_PATHS_TAG;
                sk.stream.write_all(&sk.hdr)
            } else {
                Ok(())
            }
        },
        |sk, chunk| {
            if sk.chunked_mode {
                let clen = chunk.len() as u32;
                sk.stream.write_all(&clen.to_le_bytes())?;
                return sk.stream.write_all(chunk);
            }
            if let Some(prev) = sk.first_single.take() {
                sk.chunked_mode = true;
                sk.hdr[0..4].copy_from_slice(&(RAW_PATHS_HDR_LEN as u32).to_le_bytes());
                sk.hdr[4] = RAW_PATHS_CHUNKED_TAG;
                sk.stream.write_all(&sk.hdr)?;
                let prev_payload = &prev[4 + RAW_PATHS_HDR_LEN..];
                sk.stream
                    .write_all(&(prev_payload.len() as u32).to_le_bytes())?;
                sk.stream.write_all(prev_payload)?;
                sk.stream.write_all(&(chunk.len() as u32).to_le_bytes())?;
                sk.stream.write_all(chunk)
            } else if chunk.len() <= SINGLE_FRAME_THRESHOLD {
                let total_len = (RAW_PATHS_HDR_LEN + chunk.len()) as u32;
                let mut frame = Vec::with_capacity(4 + RAW_PATHS_HDR_LEN + chunk.len());
                sk.hdr[0..4].copy_from_slice(&total_len.to_le_bytes());
                sk.hdr[4] = RAW_PATHS_TAG;
                frame.extend_from_slice(&sk.hdr);
                frame.extend_from_slice(chunk);
                sk.first_single = Some(frame);
                Ok(())
            } else {
                sk.chunked_mode = true;
                sk.hdr[0..4].copy_from_slice(&(RAW_PATHS_HDR_LEN as u32).to_le_bytes());
                sk.hdr[4] = RAW_PATHS_CHUNKED_TAG;
                sk.stream.write_all(&sk.hdr)?;
                sk.stream.write_all(&(chunk.len() as u32).to_le_bytes())?;
                sk.stream.write_all(chunk)
            }
        },
    )?;

    if let Some(frame) = sink.first_single {
        sink.stream.write_all(&frame)?;
    } else if sink.chunked_mode {
        sink.stream.write_all(&0u32.to_le_bytes())?;
    } else if !sink.zero_count {
        sink.hdr[0..4].copy_from_slice(&(RAW_PATHS_HDR_LEN as u32).to_le_bytes());
        sink.hdr[4] = RAW_PATHS_TAG;
        sink.stream.write_all(&sink.hdr)?;
    }
    sink.stream.flush()
}

/// Path results whose NUL-terminated chunks arrive as the daemon produces them.
pub struct RawPathsStream {
    pub total_matches: u64,
    pub elapsed_us: u64,
    pub indexed_total: u64,
    pub count: usize,
    /// Whole paths per chunk. An `Err` means the list was cut short: report it, never fall back.
    pub chunks: Box<dyn Iterator<Item = io::Result<Vec<u8>>>>,
}

impl From<RawPathsBuf> for RawPathsStream {
    fn from(b: RawPathsBuf) -> Self {
        let chunks: Box<dyn Iterator<Item = io::Result<Vec<u8>>>> = if b.data.is_empty() {
            Box::new(std::iter::empty())
        } else {
            Box::new(std::iter::once(Ok(b.data)))
        };
        Self {
            total_matches: b.total_matches,
            elapsed_us: b.elapsed_us,
            indexed_total: b.indexed_total,
            count: b.count,
            chunks,
        }
    }
}

/// Next chunk of a `0x02` stream, or `None` at its `0u32` terminator.
fn read_stream_chunk(stream: &mut UnixStream) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > 16 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid raw paths stream chunk size",
        ));
    }
    let mut data = vec![0u8; len];
    stream.read_exact(&mut data)?;
    Ok((len > 0).then_some(data))
}

fn read_raw_paths_frame(mut stream: UnixStream) -> io::Result<RawPathsStream> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_RESPONSE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid IPC frame length",
        ));
    }
    let mut tag = [0u8; 1];
    stream.read_exact(&mut tag)?;
    if tag[0] == RAW_PATHS_TAG || tag[0] == RAW_PATHS_CHUNKED_TAG {
        if len < RAW_PATHS_HDR_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated raw paths header",
            ));
        }
        let mut hdr = [0u8; RAW_PATHS_HDR_LEN - 1];
        stream.read_exact(&mut hdr)?;
        let total_matches = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
        let elapsed_us = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
        let indexed_total = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
        let count = u32::from_le_bytes(hdr[24..28].try_into().unwrap()) as usize;

        if tag[0] == RAW_PATHS_TAG {
            let data_len = len - RAW_PATHS_HDR_LEN;
            let mut data = vec![0u8; data_len];
            if data_len > 0 {
                stream.read_exact(&mut data)?;
            }
            return Ok(RawPathsBuf {
                total_matches,
                elapsed_us,
                indexed_total,
                count,
                data,
            }
            .into());
        }

        // Chunked `0x02` stream. Restore a 30s per-chunk read timeout once the initial header has
        // arrived (`H6` keeps the first-byte deadline tight so wedged sockets fail fast).
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
        let (tx, rx) = std::sync::mpsc::sync_channel(256);
        std::thread::Builder::new()
            .name("zf-ipc-chunk".into())
            .spawn(move || {
                loop {
                    let chunk = read_stream_chunk(&mut stream).transpose();
                    let Some(chunk) = chunk else { return };
                    let failed = chunk.is_err();
                    if tx.send(chunk).is_err() || failed {
                        return;
                    }
                }
            })?;
        return Ok(RawPathsStream {
            total_matches,
            elapsed_us,
            indexed_total,
            count,
            chunks: Box::new(rx.into_iter()),
        });
    }

    // Backward-compatible JSON fallback if an older daemon is running.
    let mut buf = vec![0u8; len];
    buf[0] = tag[0];
    if len > 1 {
        stream.read_exact(&mut buf[1..])?;
    }
    match serde_json::from_slice::<Response>(&buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
    {
        Response::Paths(p) => {
            let count = p.paths.len();
            let mut data = Vec::with_capacity(count.min(4_096) * 64);
            for s in &p.paths {
                data.extend_from_slice(s.as_bytes());
                data.push(0);
            }
            Ok(RawPathsBuf {
                total_matches: p.total_matches,
                elapsed_us: p.elapsed_us,
                indexed_total: p.indexed_total,
                count,
                data,
            }
            .into())
        }
        Response::Error(e) => Err(io::Error::other(e)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected response to Paths request",
        )),
    }
}

/// Read exactly `buf.len()` bytes before `deadline` (prevents slowloris 1-byte-per-second stalls).
fn read_exact_before(
    stream: &mut UnixStream,
    mut buf: &mut [u8],
    deadline: std::time::Instant,
) -> io::Result<()> {
    while !buf.is_empty() {
        let rem = deadline
            .checked_duration_since(std::time::Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "request read deadline exceeded")
            })?;
        stream.set_read_timeout(Some(rem))?;
        match stream.read(buf) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof")),
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn read_frame_inner<T: serde::de::DeserializeOwned>(
    stream: &mut UnixStream,
    max_bytes: usize,
    deadline: Option<std::time::Instant>,
) -> io::Result<T> {
    let rd = |s: &mut UnixStream, b: &mut [u8]| match deadline {
        Some(dl) => read_exact_before(s, b, dl),
        None => s.read_exact(b),
    };
    let mut len_buf = [0u8; 4];
    rd(stream, &mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid IPC frame length",
        ));
    }
    let mut buf = vec![0u8; len];
    rd(stream, &mut buf)?;
    serde_json::from_slice(&buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub fn read_frame_limited_with_timeout<T: serde::de::DeserializeOwned>(
    stream: &mut UnixStream,
    max_bytes: usize,
    total_timeout: Duration,
) -> io::Result<T> {
    read_frame_inner(
        stream,
        max_bytes,
        Some(std::time::Instant::now() + total_timeout),
    )
}

pub fn read_frame_limited<T: serde::de::DeserializeOwned>(
    stream: &mut UnixStream,
    max_bytes: usize,
) -> io::Result<T> {
    read_frame_inner(stream, max_bytes, None)
}

pub fn read_frame<T: serde::de::DeserializeOwned>(stream: &mut UnixStream) -> io::Result<T> {
    read_frame_limited(stream, MAX_RESPONSE_BYTES)
}

fn send_request_connected(
    mut stream: UnixStream,
    req: &Request,
    timeout: Duration,
) -> io::Result<Response> {
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    write_frame(&mut stream, req)?;
    read_frame(&mut stream)
}

/// Send one request to a running `zenfindd` socket and receive its response.
pub fn send_request(socket_path: &Path, req: &Request, timeout: Duration) -> io::Result<Response> {
    let stream = UnixStream::connect(socket_path)?;
    send_request_connected(stream, req, timeout)
}

#[inline]
fn is_daemon_fallback_error(msg: &str) -> bool {
    msg.contains("permission denied")
        || msg.contains("requires root")
        || msg.contains("daemon busy")
}

#[inline]
fn daemon_query_timeout(query: &str, modes: QueryModes) -> Duration {
    let parsed = crate::query::ParsedQuery::parse_with_modes(query, modes);
    if parsed.has_dupe_filter() {
        Duration::from_secs(15)
    } else {
        Duration::from_millis(2_500)
    }
}

/// Execute a search via the live `zenfindd` daemon socket, transparently falling back to
/// direct zero-copy mmap search when the daemon socket is unreachable or unresponsive.
pub fn query_daemon_or_local(
    query: &str,
    modes: QueryModes,
    opts: &crate::search::SearchOptions,
) -> io::Result<SearchResponse> {
    let sock = crate::paths::preferred_socket_path();
    if let Ok(stream) = UnixStream::connect(&sock) {
        let timeout = daemon_query_timeout(query, modes);
        match send_request_connected(
            stream,
            &Request::Query {
                query: query.to_string(),
                modes,
                sort: opts.sort,
                limit: opts.limit,
                offset: opts.offset,
                include_hidden: opts.include_hidden,
                skip_ignored: opts.skip_ignored,
            },
            timeout,
        ) {
            Ok(Response::Query(r)) => return Ok(r),
            Ok(Response::Error(e)) if is_daemon_fallback_error(&e) => {}
            Ok(Response::Error(e)) => {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, e));
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected response to Query request",
                ));
            }
            Err(e) => {
                eprintln!(
                    "[zenfind] warning: live daemon did not respond ({e}); serving cached index snapshot"
                );
            }
        }
    }
    let parsed = crate::query::ParsedQuery::parse_with_modes(query, modes);
    if let Some(err) = parsed.error {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, err));
    }
    let idx = MmapIndex::open(&crate::paths::preferred_index_path())?;
    Ok(crate::search::execute_mmap_search(&idx, &parsed, opts))
}

fn send_raw_paths_connected(
    mut stream: UnixStream,
    query: &str,
    modes: QueryModes,
    opts: &crate::search::SearchOptions,
    require_watched: Option<WatchedGuard>,
    initial_timeout: Duration,
) -> io::Result<RawPathsStream> {
    let _ = stream.set_read_timeout(Some(initial_timeout));
    let _ = stream.set_write_timeout(Some(initial_timeout));
    let req = Request::Paths {
        query: query.to_string(),
        modes,
        sort: opts.sort,
        limit: opts.limit,
        offset: opts.offset,
        include_hidden: opts.include_hidden,
        skip_ignored: opts.skip_ignored,
        require_watched,
    };
    write_frame(&mut stream, &req)?;
    read_raw_paths_frame(stream)
}

fn send_raw_paths_request(
    query: &str,
    modes: QueryModes,
    opts: &crate::search::SearchOptions,
    require_watched: Option<WatchedGuard>,
    initial_timeout: Duration,
) -> io::Result<RawPathsStream> {
    let stream = UnixStream::connect(crate::paths::preferred_socket_path())?;
    send_raw_paths_connected(stream, query, modes, opts, require_watched, initial_timeout)
}

/// Execute a zero-copy binary path-only search via `zenfindd` (supports unbounded chunked streaming),
/// falling back to local mmap when the daemon socket is unreachable or unresponsive.
pub fn query_raw_paths_or_local(
    query: &str,
    modes: QueryModes,
    opts: &crate::search::SearchOptions,
) -> io::Result<RawPathsStream> {
    if let Ok(stream) = UnixStream::connect(crate::paths::preferred_socket_path()) {
        let timeout = daemon_query_timeout(query, modes);
        match send_raw_paths_connected(stream, query, modes, opts, None, timeout) {
            Ok(r) => return Ok(r),
            Err(e)
                if e.kind() == io::ErrorKind::InvalidInput || e.kind() == io::ErrorKind::Other =>
            {
                let msg = e.to_string();
                if !is_daemon_fallback_error(&msg) {
                    return Err(e);
                }
            }
            Err(e) => {
                eprintln!(
                    "[zenfind] warning: live daemon did not respond ({e}); serving cached index snapshot"
                );
            }
        }
    }
    let parsed = crate::query::ParsedQuery::parse_with_modes(query, modes);
    if let Some(err) = parsed.error {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, err));
    }
    let idx = MmapIndex::open(&crate::paths::preferred_index_path())?;
    Ok(crate::search::execute_mmap_paths_raw(&idx, &parsed, opts).into())
}

/// Execute a strictly live-consistent streaming path search via `zenfindd` for `zf-shim` (`find` / `fd`).
///
/// Never falls back to offline `.zfn` mmap: if `zenfindd` is offline, wedged (`>450ms`), arming,
/// reconciling, or any target directory is outside live watcher coverage, returns `Err` so the shim
/// delegates untouched to the system binary.
pub fn query_live_shim_paths(
    query: &str,
    modes: QueryModes,
    opts: &crate::search::SearchOptions,
    guard: WatchedGuard,
) -> io::Result<RawPathsStream> {
    send_raw_paths_request(query, modes, opts, Some(guard), Duration::from_millis(450))
}

/// True when a live, reconciled `zenfindd` covers `/` and all local mounts,
/// or when `ZENFIND_PLOCATE_SCOPED_OK=1` is explicitly set for isolated fixture testing.
pub fn daemon_covers_whole_fs() -> bool {
    let sock = crate::paths::preferred_socket_path();
    let Ok(Response::Status(st)) =
        send_request(&sock, &Request::Status, Duration::from_millis(200))
    else {
        return false;
    };
    if !st.watcher.active || st.watcher.arming {
        return false;
    }
    if std::env::var_os("ZENFIND_PLOCATE_SCOPED_OK").is_some_and(|v| v == "1") {
        return !st.roots.is_empty();
    }
    if !st.roots.iter().any(|r| r.path == "/") {
        return false;
    }
    for m in crate::scanner::discover_local_mounts() {
        let Some(mp) = m.path.to_str() else {
            return false;
        };
        if !crate::scanner::is_excluded_path(mp) && !st.roots.iter().any(|r| r.path == mp) {
            return false;
        }
    }
    true
}

/// Execute a live whole-filesystem path search for `zf-shim` (`plocate`), delegating cleanly
/// unless `zenfindd` is live and covers `/` plus all local mounts.
pub fn query_live_plocate_paths(
    query: &str,
    modes: QueryModes,
    opts: &crate::search::SearchOptions,
) -> io::Result<RawPathsStream> {
    if !daemon_covers_whole_fs() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "whole-filesystem live index unavailable",
        ));
    }
    send_raw_paths_request(query, modes, opts, None, Duration::from_millis(450))
}

#[allow(clippy::too_many_arguments)]
pub fn tree_daemon_or_local(
    root_dir: &str,
    max_depth: usize,
    include_hidden: bool,
    skip_ignored: bool,
    dirs_only: bool,
    show_sizes: bool,
    max_entries: usize,
) -> io::Result<(String, usize, usize, bool, u64)> {
    let sock = crate::paths::preferred_socket_path();
    if let Ok(stream) = UnixStream::connect(&sock) {
        match send_request_connected(
            stream,
            &Request::Tree {
                root_dir: root_dir.to_string(),
                max_depth,
                include_hidden,
                skip_ignored,
                dirs_only,
                show_sizes,
                max_entries,
            },
            Duration::from_secs(6),
        ) {
            Ok(Response::Tree {
                output,
                dirs,
                files,
                truncated,
                elapsed_us,
            }) => {
                return Ok((output, dirs, files, truncated, elapsed_us));
            }
            Ok(Response::Error(e)) if is_daemon_fallback_error(&e) => {}
            Ok(Response::Error(e)) => {
                return Err(io::Error::new(io::ErrorKind::NotFound, e));
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected response to Tree request",
                ));
            }
            Err(e) => {
                eprintln!(
                    "[zenfind] warning: live daemon did not respond ({e}); serving cached index snapshot"
                );
            }
        }
    }
    let idx = MmapIndex::open(&crate::paths::preferred_index_path())?;
    let t0 = std::time::Instant::now();
    let (o, d, f, tr) = crate::search::render_cached_tree(
        &idx,
        root_dir,
        max_depth,
        include_hidden,
        skip_ignored,
        dirs_only,
        show_sizes,
        max_entries,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::NotFound, e))?;
    Ok((o, d, f, tr, t0.elapsed().as_micros() as u64))
}

pub fn stats_daemon_or_local(
    root_dir: &str,
    include_hidden: bool,
    skip_ignored: bool,
    top_n: usize,
) -> io::Result<DirStats> {
    let sock = crate::paths::preferred_socket_path();
    if let Ok(stream) = UnixStream::connect(&sock) {
        match send_request_connected(
            stream,
            &Request::Stats {
                root_dir: root_dir.to_string(),
                include_hidden,
                skip_ignored,
                top_n,
            },
            Duration::from_secs(6),
        ) {
            Ok(Response::Stats(st)) => return Ok(st),
            Ok(Response::Error(e)) if is_daemon_fallback_error(&e) => {}
            Ok(Response::Error(e)) => {
                return Err(io::Error::new(io::ErrorKind::NotFound, e));
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected response to Stats request",
                ));
            }
            Err(e) => {
                eprintln!(
                    "[zenfind] warning: live daemon did not respond ({e}); serving cached index snapshot"
                );
            }
        }
    }
    let idx = MmapIndex::open(&crate::paths::preferred_index_path())?;
    crate::search::compute_dir_stats(&idx, root_dir, include_hidden, skip_ignored, top_n)
        .map_err(|e| io::Error::new(io::ErrorKind::NotFound, e))
}

/// Verify caller credentials (`uid`, `gid`) via `SO_PEERCRED` on Linux Unix domain sockets.
pub fn peer_credentials(stream: &UnixStream) -> io::Result<(u32, u32)> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred) as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((cred.uid, cred.gid))
}

pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    peer_credentials(stream).map(|(uid, _)| uid)
}

/// Read current process RSS in KiB from `/proc/self/statm` into a stack buffer (zero heap allocs).
pub fn current_rss_kib() -> u64 {
    let Ok(mut f) = std::fs::File::open("/proc/self/statm") else {
        return 0;
    };
    let mut buf = [0u8; 64];
    let Ok(n) = f.read(&mut buf) else {
        return 0;
    };
    let Ok(s) = std::str::from_utf8(&buf[..n]) else {
        return 0;
    };
    let Some(resident_pages) = s
        .split_ascii_whitespace()
        .nth(1)
        .and_then(|v| v.parse::<u64>().ok())
    else {
        return 0;
    };
    let page_kib = (unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64) >> 10;
    resident_pages.saturating_mul(page_kib)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_paths_single_chunked_and_json_roundtrip() {
        let (mut tx, rx) = UnixStream::pair().unwrap();
        let list = |s: RawPathsStream| -> Vec<u8> { s.chunks.flat_map(|c| c.unwrap()).collect() };
        let raw = RawPathsBuf {
            total_matches: 12345,
            elapsed_us: 420,
            indexed_total: 36_000_000,
            count: 2,
            data: b"/workspace/a.rs\0/workspace/b.rs\0".to_vec(),
        };
        write_raw_paths_frame(&mut tx, &raw).unwrap();
        let decoded = read_raw_paths_frame(rx.try_clone().unwrap()).unwrap();
        assert_eq!(decoded.total_matches, 12345);
        assert_eq!(decoded.elapsed_us, 420);
        assert_eq!(decoded.indexed_total, 36_000_000);
        assert_eq!(decoded.count, 2);
        assert_eq!(list(decoded), b"/workspace/a.rs\0/workspace/b.rs\0");

        // Chunked stream: complete, then cut short before its terminator.
        for (terminated, chunks) in [(true, 3), (false, 2)] {
            let (mut tx, rx) = UnixStream::pair().unwrap();
            tx.write_all(&(RAW_PATHS_HDR_LEN as u32).to_le_bytes())
                .unwrap();
            tx.write_all(&[RAW_PATHS_CHUNKED_TAG]).unwrap();
            tx.write_all(&[0u8; RAW_PATHS_HDR_LEN - 1]).unwrap();
            for _ in 0..chunks {
                tx.write_all(&3u32.to_le_bytes()).unwrap();
                tx.write_all(b"/a\0").unwrap();
            }
            if terminated {
                tx.write_all(&0u32.to_le_bytes()).unwrap();
            }
            drop(tx);
            let got: Vec<_> = read_raw_paths_frame(rx).unwrap().chunks.collect();
            assert_eq!(got.iter().filter(|c| c.is_ok()).count(), chunks);
            assert_eq!(got.iter().any(|c| c.is_err()), !terminated);
        }

        // Backward-compatible JSON Paths fallback:
        write_frame(
            &mut tx,
            &Response::Paths(PathsResponse {
                total_matches: 1,
                elapsed_us: 99,
                indexed_total: 100,
                paths: vec!["/workspace/x".into()],
            }),
        )
        .unwrap();
        let fb = read_raw_paths_frame(rx).unwrap();
        assert_eq!(fb.total_matches, 1);
        assert_eq!(list(fb), b"/workspace/x\0");
    }
}
