//! Low-latency length-prefixed socket protocol between `zenfindd` and clients (`zf`, `zenfind-ui`).

use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(windows)]
use std::os::windows::io::AsRawSocket;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::format::RootMeta;
use crate::index::MmapIndex;
use crate::query::{QueryModes, SortBy};
use crate::search::{
    DirStats, Encoding, Listing, PathsResponse, SearchOptions, SearchResponse, read_hits,
};
use crate::watcher::WatcherInfo;
use crate::zengrep::ContentSearchResult;

/// Strict cap on incoming client requests (protects daemon from malicious length prefixes).
pub const MAX_REQUEST_BYTES: usize = 1 << 20;
/// Cap on single JSON response frames.
const MAX_RESPONSE_BYTES: usize = 128 * 1024 * 1024;
/// First byte of a binary answer in one frame, and of one that goes on in length-prefixed chunks until
/// a zero length. JSON never starts with these.
const RAW_PATHS_TAGS: [u8; 2] = [0x01, 0x02];
const RAW_HITS_TAGS: [u8; 2] = [0x03, 0x04];
/// Tag, matches in all, microseconds taken and entries indexed (`u64`), entries that follow (`u32`).
const RAW_HDR_LEN: usize = 1 + 8 + 8 + 8 + 4;

/// A connection between the daemon and a client.
#[cfg(unix)]
pub type IpcStream = std::os::unix::net::UnixStream;
#[cfg(unix)]
pub type IpcListener = std::os::unix::net::UnixListener;
#[cfg(unix)]
pub type RawSock = std::os::fd::RawFd;

/// A connection between the daemon and a client, through this computer's loopback address: the
/// "socket" is a private file holding the port and a secret.
#[cfg(windows)]
pub type IpcStream = std::net::TcpStream;
#[cfg(windows)]
pub type IpcListener = std::net::TcpListener;
#[cfg(windows)]
pub type RawSock = std::os::windows::io::RawSocket;

/// The secret half each side of a Windows connection shows the other, so that neither another user's
/// program nor one that took over the port of a dead daemon gets any further.
#[cfg(windows)]
type Secret = [[u8; 16]; 2];

#[cfg(windows)]
static OWN_SECRET: std::sync::OnceLock<Secret> = std::sync::OnceLock::new();

#[cfg(windows)]
fn read_endpoint(socket_path: &Path) -> io::Result<(u16, Secret)> {
    let raw = std::fs::read(socket_path)?;
    let raw: [u8; 34] = raw
        .try_into()
        .map_err(|_| invalid_data("not a zenfindd socket file"))?;
    let mut secret = Secret::default();
    secret.as_flattened_mut().copy_from_slice(&raw[2..]);
    Ok((u16::from_le_bytes([raw[0], raw[1]]), secret))
}

/// Longest to wait for a daemon that is there but does not take connections.
const CONNECT_LIMIT: Duration = Duration::from_secs(2);

/// Connect to the daemon listening on `socket_path`.
pub fn connect_ipc(socket_path: &Path) -> io::Result<IpcStream> {
    connect_ipc_timeout(socket_path, CONNECT_LIMIT)
}

/// [`connect_ipc`] within `timeout`, or [`io::ErrorKind::TimedOut`]: connecting waits for as long as
/// the daemon has more connections pending than it takes.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn connect_ipc_timeout(socket_path: &Path, timeout: Duration) -> io::Result<IpcStream> {
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let path = socket_path.as_os_str().as_bytes();
    if path.is_empty() || path.len() >= addr.sun_path.len() || path.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a path a socket can have",
        ));
    }
    for (to, &from) in addr.sun_path.iter_mut().zip(path) {
        *to = from as libc::c_char;
    }
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let stream = IpcStream::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let deadline = std::time::Instant::now() + timeout;
    loop {
        // The time limit for sending covers connecting too.
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        stream.set_write_timeout(Some(left.max(Duration::from_millis(1))))?;
        let len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
        if unsafe { libc::connect(fd, (&raw const addr).cast(), len) } == 0 {
            break;
        }
        let err = io::Error::last_os_error();
        match err.kind() {
            io::ErrorKind::Interrupted if !left.is_zero() => {}
            io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "no room for another connection",
                ));
            }
            _ => return Err(err),
        }
    }
    stream.set_write_timeout(None)?;
    Ok(stream)
}

/// [`connect_ipc`]. On BSD/macOS XNU, `AF_UNIX` `connect` returns `ECONNREFUSED` both when a stale
/// socket has no listener and when a live daemon's `somaxconn` backlog (128 by default on macOS) is
/// momentarily full under a multi-agent connection burst, so retry boundedly within `timeout`.
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
pub fn connect_ipc_timeout(socket_path: &Path, timeout: Duration) -> io::Result<IpcStream> {
    let retry_cap = timeout.min(Duration::from_millis(120));
    let deadline = std::time::Instant::now() + retry_cap;
    let mut backoff = Duration::from_micros(250);
    loop {
        match IpcStream::connect(socket_path) {
            Ok(stream) => return Ok(stream),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::Interrupted
                ) =>
            {
                let now = std::time::Instant::now();
                if now >= deadline {
                    return Err(err);
                }
                std::thread::sleep(backoff.min(deadline - now));
                backoff = (backoff * 2).min(Duration::from_millis(8));
            }
            Err(err) => return Err(err),
        }
    }
}

/// [`connect_ipc`] within `timeout` for each step.
#[cfg(windows)]
pub fn connect_ipc_timeout(socket_path: &Path, timeout: Duration) -> io::Result<IpcStream> {
    let timeout = timeout.max(Duration::from_millis(1));
    let (port, [ours, theirs]) = read_endpoint(socket_path)?;
    let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    let mut stream = IpcStream::connect_timeout(&addr, timeout)?;
    stream.set_nodelay(true)?;
    set_rw_timeout(&stream, timeout)?;
    stream.write_all(&ours)?;
    let mut answer = [0u8; 16];
    stream.read_exact(&mut answer)?;
    if answer != theirs {
        return Err(io::ErrorKind::ConnectionRefused.into());
    }
    stream.set_read_timeout(None)?;
    stream.set_write_timeout(None)?;
    Ok(stream)
}

/// Listen on `socket_path`, for this user only (without mutating process-wide `umask`).
#[cfg(unix)]
pub fn bind_ipc(socket_path: &Path) -> io::Result<IpcListener> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        crate::paths::ensure_private_dir(parent)?;
    }
    let _ = std::fs::remove_file(socket_path);
    let listener = IpcListener::bind(socket_path)?;
    unsafe {
        let _ = libc::fchmod(listener.as_raw_fd(), 0o600);
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let _ = libc::listen(listener.as_raw_fd(), 1024);
    }
    if std::fs::symlink_metadata(socket_path).is_ok_and(|m| !m.file_type().is_symlink()) {
        let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(listener)
}

/// Listen on `socket_path`, for this user only.
#[cfg(windows)]
pub fn bind_ipc(socket_path: &Path) -> io::Result<IpcListener> {
    let listener = IpcListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let mut secret = Secret::default();
    crate::win::random_bytes(secret.as_flattened_mut())?;
    let secret = OWN_SECRET.get_or_init(|| secret);
    let port = listener.local_addr()?.port().to_le_bytes();
    let endpoint = [&port[..], secret.as_flattened()].concat();
    crate::paths::write_private_file(socket_path, &endpoint)?;
    Ok(listener)
}

/// Whether `socket_path` is something [`bind_ipc`] left behind, rather than somebody's file.
pub fn is_ipc_endpoint(socket_path: &Path) -> bool {
    #[cfg(unix)]
    return std::fs::symlink_metadata(socket_path)
        .is_ok_and(|m| std::os::unix::fs::FileTypeExt::is_socket(&m.file_type()));
    #[cfg(windows)]
    read_endpoint(socket_path).is_ok()
}

/// Wait up to `timeout_ms` for any of `socks` to have something to read or to be hung up, and say which
/// do. `None` when the time passed.
pub fn poll_readable(socks: &[RawSock], timeout_ms: i32) -> io::Result<Option<Vec<bool>>> {
    #[cfg(unix)]
    let (fds, n) = {
        let mut fds: Vec<libc::pollfd> = socks
            .iter()
            .map(|&fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        (fds, n)
    };
    #[cfg(windows)]
    let (fds, n) = {
        const POLLIN: i16 = 0x0300;
        let mut fds: Vec<crate::win::PollFd> = socks
            .iter()
            .map(|&fd| crate::win::PollFd {
                fd: fd as usize,
                events: POLLIN,
                revents: 0,
            })
            .collect();
        let n = crate::win::poll(&mut fds, timeout_ms)?;
        (fds, n)
    };
    Ok((n > 0).then(|| fds.iter().map(|p| p.revents != 0).collect()))
}

/// What [`poll_readable`] takes for `sock`.
#[cfg(unix)]
pub fn raw_sock(sock: &impl AsRawFd) -> RawSock {
    sock.as_raw_fd()
}

/// What [`poll_readable`] takes for `sock`.
#[cfg(windows)]
pub fn raw_sock(sock: &impl AsRawSocket) -> RawSock {
    sock.as_raw_socket()
}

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
    /// Folders the caller never opens or descends into (e.g. gitignored/hidden folders in `fd`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pruned: Vec<String>,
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
    /// Structured paths of directories to leave out, themselves included: applied directly without
    /// hitting the 64 KiB text query budget.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skip_dirs: Vec<String>,
    /// Optional whole-filesystem coverage check (`Some(true)` = `/` + all local mounts; `Some(false)` = any live root).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_whole_fs: Option<bool>,
}

/// Prefix of the refusal naming the folders in the way (NUL-separated), each after a `?` (contents may
/// have changed unseen) or a `!` (this user may not open it). Everything else is vouched for, so a caller
/// that can do without them, or reads them itself, may repeat the request without `dirs`.
pub const UNVOUCHED_PREFIX: &str = "unvouched:";

/// What [`Request::Query`] asks, for [`Request::QueryRawHits`].
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct QueryParams {
    pub query: String,
    #[serde(default)]
    pub modes: QueryModes,
    pub sort: SortBy,
    pub limit: usize,
    pub offset: usize,
    pub include_hidden: bool,
    #[serde(default)]
    pub skip_ignored: bool,
}

impl QueryParams {
    pub fn new(query: &str, modes: QueryModes, opts: &SearchOptions) -> Self {
        Self {
            query: query.to_string(),
            modes,
            sort: opts.sort,
            limit: opts.limit,
            offset: opts.offset,
            include_hidden: opts.include_hidden,
            skip_ignored: opts.skip_ignored,
        }
    }
}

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
    /// `Query` without its limit, answered in binary: about 8 times less to send and to decode.
    QueryRawHits(QueryParams),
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
        #[serde(default)]
        excludes: Vec<String>,
    },
    SetWatchLimit {
        spec: String,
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
    #[serde(default)]
    pub anon_rss_kib: u64,
    #[serde(default)]
    pub build_generation: u64,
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
        self.clear();
        let idx = Arc::new(MmapIndex::open(path)?);
        self.cached = Some((path.to_path_buf(), mtime, len, Arc::clone(&idx)));
        Ok(idx)
    }

    /// Release any fallback local mmap once `zenfindd` is reachable again.
    pub fn clear(&mut self) {
        if let Some((_, _, _, ref idx)) = self.cached {
            idx.release_pages();
        }
        self.cached = None;
    }
}

/// Total wall-clock write deadline for single-frame IPC messages (`30s`).
pub const FRAME_WRITE_DEADLINE: Duration = Duration::from_secs(30);
/// Total wall-clock write deadline for streaming IPC listings (`60s`).
pub const STREAM_WRITE_DEADLINE: Duration = Duration::from_secs(60);

#[inline]
fn invalid_data(msg: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

#[inline]
fn remaining_write_budget(deadline: std::time::Instant) -> io::Result<Duration> {
    let rem = deadline.saturating_duration_since(std::time::Instant::now());
    if rem.is_zero() {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "IPC write deadline exceeded",
        ))
    } else {
        Ok(rem)
    }
}

#[inline]
fn set_read_timeout_connected(stream: &IpcStream, dur: Duration) -> io::Result<()> {
    match stream.set_read_timeout(Some(dur.max(Duration::from_millis(1)))) {
        Ok(()) => Ok(()),
        // On macOS/BSD XNU, `setsockopt(SO_RCVTIMEO)` returns `EINVAL` (`InvalidInput`) once the
        // peer has finished writing and closed its end of an `AF_UNIX` socket, even while unread
        // response bytes sit in our receive buffer. A peer-closed socket cannot block in `read()`.
        Err(e) if e.kind() == io::ErrorKind::InvalidInput => Ok(()),
        Err(e) => Err(e),
    }
}

#[inline]
fn set_write_timeout_connected(stream: &IpcStream, dur: Duration) -> io::Result<()> {
    match stream.set_write_timeout(Some(dur.max(Duration::from_millis(1)))) {
        Ok(()) => Ok(()),
        // Let `write()`/`flush()` surface the underlying `BrokenPipe`/`ConnectionReset` or no-op
        // instead of failing early on XNU `setsockopt` `EINVAL` when the peer has already closed.
        Err(e) if e.kind() == io::ErrorKind::InvalidInput => Ok(()),
        Err(e) => Err(e),
    }
}

const MAX_WRITE_CHUNK: usize = 64 * 1024;

fn write_all_before(
    stream: &mut IpcStream,
    mut buf: &[u8],
    deadline: std::time::Instant,
) -> io::Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    let mut need_timeout = true;
    while !buf.is_empty() {
        let rem = remaining_write_budget(deadline)?;
        if need_timeout {
            set_write_timeout_connected(stream, rem)?;
        }
        let chunk = &buf[..buf.len().min(MAX_WRITE_CHUNK)];
        match stream.write(chunk) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "short write")),
            Ok(n) => {
                buf = &buf[n..];
                need_timeout = !buf.is_empty();
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => need_timeout = true,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn write_frame<T: serde::Serialize>(stream: &mut IpcStream, msg: &T) -> io::Result<()> {
    write_frame_with_cap(stream, msg, 256)
}

pub fn write_frame_with_cap<T: serde::Serialize>(
    stream: &mut IpcStream,
    msg: &T,
    cap_hint: usize,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(cap_hint.max(64));
    buf.extend_from_slice(&[0u8; 4]);
    serde_json::to_writer(&mut buf, msg).map_err(invalid_data)?;
    let len = u32::try_from(buf.len() - 4).map_err(|_| invalid_data("frame too large"))?;
    buf[0..4].copy_from_slice(&len.to_le_bytes());
    let orig_timeout = stream.write_timeout().ok().flatten();
    let budget = orig_timeout.map_or(FRAME_WRITE_DEADLINE, |t| t.min(FRAME_WRITE_DEADLINE));
    let deadline = std::time::Instant::now() + budget;
    let res = write_all_before(stream, &buf, deadline);
    let _ = stream.set_write_timeout(orig_timeout);
    res
}

fn raw_header(
    tag: u8,
    payload_len: usize,
    [total_matches, elapsed_us, indexed_total]: [u64; 3],
    count: usize,
) -> [u8; 4 + RAW_HDR_LEN] {
    let mut hdr = [0u8; 4 + RAW_HDR_LEN];
    hdr[..4].copy_from_slice(&((RAW_HDR_LEN + payload_len) as u32).to_le_bytes());
    hdr[4] = tag;
    hdr[5..13].copy_from_slice(&total_matches.to_le_bytes());
    hdr[13..21].copy_from_slice(&elapsed_us.to_le_bytes());
    hdr[21..29].copy_from_slice(&indexed_total.to_le_bytes());
    hdr[29..].copy_from_slice(&(count.min(u32::MAX as usize) as u32).to_le_bytes());
    hdr
}

fn write_two_slices_before(
    stream: &mut IpcStream,
    mut a: &[u8],
    mut b: &[u8],
    deadline: std::time::Instant,
) -> io::Result<()> {
    let mut need_timeout = true;
    while !a.is_empty() || !b.is_empty() {
        let rem = remaining_write_budget(deadline)?;
        if need_timeout {
            set_write_timeout_connected(stream, rem)?;
        }
        let res = if !a.is_empty() {
            let ca = &a[..a.len().min(MAX_WRITE_CHUNK)];
            let b_budget = MAX_WRITE_CHUNK.saturating_sub(ca.len());
            let cb = &b[..b.len().min(b_budget)];
            stream.write_vectored(&[io::IoSlice::new(ca), io::IoSlice::new(cb)])
        } else {
            stream.write(&b[..b.len().min(MAX_WRITE_CHUNK)])
        };
        let n = match res {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "short write")),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                need_timeout = true;
                continue;
            }
            Err(e) => return Err(e),
        };
        if n < a.len() {
            a = &a[n..];
        } else {
            b = &b[n - a.len()..];
            a = &[];
        }
        need_timeout = !a.is_empty() || !b.is_empty();
    }
    Ok(())
}

/// Answer with the results `opts` asks for: in one frame if they fit a single chunk, else chunk by
/// chunk, encoding later ones only once the client has taken the earlier.
/// Enforces `STREAM_WRITE_DEADLINE` (`60s`) per write chunk so stalled clients time out cleanly
/// while multi-gigabyte piped consumers can stream arbitrarily large listings at steady pace.
pub fn write_live_listing(
    stream: &mut IpcStream,
    live: &crate::index::LiveIndex,
    query: &crate::query::ParsedQuery,
    opts: &SearchOptions,
    encoding: Encoding,
) -> io::Result<()> {
    let orig_timeout = stream.write_timeout().ok().flatten();
    let res = write_live_listing_before(stream, live, query, opts, encoding);
    let _ = stream.set_write_timeout(orig_timeout);
    res
}

fn write_live_listing_before(
    stream: &mut IpcStream,
    live: &crate::index::LiveIndex,
    query: &crate::query::ParsedQuery,
    opts: &SearchOptions,
    encoding: Encoding,
) -> io::Result<()> {
    let chunk_deadline = || std::time::Instant::now() + STREAM_WRITE_DEADLINE;
    let (base, delta) = live.snapshot_state();
    let mut listing = Listing::new(&base, &delta, query, opts, encoding);
    let [single, chunked] = match encoding {
        Encoding::Paths { .. } => RAW_PATHS_TAGS,
        Encoding::Hits => RAW_HITS_TAGS,
    };
    let stats = [
        listing.total_matches,
        listing.elapsed_us,
        listing.indexed_total,
    ];
    let count = listing.count;
    let mut started = false;
    while let Some(part) = listing.next() {
        let mut rest = &part[..];
        while !rest.is_empty() {
            let (chunk, tail) = rest.split_at(encoding.piece_len(rest));
            rest = tail;
            let deadline = chunk_deadline();
            if !started && rest.is_empty() && listing.is_finished() {
                let hdr = raw_header(single, chunk.len(), stats, count);
                return write_two_slices_before(stream, &hdr, chunk, deadline);
            }
            if !started {
                started = true;
                write_all_before(stream, &raw_header(chunked, 0, stats, count), deadline)?;
            }
            write_two_slices_before(
                stream,
                &(chunk.len() as u32).to_le_bytes(),
                chunk,
                chunk_deadline(),
            )?;
        }
    }
    let deadline = chunk_deadline();
    if started {
        write_all_before(stream, &0u32.to_le_bytes(), deadline)
    } else {
        write_all_before(stream, &raw_header(single, 0, stats, count), deadline)
    }
}

/// Results whose chunks arrive as they are produced. Each holds whole entries in one [`Encoding`].
pub struct RawStream<'a> {
    pub total_matches: u64,
    pub elapsed_us: u64,
    pub indexed_total: u64,
    pub count: usize,
    /// The daemon did not answer: this is what the index file held when it was last written.
    pub offline: bool,
    /// An `Err` means the list was cut short: report it, never fall back.
    pub chunks: Box<dyn Iterator<Item = io::Result<Vec<u8>>> + 'a>,
}

impl<'a> From<Listing<'a>> for RawStream<'a> {
    fn from(l: Listing<'a>) -> Self {
        Self {
            total_matches: l.total_matches,
            elapsed_us: l.elapsed_us,
            indexed_total: l.indexed_total,
            count: l.count,
            offline: false,
            chunks: Box::new(l.map(Ok)),
        }
    }
}

impl RawStream<'_> {
    /// `live` for an answer of the daemon's, `offline` for one from the index file.
    pub fn mode<'m>(&self, live: &'m str, offline: &'m str) -> &'m str {
        if self.offline { offline } else { live }
    }

    /// All [`Encoding::Hits`] at once.
    pub fn into_response(self) -> io::Result<SearchResponse> {
        let mut hits = Vec::with_capacity(self.count.min(100_000));
        for chunk in self.chunks {
            for hit in read_hits(&chunk?) {
                hits.push(hit?.into());
            }
        }
        Ok(SearchResponse {
            total_matches: self.total_matches,
            elapsed_us: self.elapsed_us,
            indexed_total: self.indexed_total,
            hits,
        })
    }
}

fn paths_from_json(p: PathsResponse) -> RawStream<'static> {
    let mut data = Vec::with_capacity(p.paths.len().min(4_096) * 64);
    for s in &p.paths {
        data.extend_from_slice(s.as_bytes());
        data.push(0);
    }
    RawStream {
        total_matches: p.total_matches,
        elapsed_us: p.elapsed_us,
        indexed_total: p.indexed_total,
        count: p.paths.len(),
        offline: false,
        chunks: Box::new(std::iter::once(Ok(data))),
    }
}

#[inline]
fn read_stream_bytes(
    stream: &mut IpcStream,
    buf: &mut [u8],
    deadline: Option<std::time::Instant>,
) -> io::Result<()> {
    match deadline {
        Some(dl) => read_exact_before(stream, buf, dl),
        None => stream.read_exact(buf),
    }
}

#[inline]
fn read_u32_le(stream: &mut IpcStream, deadline: Option<std::time::Instant>) -> io::Result<usize> {
    let mut len_buf = [0u8; 4];
    read_stream_bytes(stream, &mut len_buf, deadline)?;
    Ok(u32::from_le_bytes(len_buf) as usize)
}

/// Next chunk of a `0x02` stream, or `None` at its `0u32` terminator.
fn read_stream_chunk(stream: &mut IpcStream) -> io::Result<Option<Vec<u8>>> {
    let len = read_u32_le(stream, None)?;
    if len == 0 {
        return Ok(None);
    }
    if len > 16 * 1024 * 1024 {
        return Err(invalid_data("invalid raw paths stream chunk size"));
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let fd = stream.as_raw_fd();
        let mut data: Vec<u8> = Vec::with_capacity(len);
        let ptr = data.as_mut_ptr();
        let mut filled = 0usize;
        while filled < len {
            // SAFETY: `ptr` comes from `Vec::with_capacity(len)` and `filled < len`, so
            // `ptr.add(filled)` is valid for `len - filled` writable bytes via `libc::read`.
            let rc = unsafe { libc::read(fd, ptr.add(filled).cast(), len - filled) };
            if rc == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "path stream cut short",
                ));
            }
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            filled += (rc as usize).min(len - filled);
        }
        // SAFETY: all `0..len` bytes were initialized by kernel `read` calls above.
        unsafe { data.set_len(len) };
        Ok(Some(data))
    }
    #[cfg(not(unix))]
    {
        let mut data = vec![0u8; len];
        stream.read_exact(&mut data).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                io::Error::new(io::ErrorKind::UnexpectedEof, "path stream cut short")
            } else {
                e
            }
        })?;
        Ok(Some(data))
    }
}

/// A binary answer that starts with one of `tags`, or else the JSON one that came instead: an error, or
/// results from an older daemon.
fn read_raw_frame(
    mut stream: IpcStream,
    tags: [u8; 2],
    deadline: Option<std::time::Instant>,
) -> io::Result<Result<RawStream<'static>, Response>> {
    let mut prefix = [0u8; 5];
    read_stream_bytes(&mut stream, &mut prefix, deadline)?;
    let len = u32::from_le_bytes(prefix[..4].try_into().unwrap()) as usize;
    if len == 0 || len > MAX_RESPONSE_BYTES {
        return Err(invalid_data("invalid IPC frame length"));
    }
    let tag = prefix[4];
    if !tags.contains(&tag) {
        let mut buf = vec![0u8; len];
        buf[0] = tag;
        read_stream_bytes(&mut stream, &mut buf[1..], deadline)?;
        return serde_json::from_slice(&buf).map(Err).map_err(invalid_data);
    }
    if len < RAW_HDR_LEN {
        return Err(invalid_data("truncated raw results header"));
    }
    let mut hdr = [0u8; RAW_HDR_LEN - 1];
    read_stream_bytes(&mut stream, &mut hdr, deadline)?;
    let number = |at: usize| u64::from_le_bytes(hdr[at..at + 8].try_into().unwrap());
    let mut results = RawStream {
        total_matches: number(0),
        elapsed_us: number(8),
        indexed_total: number(16),
        count: u32::from_le_bytes(hdr[24..].try_into().unwrap()) as usize,
        offline: false,
        chunks: Box::new(std::iter::empty()),
    };
    if tag == tags[0] {
        let mut data = vec![0u8; len - RAW_HDR_LEN];
        read_stream_bytes(&mut stream, &mut data, deadline)?;
        if !data.is_empty() {
            results.chunks = Box::new(std::iter::once(Ok(data)));
        }
        return Ok(Ok(results));
    }

    // Chunked stream. Restore a 30s per-chunk read timeout once the initial header has
    // arrived (`H6` keeps the first-byte deadline tight so wedged sockets fail fast).
    // Bounded 8-chunk (~8 MiB) queue absorbs short consumer stalls while capping client RAM.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let (tx, rx) = std::sync::mpsc::sync_channel::<io::Result<Vec<u8>>>(8);
    std::thread::Builder::new()
        .name("zf-ipc-chunk".into())
        .stack_size(256 * 1024)
        .spawn(move || {
            while let Some(chunk) = read_stream_chunk(&mut stream).transpose() {
                let failed = chunk.is_err();
                if tx.send(chunk).is_err() || failed {
                    return;
                }
            }
        })?;
    results.chunks = Box::new(rx.into_iter());
    Ok(Ok(results))
}

fn read_raw_paths(
    stream: IpcStream,
    deadline: Option<std::time::Instant>,
) -> io::Result<RawStream<'static>> {
    match read_raw_frame(stream, RAW_PATHS_TAGS, deadline)? {
        Ok(results) => Ok(results),
        Err(Response::Paths(p)) => Ok(paths_from_json(p)),
        Err(Response::Error(e)) => Err(io::Error::other(e)),
        Err(_) => Err(invalid_data("unexpected response to Paths request")),
    }
}

/// Read exactly `buf.len()` bytes before `deadline` (prevents slowloris 1-byte-per-second stalls).
fn read_exact_before(
    stream: &mut IpcStream,
    mut buf: &mut [u8],
    deadline: std::time::Instant,
) -> io::Result<()> {
    let mut need_timeout = true;
    while !buf.is_empty() {
        let rem = deadline
            .checked_duration_since(std::time::Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "request read deadline exceeded")
            })?;
        if need_timeout {
            set_read_timeout_connected(stream, rem)?;
        }
        match stream.read(buf) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof")),
            Ok(n) => {
                buf = &mut buf[n..];
                need_timeout = !buf.is_empty();
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => need_timeout = true,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn read_frame_inner<T: serde::de::DeserializeOwned>(
    stream: &mut IpcStream,
    max_bytes: usize,
    deadline: Option<std::time::Instant>,
) -> io::Result<T> {
    let len = read_u32_le(stream, deadline)?;
    if len == 0 || len > max_bytes {
        return Err(invalid_data("invalid IPC frame length"));
    }
    let mut buf = vec![0u8; len];
    read_stream_bytes(stream, &mut buf, deadline)?;
    serde_json::from_slice(&buf).map_err(invalid_data)
}

pub fn read_frame_limited_with_timeout<T: serde::de::DeserializeOwned>(
    stream: &mut IpcStream,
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
    stream: &mut IpcStream,
    max_bytes: usize,
) -> io::Result<T> {
    read_frame_inner(stream, max_bytes, None)
}

pub fn read_frame<T: serde::de::DeserializeOwned>(stream: &mut IpcStream) -> io::Result<T> {
    read_frame_limited(stream, MAX_RESPONSE_BYTES)
}

fn set_rw_timeout(stream: &IpcStream, timeout: Duration) -> io::Result<()> {
    set_read_timeout_connected(stream, timeout)?;
    set_write_timeout_connected(stream, timeout)
}

fn send_request_connected(
    mut stream: IpcStream,
    req: &Request,
    timeout: Duration,
) -> io::Result<Response> {
    set_rw_timeout(&stream, timeout)?;
    write_frame(&mut stream, req)?;
    read_frame(&mut stream)
}

/// Send one request to a running `zenfindd` socket and receive its response.
pub fn send_request(socket_path: &Path, req: &Request, timeout: Duration) -> io::Result<Response> {
    let stream = connect_ipc_timeout(socket_path, timeout.min(CONNECT_LIMIT))?;
    send_request_connected(stream, req, timeout)
}

/// [`send_request`] that gives up as soon as `cancel()` turns true while the daemon is still working.
/// The socket is dropped on return, which the daemon sees through [`peer_disconnected`].
/// [`Request::QueryRawHits`] gets the [`Response::Query`] it stands for.
pub fn send_request_cancellable(
    socket_path: &Path,
    req: &Request,
    timeout: Duration,
    cancel: &dyn Fn() -> bool,
) -> io::Result<Response> {
    if cancel() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "request cancelled",
        ));
    }
    let deadline = std::time::Instant::now() + timeout;
    let mut stream = connect_ipc_timeout(socket_path, timeout.min(CONNECT_LIMIT))?;
    set_rw_timeout(&stream, timeout)?;
    write_frame(&mut stream, req)?;
    let sock = [raw_sock(&stream)];
    loop {
        if cancel() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "request cancelled",
            ));
        }
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "daemon response timed out",
            ));
        }
        let slice_ms = left.as_millis().clamp(1, 25) as i32;
        match poll_readable(&sock, slice_ms) {
            Ok(None) => {}
            // Readable, or hung up: reading enforces the remaining total `deadline`
            // and reports EOF/hangup as an error.
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let Request::QueryRawHits(_) = req else {
        return read_frame_inner(&mut stream, MAX_RESPONSE_BYTES, Some(deadline));
    };
    match read_raw_frame(stream, RAW_HITS_TAGS, Some(deadline)) {
        Ok(Ok(results)) => results.into_response().map(Response::Query),
        Ok(Err(reply)) => Ok(reply),
        Err(e) => Err(e),
    }
}

/// True once the other end has closed the connection (never blocks, never consumes data).
pub fn peer_disconnected(stream: &IpcStream) -> bool {
    #[cfg(windows)]
    return matches!(poll_readable(&[raw_sock(stream)], 0), Ok(Some(_)))
        && matches!(stream.peek(&mut [0u8]), Ok(0) | Err(_));
    #[cfg(unix)]
    let mut b = 0u8;
    #[cfg(unix)]
    unsafe {
        libc::recv(
            stream.as_raw_fd(),
            &mut b as *mut u8 as *mut libc::c_void,
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        ) == 0
    }
}

#[inline]
fn is_daemon_fallback_error(msg: &str) -> bool {
    msg.contains("permission denied") || msg.contains("requires root") || msg.contains(DAEMON_BUSY)
}

/// How the daemon turns away a connection when it already serves as many as it can.
const DAEMON_BUSY: &str = "daemon busy";

/// Put a question to the daemon within `timeout`, and again up to `retries` times while it is too busy
/// for one more. The outer `Err` is a daemon that cannot be reached. `ask` gets the time left, and puts
/// what the daemon has against the question as [`io::ErrorKind::Other`].
fn ask_daemon<T>(
    socket_path: &Path,
    timeout: Duration,
    retries: u32,
    mut ask: impl FnMut(IpcStream, Duration) -> io::Result<T>,
) -> io::Result<io::Result<T>> {
    let deadline = std::time::Instant::now() + timeout;
    let left = || deadline.saturating_duration_since(std::time::Instant::now());
    let mut tries = 0;
    loop {
        let stream = connect_ipc_timeout(socket_path, left().min(CONNECT_LIMIT))?;
        match ask(stream, left().max(Duration::from_millis(1))) {
            Err(e) if tries < retries && e.to_string().contains(DAEMON_BUSY) => {}
            answer => return Ok(answer),
        }
        tries += 1;
        // Everyone turned away at the same moment must not come back at the same moment.
        let clock = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        let seed = clock.map_or(0, |t| t.subsec_micros()) ^ std::process::id();
        let pause = Duration::from_micros(u64::from(2_000 + seed % 4_000) << tries.min(4));
        std::thread::sleep(pause.min(left()));
    }
}

/// [`ask_daemon`] for callers that can do with the index file: `None` when they have to.
fn ask_daemon_or_none<T>(
    timeout: Duration,
    ask: impl FnMut(IpcStream, Duration) -> io::Result<T>,
) -> io::Result<Option<T>> {
    let e = match ask_daemon(&crate::paths::preferred_socket_path(), timeout, 3, ask) {
        Ok(Ok(answer)) => return Ok(Some(answer)),
        Ok(Err(e)) if e.kind() == io::ErrorKind::Other => {
            let fallback = is_daemon_fallback_error(&e.to_string());
            return if fallback { Ok(None) } else { Err(e) };
        }
        Ok(Err(e)) => e,
        Err(e) if e.kind() == io::ErrorKind::TimedOut => e,
        // No daemon is running.
        Err(_) => return Ok(None),
    };
    warn_using_snapshot(&e);
    Ok(None)
}

#[inline]
fn query_mentions_dupe(query: &str) -> bool {
    let b = query.as_bytes();
    b.windows(5).any(|w| w.eq_ignore_ascii_case(b"dupe:"))
        || b.windows(4).any(|w| w.eq_ignore_ascii_case(b"dup:"))
}

#[inline]
fn daemon_query_timeout(query: &str) -> Duration {
    if query_mentions_dupe(query) {
        Duration::from_secs(15)
    } else {
        Duration::from_millis(2_500)
    }
}

/// Shared daemon-first RPC with transparent local `.zfn` mmap fallback when `zenfindd` is offline or busy.
fn rpc_daemon_or_local<T>(
    req: Request,
    timeout: Duration,
    err_kind: io::ErrorKind,
    extract: impl FnOnce(Response) -> Result<T, &'static str>,
    local_fallback: impl FnOnce(&MmapIndex) -> io::Result<T>,
) -> io::Result<(T, bool)> {
    let answer = ask_daemon_or_none(timeout, |stream, left| {
        match send_request_connected(stream, &req, left)? {
            Response::Error(e) => Err(io::Error::other(e)),
            resp => Ok(resp),
        }
    });
    if let Some(resp) = answer.map_err(|e| io::Error::new(err_kind, e))? {
        return extract(resp)
            .map(|v| (v, true))
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg));
    }
    crate::ensure_cli_search_pool();
    let idx = MmapIndex::open(&crate::paths::preferred_index_path())?;
    let val = local_fallback(&idx)?;
    idx.release_cold_pages();
    Ok((val, false))
}

#[inline]
fn parse_query_checked(query: &str, modes: QueryModes) -> io::Result<crate::query::ParsedQuery> {
    let parsed = crate::query::ParsedQuery::parse_with_modes(query, modes);
    if let Some(err) = parsed.error {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, err));
    }
    Ok(parsed)
}

/// Execute a search via the live `zenfindd` daemon socket, transparently falling back to
/// direct zero-copy mmap search when the daemon socket is unreachable or unresponsive.
pub fn query_daemon_or_local(
    query: &str,
    modes: QueryModes,
    opts: &SearchOptions,
) -> io::Result<SearchResponse> {
    query_raw_hits_or_local(query, modes, opts)?.into_response()
}

/// [`query_daemon_or_local`] that hands over the hits as they arrive, for [`read_hits`].
pub fn query_raw_hits_or_local(
    query: &str,
    modes: QueryModes,
    opts: &SearchOptions,
) -> io::Result<RawStream<'static>> {
    let req = Request::QueryRawHits(QueryParams::new(query, modes, opts));
    let answer = ask_daemon_or_none(daemon_query_timeout(query), |stream, left| {
        raw_hits_from(stream, &req, left)
    });
    match answer.map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))? {
        Some(results) => Ok(results),
        None => list_from_index_file(query, modes, opts, Encoding::Hits),
    }
}

fn raw_hits_from(
    mut stream: IpcStream,
    req: &Request,
    timeout: Duration,
) -> io::Result<RawStream<'static>> {
    let deadline = std::time::Instant::now() + timeout;
    set_rw_timeout(&stream, timeout)?;
    write_frame(&mut stream, req)?;
    match read_raw_frame(stream, RAW_HITS_TAGS, Some(deadline))? {
        Ok(results) => Ok(results),
        Err(Response::Error(e)) => Err(io::Error::other(e)),
        Err(_) => Err(invalid_data("unexpected response to QueryRawHits request")),
    }
}

fn warn_using_snapshot(e: &io::Error) {
    eprintln!(
        "[zenfind] warning: live daemon did not respond ({e}); serving cached index snapshot"
    );
}

fn list_from_index_file(
    query: &str,
    modes: QueryModes,
    opts: &SearchOptions,
    encoding: Encoding,
) -> io::Result<RawStream<'static>> {
    let parsed = parse_query_checked(query, modes)?;
    crate::ensure_cli_search_pool();
    let idx = std::sync::Arc::new(MmapIndex::open(&crate::paths::preferred_index_path())?);
    let mut results = RawStream::from(Listing::of_owned_index(idx, parsed, opts, encoding));
    results.offline = true;
    Ok(results)
}

fn send_raw_paths_connected(
    mut stream: IpcStream,
    query: &str,
    modes: QueryModes,
    opts: &SearchOptions,
    require_watched: Option<WatchedGuard>,
    initial_timeout: Duration,
) -> io::Result<RawStream<'static>> {
    let deadline = std::time::Instant::now() + initial_timeout;
    let _ = set_rw_timeout(&stream, initial_timeout);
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
    read_raw_paths(stream, Some(deadline))
}

fn send_raw_paths_request(
    query: &str,
    modes: QueryModes,
    opts: &SearchOptions,
    require_watched: Option<WatchedGuard>,
    initial_timeout: Duration,
) -> io::Result<RawStream<'static>> {
    let sock = crate::paths::preferred_socket_path();
    ask_daemon(&sock, initial_timeout, 1, |stream, left| {
        send_raw_paths_connected(stream, query, modes, opts, require_watched.clone(), left)
    })?
}

/// Execute a zero-copy binary path-only search via `zenfindd` (supports unbounded chunked streaming),
/// falling back to local mmap when the daemon socket is unreachable or unresponsive.
pub fn query_raw_paths_or_local(
    query: &str,
    modes: QueryModes,
    opts: &SearchOptions,
) -> io::Result<RawStream<'static>> {
    let answer = ask_daemon_or_none(daemon_query_timeout(query), |stream, left| {
        send_raw_paths_connected(stream, query, modes, opts, None, left)
    })?;
    if let Some(results) = answer {
        return Ok(results);
    }
    let encoding = Encoding::Paths { dir_slash: false };
    list_from_index_file(query, modes, opts, encoding)
}

/// Execute a strictly live-consistent streaming path search via `zenfindd` for `zf-shim` (`find` / `fd`),
/// sharing a single caller-supplied deadline budget.
///
/// Never falls back to offline `.zfn` mmap: if `zenfindd` is offline, wedged, arming, reconciling,
/// or any target directory is outside live watcher coverage, returns `Err` so the shim delegates
/// untouched to the system binary.
pub fn query_live_shim_paths_with_timeout(
    query: &str,
    modes: QueryModes,
    opts: &SearchOptions,
    guard: WatchedGuard,
    timeout: Duration,
) -> io::Result<RawStream<'static>> {
    if timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "shim budget exhausted",
        ));
    }
    send_raw_paths_request(query, modes, opts, Some(guard), timeout)
}

/// True when indexed `roots` cover `/` and every non-excluded local mount.
pub fn roots_cover_all_local_mounts(roots: &[RootMeta]) -> bool {
    if !roots.iter().any(|r| r.path == "/") {
        return false;
    }
    for m in crate::scanner::discover_local_mounts() {
        let Some(mp) = m.path.to_str() else {
            return false;
        };
        if !crate::scanner::is_excluded_path(mp) && !roots.iter().any(|r| r.path == mp) {
            return false;
        }
    }
    true
}

#[inline]
fn plocate_scoped_ok() -> bool {
    std::env::var_os("ZENFIND_PLOCATE_SCOPED_OK").is_some_and(|v| v == "1")
}

/// Execute a live whole-filesystem path search for `zf-shim` (`plocate`) in a single IPC roundtrip!
pub fn query_live_plocate_paths(
    query: &str,
    modes: QueryModes,
    opts: &SearchOptions,
) -> io::Result<RawStream<'static>> {
    let guard = WatchedGuard {
        require_whole_fs: Some(!plocate_scoped_ok()),
        ..WatchedGuard::default()
    };
    send_raw_paths_request(query, modes, opts, Some(guard), Duration::from_millis(450))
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
    tree_daemon_or_local_with_source(
        root_dir,
        max_depth,
        include_hidden,
        skip_ignored,
        dirs_only,
        show_sizes,
        max_entries,
    )
    .map(|(v, _)| v)
}

pub type TreeSummary = (String, usize, usize, bool, u64);

#[allow(clippy::too_many_arguments)]
pub fn tree_daemon_or_local_with_source(
    root_dir: &str,
    max_depth: usize,
    include_hidden: bool,
    skip_ignored: bool,
    dirs_only: bool,
    show_sizes: bool,
    max_entries: usize,
) -> io::Result<(TreeSummary, bool)> {
    rpc_daemon_or_local(
        Request::Tree {
            root_dir: root_dir.to_string(),
            max_depth,
            include_hidden,
            skip_ignored,
            dirs_only,
            show_sizes,
            max_entries,
        },
        Duration::from_secs(6),
        io::ErrorKind::NotFound,
        |resp| match resp {
            Response::Tree {
                output,
                dirs,
                files,
                truncated,
                elapsed_us,
            } => Ok((output, dirs, files, truncated, elapsed_us)),
            _ => Err("unexpected response to Tree request"),
        },
        |idx| {
            let t0 = std::time::Instant::now();
            let (o, d, f, tr) = crate::search::render_cached_tree(
                idx,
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
        },
    )
}

pub fn stats_daemon_or_local(
    root_dir: &str,
    include_hidden: bool,
    skip_ignored: bool,
    top_n: usize,
) -> io::Result<DirStats> {
    stats_daemon_or_local_with_source(root_dir, include_hidden, skip_ignored, top_n).map(|(v, _)| v)
}

pub fn stats_daemon_or_local_with_source(
    root_dir: &str,
    include_hidden: bool,
    skip_ignored: bool,
    top_n: usize,
) -> io::Result<(DirStats, bool)> {
    rpc_daemon_or_local(
        Request::Stats {
            root_dir: root_dir.to_string(),
            include_hidden,
            skip_ignored,
            top_n,
        },
        Duration::from_secs(6),
        io::ErrorKind::NotFound,
        |resp| match resp {
            Response::Stats(st) => Ok(st),
            _ => Err("unexpected response to Stats request"),
        },
        |idx| {
            crate::search::compute_dir_stats(idx, root_dir, include_hidden, skip_ignored, top_n)
                .map_err(|e| io::Error::new(io::ErrorKind::NotFound, e))
        },
    )
}

/// Whoever knows this daemon's secret runs as the user it belongs to. Reports that user as `(0, 0)`,
/// and must be the first to read from an accepted `stream`.
#[cfg(windows)]
pub fn peer_credentials(mut stream: &IpcStream) -> io::Result<(u32, u32)> {
    let [theirs, ours] = OWN_SECRET.get().ok_or(io::ErrorKind::PermissionDenied)?;
    let prev_rd = stream.read_timeout().ok().flatten();
    let prev_wr = stream.write_timeout().ok().flatten();
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_millis(150)))?;
    let mut shown = [0u8; 16];
    let rd_res = stream.read_exact(&mut shown);
    let _ = stream.set_read_timeout(prev_rd);
    rd_res?;
    // Looks at every byte, so the time taken says nothing about where they differ.
    let differing = shown.iter().zip(theirs).fold(0, |d, (a, b)| d | (a ^ b));
    if differing != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    stream.set_write_timeout(Some(Duration::from_millis(150)))?;
    let wr_res = stream.write_all(ours);
    let _ = stream.set_write_timeout(prev_wr);
    wr_res?;
    Ok((0, 0))
}

/// Verify caller credentials (`uid`, `gid`) via `getpeereid` on macOS and BSDs.
#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "solaris",
        target_os = "illumos",
    ))
))]
pub fn peer_credentials(stream: &IpcStream) -> io::Result<(u32, u32)> {
    let (mut uid, mut gid) = (u32::MAX, u32::MAX);
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((uid, gid))
}

/// Verify caller credentials (`uid`, `gid`) via `getpeerucred` on Solaris and Illumos.
#[cfg(any(target_os = "solaris", target_os = "illumos"))]
pub fn peer_credentials(stream: &IpcStream) -> io::Result<(u32, u32)> {
    let mut ucred: *mut libc::ucred_t = std::ptr::null_mut();
    if unsafe { libc::getpeerucred(stream.as_raw_fd(), &mut ucred) } != 0 || ucred.is_null() {
        return Err(io::Error::last_os_error());
    }
    let uid = unsafe { libc::ucred_geteuid(ucred) };
    let gid = unsafe { libc::ucred_getegid(ucred) };
    unsafe { libc::ucred_free(ucred) };
    if uid == u32::MAX || gid == u32::MAX {
        return Err(io::Error::last_os_error());
    }
    Ok((uid, gid))
}

/// Verify caller credentials (`uid`, `gid`) via `SO_PEERCRED` on Linux and Android Unix domain sockets.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn peer_credentials(stream: &IpcStream) -> io::Result<(u32, u32)> {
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

pub fn peer_uid(stream: &IpcStream) -> io::Result<u32> {
    peer_credentials(stream).map(|(uid, _)| uid)
}

/// `(current, peak)` memory of this process in KiB. FreeBSD only tells the peak here.
#[cfg(all(unix, not(target_os = "linux")))]
fn rss_kib() -> (u64, u64) {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    let peak = ru.ru_maxrss.max(0) as u64;
    #[cfg(target_os = "macos")]
    {
        // Bytes here, KiB on the BSDs.
        let peak = peak / 1024;
        let mut ti: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
        let size = size_of::<libc::proc_taskinfo>() as libc::c_int;
        let got = unsafe {
            libc::proc_pidinfo(
                libc::getpid(),
                libc::PROC_PIDTASKINFO,
                0,
                (&mut ti as *mut libc::proc_taskinfo).cast(),
                size,
            )
        };
        let now = if got == size {
            ti.pti_resident_size / 1024
        } else {
            peak
        };
        (now, peak)
    }
    #[cfg(not(target_os = "macos"))]
    (peak, peak)
}

#[cfg(windows)]
use crate::win::working_set_kib as rss_kib;

/// Current memory of this process in KiB.
#[cfg(not(target_os = "linux"))]
pub fn current_rss_kib() -> u64 {
    rss_kib().0
}

/// Peak memory of this process in KiB.
#[cfg(not(target_os = "linux"))]
pub fn current_hwm_kib() -> u64 {
    rss_kib().1
}

/// Private memory of this process in KiB: 0, for not known.
#[cfg(not(target_os = "linux"))]
pub fn current_anon_rss_kib() -> u64 {
    0
}

/// Read current process RSS in KiB from `/proc/self/statm` into a stack buffer (zero heap allocs).
#[cfg(target_os = "linux")]
pub fn current_rss_kib() -> u64 {
    let mut buf = [0u8; 64];
    let Some(resident_pages) = crate::read_proc_buf("/proc/self/statm", &mut buf)
        .and_then(|s| s.split_ascii_whitespace().nth(1))
        .and_then(|v| v.parse::<u64>().ok())
    else {
        return 0;
    };
    resident_pages.saturating_mul((crate::os_page_size() as u64) >> 10)
}

/// Read true post-`execve` peak RSS (`VmHWM`) in KiB from `/proc/self/status` into a stack buffer
/// (zero heap, zero `mmap`). Unlike `getrusage(RUSAGE_SELF).ru_maxrss`, `VmHWM` tracks `mm->hiwater_rss`
/// for *this* address space only and is NEVER contaminated by a 20+ GiB parent browser/IDE across `fork+exec`.
#[cfg(target_os = "linux")]
pub fn current_hwm_kib() -> u64 {
    let mut buf = [0u8; 2048];
    crate::read_proc_buf("/proc/self/status", &mut buf)
        .and_then(|s| crate::parse_proc_field_kib(s, "VmHWM:"))
        .unwrap_or_else(current_rss_kib)
}

/// Read current anonymous heap RSS (`RssAnon`) in KiB from `/proc/self/status` into a stack buffer
/// (zero heap, zero `mmap`), separating private heap allocations from reclaimable `.zfn` file pages.
#[cfg(target_os = "linux")]
pub fn current_anon_rss_kib() -> u64 {
    let mut buf = [0u8; 2048];
    crate::read_proc_buf("/proc/self/status", &mut buf)
        .and_then(|s| crate::parse_proc_field_kib(s, "RssAnon:"))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::search::{HitRef, push_hit};

    fn pair() -> (IpcStream, IpcStream) {
        #[cfg(unix)]
        return IpcStream::pair().unwrap();
        #[cfg(windows)]
        {
            let listener = IpcListener::bind(("127.0.0.1", 0)).unwrap();
            let tx = IpcStream::connect(listener.local_addr().unwrap()).unwrap();
            (tx, listener.accept().unwrap().0)
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_daemon_that_takes_no_connections_is_given_up_on_in_time() {
        let d = crate::TestScratchDir::new("zenfind-test", "connect");
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("zf.sock");
        let gone = connect_ipc(&path).unwrap_err();
        assert_eq!(gone.kind(), io::ErrorKind::NotFound);

        // Room for one connection that nobody accepts.
        let listener = IpcListener::bind(&path).unwrap();
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
        let first = connect_ipc(&path).unwrap();
        assert_eq!(first.write_timeout().unwrap(), None);
        let started = std::time::Instant::now();
        let full = connect_ipc_timeout(&path, Duration::from_millis(40)).unwrap_err();
        assert_eq!(full.kind(), io::ErrorKind::TimedOut, "{full}");
        assert!(started.elapsed() < Duration::from_secs(1));

        // One accepted while somebody waits lets them in.
        std::thread::scope(|s| {
            let waiting = s.spawn(|| connect_ipc(&path));
            std::thread::sleep(Duration::from_millis(30));
            listener.accept().unwrap();
            waiting.join().unwrap().unwrap();
        });
    }

    #[cfg(unix)]
    #[test]
    fn a_busy_daemon_is_asked_again() {
        let d = crate::TestScratchDir::new("zenfind-test", "busy");
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("zf.sock");
        let _listener = IpcListener::bind(&path).unwrap();
        let ask = |busy: u32, retries: u32| {
            let mut asked = 0;
            let answer = ask_daemon(&path, Duration::from_secs(5), retries, |_, _| {
                asked += 1;
                if asked <= busy {
                    return Err(io::Error::other("daemon busy; retry momentarily"));
                }
                Ok(())
            });
            (asked, answer.unwrap().is_ok())
        };
        assert_eq!(ask(0, 3), (1, true));
        assert_eq!(ask(2, 3), (3, true));
        assert_eq!(ask(9, 3), (4, false));
        assert_eq!(ask(1, 0), (1, false));
    }

    #[cfg(windows)]
    #[test]
    fn a_client_reaches_the_daemon_through_its_socket_path() {
        let d = crate::TestScratchDir::new("zenfind-test", "ipc");
        let path = d.join("zf.sock");
        assert!(!is_ipc_endpoint(&path));
        let listener = bind_ipc(&path).unwrap();
        assert!(is_ipc_endpoint(&path));
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let who = peer_uid(&stream).unwrap();
            stream.write_all(b"hello").unwrap();
            // An impostor that does not know the secret.
            let mut other = IpcStream::connect(listener.local_addr().unwrap()).unwrap();
            other.write_all(&[7; 16]).unwrap();
            assert!(peer_uid(&listener.accept().unwrap().0).is_err());
            who
        });
        let mut client = connect_ipc(&path).unwrap();
        let mut said = [0u8; 5];
        client.read_exact(&mut said).unwrap();
        assert_eq!(&said, b"hello");
        assert_eq!(server.join().unwrap(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn bind_ipc_sets_0700_parent_and_0600_socket_without_touching_umask() {
        use std::os::unix::fs::PermissionsExt;
        let d = crate::TestScratchDir::new("zenfind-test", "ipc_unix_mode");
        let priv_dir = d.join("run");
        let path = priv_dir.join("zf.sock");
        let listener = bind_ipc(&path).unwrap();
        assert!(is_ipc_endpoint(&path));
        let dir_mode = std::fs::metadata(&priv_dir).unwrap().permissions().mode() & 0o777;
        let sock_mode = std::fs::symlink_metadata(&path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(sock_mode, 0o600);
        drop(listener);
    }

    #[test]
    fn a_wake_up_is_seen_once() {
        let fd = crate::open_wake_fd();
        let sock = [crate::wake_fd_sock(fd)];
        assert_eq!(poll_readable(&sock, 0).unwrap(), None);
        crate::signal_wake_fd(fd);
        crate::signal_wake_fd(fd);
        assert_eq!(poll_readable(&sock, 1_000).unwrap(), Some(vec![true]));
        crate::drain_wake_fd(fd);
        assert_eq!(poll_readable(&sock, 0).unwrap(), None);
        crate::close_wake_fd(fd);
    }

    #[test]
    fn raw_paths_single_chunked_and_json_roundtrip() {
        let (mut tx, rx) = pair();
        let list =
            |s: RawStream<'static>| -> Vec<u8> { s.chunks.flat_map(|c| c.unwrap()).collect() };
        let data = b"/workspace/a.rs\0/workspace/b.rs\0";
        let hdr = raw_header(RAW_PATHS_TAGS[0], data.len(), [12345, 420, 36_000_000], 2);
        write_two_slices_before(
            &mut tx,
            &hdr,
            data,
            std::time::Instant::now() + STREAM_WRITE_DEADLINE,
        )
        .unwrap();
        let decoded = read_raw_paths(rx.try_clone().unwrap(), None).unwrap();
        assert_eq!(decoded.total_matches, 12345);
        assert_eq!(decoded.elapsed_us, 420);
        assert_eq!(decoded.indexed_total, 36_000_000);
        assert_eq!(decoded.count, 2);
        assert_eq!(list(decoded), b"/workspace/a.rs\0/workspace/b.rs\0");

        // Chunked stream: complete, then cut short before its terminator.
        for (terminated, chunks) in [(true, 3), (false, 2)] {
            let (mut tx, rx) = pair();
            tx.write_all(&(RAW_HDR_LEN as u32).to_le_bytes()).unwrap();
            tx.write_all(&[RAW_PATHS_TAGS[1]]).unwrap();
            tx.write_all(&[0u8; RAW_HDR_LEN - 1]).unwrap();
            for _ in 0..chunks {
                tx.write_all(&3u32.to_le_bytes()).unwrap();
                tx.write_all(b"/a\0").unwrap();
            }
            if terminated {
                tx.write_all(&0u32.to_le_bytes()).unwrap();
            }
            drop(tx);
            let got: Vec<_> = read_raw_paths(rx, None).unwrap().chunks.collect();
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
        let fb = read_raw_paths(rx, None).unwrap();
        assert_eq!(fb.total_matches, 1);
        assert_eq!(list(fb), b"/workspace/x\0");
    }

    fn encode_hits(r: &SearchResponse) -> Vec<u8> {
        let mut buf = Vec::new();
        for h in &r.hits {
            push_hit(&mut buf, &HitRef::from(h));
        }
        buf
    }

    #[test]
    fn raw_hits_stream_handles_binary_hits_explicit_errors_and_eof_without_paging() {
        let hit = |i: usize| crate::search::SearchHit {
            path: format!("/d/f{i}"),
            parent: "/d".into(),
            name: format!("f{i}"),
            size: i as u64,
            mtime_sec: -(i as i64),
            is_dir: i % 2 == 0,
            is_symlink: false,
            match_start: (i % 3 == 0).then_some(0),
            match_end: (i % 3 == 0).then_some(1),
        };
        let respond = |hits: Vec<_>| SearchResponse {
            total_matches: 9,
            elapsed_us: 5,
            indexed_total: 70,
            hits,
        };
        let dir = crate::TestScratchDir::new("zenfind-test", "hits_ipc");
        let sock = dir.join("zf.sock");
        let listener = bind_ipc(&sock).unwrap();
        let server = std::thread::spawn(move || {
            for mode in ["error", "hits", "hangup"] {
                let (mut stream, _) = listener.accept().unwrap();
                #[cfg(windows)]
                peer_uid(&stream).unwrap();
                match (mode, read_frame::<Request>(&mut stream).unwrap()) {
                    ("error", Request::QueryRawHits(_)) => {
                        write_frame(&mut stream, &Response::Error("no".into())).unwrap();
                    }
                    ("hits", Request::QueryRawHits(p)) => {
                        let rows: Vec<_> = (p.offset..9).take(p.limit).map(hit).collect();
                        let count = rows.len();
                        let data = encode_hits(&respond(rows));
                        let hdr = raw_header(RAW_HITS_TAGS[1], 0, [9, 5, 70], count);
                        stream.write_all(&hdr).unwrap();
                        stream
                            .write_all(&(data.len() as u32).to_le_bytes())
                            .unwrap();
                        stream.write_all(&data).unwrap();
                        stream.write_all(&[0; 4]).unwrap();
                    }
                    ("hangup", Request::QueryRawHits(_)) => {}
                    _ => unreachable!(),
                }
            }
        });
        let ask_raw = |query: &str| {
            let opts = SearchOptions {
                offset: 1,
                limit: 7,
                ..Default::default()
            };
            let params = QueryParams::new(query, QueryModes::default(), &opts);
            let stream = connect_ipc(&sock).unwrap();
            raw_hits_from(
                stream,
                &Request::QueryRawHits(params),
                Duration::from_secs(5),
            )
        };
        let names = |s: RawStream| -> Vec<String> {
            assert_eq!((s.total_matches, s.elapsed_us, s.indexed_total), (9, 5, 70));
            let count = s.count;
            let r = s.into_response().unwrap();
            assert_eq!(r.hits.len(), count);
            r.hits.into_iter().map(|h| h.name).collect()
        };
        assert_eq!(ask_raw("bad").err().unwrap().to_string(), "no");
        assert_eq!(
            names(ask_raw("x").unwrap()),
            ["f1", "f2", "f3", "f4", "f5", "f6", "f7"]
        );
        // UnexpectedEof returns a single error cleanly without triggering O(N^2) page-by-page rescans.
        assert_eq!(
            ask_raw("x").err().unwrap().kind(),
            io::ErrorKind::UnexpectedEof
        );
        server.join().unwrap();
    }

    #[test]
    fn a_slow_consumer_never_blocks_the_daemon_writing_a_long_stream() {
        let (mut tx, rx) = pair();
        tx.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        tx.write_all(&(RAW_HDR_LEN as u32).to_le_bytes()).unwrap();
        tx.write_all(&[RAW_PATHS_TAGS[1]]).unwrap();
        tx.write_all(&[0u8; RAW_HDR_LEN - 1]).unwrap();
        let resp = read_raw_paths(rx, None).unwrap();

        // First 8 chunks (4 MiB >> socket buffer) buffer without blocking even before any read;
        // then backpressure bounds client RAM while a slow consumer drains all 24 chunks.
        let chunk = |i: u8| vec![b'a' + i; 512 * 1024];
        for i in 0..8 {
            let data = chunk(i);
            tx.write_all(&(data.len() as u32).to_le_bytes()).unwrap();
            tx.write_all(&data).unwrap();
        }
        let writer = std::thread::spawn(move || {
            for i in 8..24 {
                let data = chunk(i);
                tx.write_all(&(data.len() as u32).to_le_bytes()).unwrap();
                tx.write_all(&data).unwrap();
            }
            tx.write_all(&0u32.to_le_bytes()).unwrap();
        });
        let got: Vec<Vec<u8>> = resp.chunks.map(Result::unwrap).collect();
        writer.join().unwrap();
        assert_eq!(got.len(), 24);
        assert!(got.iter().zip(0..).all(|(g, i)| *g == chunk(i)));
    }

    #[test]
    fn read_raw_paths_frame_enforces_total_deadline_on_trickling_peer() {
        let (mut tx, rx) = pair();
        let writer = std::thread::spawn(move || {
            let len = (RAW_HDR_LEN + 64) as u32;
            let _ = tx.write_all(&len.to_le_bytes());
            let _ = tx.write_all(&[RAW_PATHS_TAGS[0]]);
            for _ in 0..20 {
                std::thread::sleep(Duration::from_millis(25));
                if tx.write_all(&[0u8; 4]).is_err() {
                    break;
                }
            }
        });
        let t0 = std::time::Instant::now();
        let dl = t0 + Duration::from_millis(80);
        let err = read_raw_paths(rx, Some(dl))
            .err()
            .expect("trickling peer must time out at total deadline");
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ),
            "expected timeout/wouldblock, got {err:?}"
        );
        assert!(
            t0.elapsed() < Duration::from_millis(300),
            "total deadline was not enforced: elapsed={:?}",
            t0.elapsed()
        );
        let _ = writer.join();
    }

    #[test]
    fn peer_disconnect_is_seen_without_consuming_data() {
        let (mut tx, mut rx) = pair();
        assert!(!peer_disconnected(&rx));
        tx.write_all(b"x").unwrap();
        assert!(!peer_disconnected(&rx));
        let mut b = [0u8; 1];
        rx.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"x");
        drop(tx);
        assert!(peer_disconnected(&rx));
    }

    #[test]
    fn write_before_enforces_total_deadline_against_slowloris_reader() {
        let (mut tx, mut rx) = pair();
        #[cfg(unix)]
        unsafe {
            use std::os::fd::AsRawFd;
            let small: libc::c_int = 4_096;
            libc::setsockopt(
                tx.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&raw const small).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                rx.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&raw const small).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }

        #[cfg(windows)]
        unsafe {
            #[link(name = "ws2_32")]
            unsafe extern "system" {
                fn setsockopt(
                    s: usize,
                    level: i32,
                    optname: i32,
                    optval: *const u8,
                    optlen: i32,
                ) -> i32;
            }
            const SOL_SOCKET: i32 = 0xFFFF;
            const SO_SNDBUF: i32 = 0x1001;
            const SO_RCVBUF: i32 = 0x1002;
            let zero_snd: i32 = 0;
            let small_rcv: i32 = 4_096;
            setsockopt(
                tx.as_raw_socket() as usize,
                SOL_SOCKET,
                SO_SNDBUF,
                (&raw const zero_snd).cast(),
                std::mem::size_of::<i32>() as i32,
            );
            setsockopt(
                rx.as_raw_socket() as usize,
                SOL_SOCKET,
                SO_RCVBUF,
                (&raw const small_rcv).cast(),
                std::mem::size_of::<i32>() as i32,
            );
        }

        // Slowloris reader: drains 1 KiB every 25ms, which would keep resetting a per-syscall
        // `SO_SNDTIMEO` forever if total `Instant` budget were not recomputed on each write!
        let slow_reader = std::thread::spawn(move || {
            let mut sink = [0u8; 1024];
            for _ in 0..40 {
                std::thread::sleep(Duration::from_millis(25));
                if rx.read(&mut sink).unwrap_or(0) == 0 {
                    break;
                }
            }
        });

        let payload = vec![b'z'; 16 * 1024 * 1024];
        let t0 = std::time::Instant::now();
        let dl = t0 + Duration::from_millis(90);
        let err = write_two_slices_before(&mut tx, b"hdr:", &payload, dl)
            .expect_err("slowloris reader must hit total Instant write deadline");
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ),
            "expected TimedOut/WouldBlock, got {err:?}"
        );
        assert!(
            t0.elapsed() < Duration::from_millis(450),
            "total write deadline was not enforced: elapsed={:?}",
            t0.elapsed()
        );
        drop(tx);
        let _ = slow_reader.join();
    }

    #[test]
    fn read_raw_paths_succeeds_after_peer_writes_and_closes_immediately() {
        let (mut tx, rx) = pair();
        let hdr = raw_header(RAW_PATHS_TAGS[0], 12, [2, 42, 100], 2);
        write_two_slices_before(
            &mut tx,
            &hdr,
            b"a/x.rs\0b/z\0\0",
            std::time::Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
        let _ = tx.shutdown(std::net::Shutdown::Write);
        drop(tx);

        let dl = std::time::Instant::now() + Duration::from_secs(2);
        let stream = read_raw_paths(rx, Some(dl)).unwrap();
        assert_eq!((stream.total_matches, stream.count), (2, 2));
        let chunks: Vec<Vec<u8>> = stream.chunks.map(Result::unwrap).collect();
        assert_eq!(chunks, vec![b"a/x.rs\0b/z\0\0".to_vec()]);
    }

    #[test]
    fn read_stream_chunk_handles_multi_chunk_and_truncated_eof() {
        let (mut tx, mut rx) = pair();
        let writer = std::thread::spawn(move || {
            let c1 = b"alpha/one.rs\0beta/two.rs\0";
            let c2 = vec![b'x'; 131_072];
            tx.write_all(&(c1.len() as u32).to_le_bytes()).unwrap();
            tx.write_all(&c1[..5]).unwrap();
            tx.write_all(&c1[5..]).unwrap();
            tx.write_all(&(c2.len() as u32).to_le_bytes()).unwrap();
            tx.write_all(&c2).unwrap();
            tx.write_all(&0u32.to_le_bytes()).unwrap();
            tx.write_all(&10u32.to_le_bytes()).unwrap();
            tx.write_all(b"short").unwrap();
        });
        assert_eq!(
            read_stream_chunk(&mut rx).unwrap().unwrap(),
            b"alpha/one.rs\0beta/two.rs\0"
        );
        assert_eq!(read_stream_chunk(&mut rx).unwrap().unwrap().len(), 131_072);
        assert!(read_stream_chunk(&mut rx).unwrap().is_none());
        assert_eq!(
            read_stream_chunk(&mut rx).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        writer.join().unwrap();
    }
}
