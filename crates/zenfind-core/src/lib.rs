pub mod autoupdate;
pub mod btrfs;
pub mod format;
pub mod index;
pub(crate) mod name_tables;
pub mod paths;
pub mod protocol;
pub mod query;
pub mod scanner;
pub mod search;
pub mod simd;
pub mod stats;
pub mod telemetry;
pub mod tree;
// Off Linux only its shared part and the polling watcher are used.
#[cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]
pub mod watcher;
pub mod zengrep;

#[doc(hidden)]
pub use rayon::ThreadPoolBuilder;

/// Cap the global Rayon thread pool and reserve lean 512 KiB worker stacks
/// (instead of Linux's 8 MiB default VMA per thread).
pub fn configure_thread_pool(max_threads: usize) {
    let cap = max_threads.max(1);
    let n = std::thread::available_parallelism()
        .map(|p| p.get().clamp(1, cap))
        .unwrap_or_else(|_| 8.min(cap));
    let _ = rayon::ThreadPoolBuilder::new()
        .num_threads(n)
        .stack_size(512 * 1024)
        .build_global();
}

/// Lower CPU (`nice(19)` + `SCHED_IDLE`) and disk I/O (`IOPRIO_CLASS_IDLE`) priority of the
/// calling background thread or worker process so interactive/compiler workloads get 100% priority.
pub fn lower_background_thread_priority() {
    #[cfg(windows)]
    crate::win::lower_thread_priority();
    #[cfg(target_os = "macos")]
    unsafe {
        let _ = libc::setpriority(libc::PRIO_DARWIN_THREAD, 0, libc::PRIO_DARWIN_BG);
    }
    #[cfg(all(unix, not(target_os = "macos"), not(target_os = "linux")))]
    unsafe {
        let _ = libc::setpriority(libc::PRIO_PROCESS, 0, 19);
    }
    #[cfg(target_os = "linux")]
    unsafe {
        let _ = libc::setpriority(libc::PRIO_PROCESS, 0, 19);
        let mut param: libc::sched_param = std::mem::zeroed();
        param.sched_priority = 0;
        let _ = libc::sched_setscheduler(0, libc::SCHED_IDLE, &param);
        const IOPRIO_WHO_PROCESS: libc::c_int = 1;
        const IOPRIO_CLASS_IDLE: libc::c_int = 3 << 13;
        let _ = libc::syscall(
            libc::SYS_ioprio_set,
            IOPRIO_WHO_PROCESS,
            0,
            IOPRIO_CLASS_IDLE,
        );
    }
}

/// Cached OS virtual memory page size in bytes (`>= 4096`).
#[inline]
pub fn os_page_size() -> usize {
    static PAGE_SIZE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    #[cfg(unix)]
    let detect = || unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as usize;
    // Views of a file start on 64 KiB boundaries here, and advice about pages is not given.
    #[cfg(windows)]
    let detect = || 4096;
    *PAGE_SIZE.get_or_init(detect)
}

/// Parse a `<Prefix> <N> kB` line from `/proc/meminfo` or `/proc/self/status` with zero heap allocs.
#[inline]
pub fn parse_proc_field_kib(text: &str, prefix: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        line.strip_prefix(prefix)?
            .split_ascii_whitespace()
            .next()?
            .parse::<u64>()
            .ok()
    })
}

/// Escape a field for RFC 4180 CSV output while neutralizing spreadsheet formula injection.
pub fn csv_escape(s: &str) -> String {
    let trimmed = s.trim_start_matches([' ', '\t', '\r', '\n']);
    let formula_risk = trimmed.starts_with(['=', '+', '-', '@']) || s.starts_with(['\t', '\r']);
    let guarded = if formula_risk {
        std::borrow::Cow::Owned(format!("'{s}"))
    } else {
        std::borrow::Cow::Borrowed(s)
    };
    if guarded.contains([',', '"', '\n', '\r']) || formula_risk {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded.into_owned()
    }
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    target_env = "gnu",
    target_pointer_width = "32"
))]
pub(crate) type UnixStat = libc::stat64;

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(all(target_env = "gnu", target_pointer_width = "32"))
))]
pub(crate) type UnixStat = libc::stat;

#[cfg(target_os = "linux")]
#[inline]
pub(crate) unsafe fn unix_fstat(fd: libc::c_int, st: *mut UnixStat) -> libc::c_int {
    #[cfg(all(target_env = "gnu", target_pointer_width = "32"))]
    unsafe {
        libc::fstat64(fd, st)
    }
    #[cfg(not(all(target_env = "gnu", target_pointer_width = "32")))]
    unsafe {
        libc::fstat(fd, st)
    }
}

#[cfg(target_os = "linux")]
#[inline]
pub(crate) unsafe fn unix_lstat(path: *const libc::c_char, st: *mut UnixStat) -> libc::c_int {
    #[cfg(all(target_env = "gnu", target_pointer_width = "32"))]
    unsafe {
        libc::lstat64(path, st)
    }
    #[cfg(not(all(target_env = "gnu", target_pointer_width = "32")))]
    unsafe {
        libc::lstat(path, st)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[inline]
pub(crate) unsafe fn unix_fstatat(
    dirfd: libc::c_int,
    path: *const libc::c_char,
    st: *mut UnixStat,
    flags: libc::c_int,
) -> libc::c_int {
    #[cfg(all(target_env = "gnu", target_pointer_width = "32"))]
    unsafe {
        libc::fstatat64(dirfd, path, st, flags)
    }
    #[cfg(not(all(target_env = "gnu", target_pointer_width = "32")))]
    unsafe {
        libc::fstatat(dirfd, path, st, flags)
    }
}

/// Inode number of `st`, narrower than this on 32-bit systems.
#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_cast)]
pub(crate) fn stat_ino(st: &UnixStat) -> u64 {
    st.st_ino as u64
}

/// Modification time of `st` in seconds, narrower than this on 32-bit systems.
#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_cast)]
pub(crate) fn stat_mtime(st: &UnixStat) -> i64 {
    st.st_mtime as i64
}

/// Fast check for any ASCII C0 (`0x00..=0x1f`), DEL (`0x7f`), raw 8-bit C1 (`0x80..=0x9f`),
/// or UTF-8 encoded C1 (`U+0080..=U+009F`, i.e. `0xC2 0x80..=0x9F`) terminal control sequence.
#[inline]
pub fn has_tty_control_bytes(raw: &[u8]) -> bool {
    let mut i = 0usize;
    while i < raw.len() {
        let b = raw[i];
        if b < 0x20 || b == 0x7f || (0x80..=0x9f).contains(&b) {
            return true;
        }
        if b == 0xc2 && i + 1 < raw.len() && (0x80..=0x9f).contains(&raw[i + 1]) {
            return true;
        }
        i += 1;
    }
    false
}

/// Escapes ASCII/C1 terminal control sequences (`\x00..\x1f`, `\x7f`, `\x80..\x9f`, `U+0080..U+009F`)
/// when writing filenames to an interactive TTY, keeping non-TTY pipes 100% byte-exact.
pub fn escape_tty_str(s: &str) -> std::borrow::Cow<'_, str> {
    if !has_tty_control_bytes(s.as_bytes()) && !s.chars().any(char::is_control) {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x1b' => out.push_str("\\e"),
            c if c.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Escapes raw path bytes safely for interactive terminal display.
pub fn escape_tty_bytes(raw: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    if !has_tty_control_bytes(raw) {
        return std::borrow::Cow::Borrowed(raw);
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        return match escape_tty_str(s) {
            std::borrow::Cow::Borrowed(b) => std::borrow::Cow::Borrowed(b.as_bytes()),
            std::borrow::Cow::Owned(o) => std::borrow::Cow::Owned(o.into_bytes()),
        };
    }
    let mut out = Vec::with_capacity(raw.len() + 8);
    for &b in raw {
        match b {
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x1b => out.extend_from_slice(b"\\e"),
            0x20..=0x7e => out.push(b),
            _ => {
                let hex = format!("\\x{b:02x}");
                out.extend_from_slice(hex.as_bytes());
            }
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Human-friendly byte formatter (e.g. `1.4 MB`, `842 B`).
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else if val >= 100.0 {
        format!("{val:.0} {}", UNITS[idx])
    } else {
        format!("{val:.1} {}", UNITS[idx])
    }
}

/// Format Unix epoch seconds into `YYYY-MM-DD HH:MM` (local time via `localtime_r`).
pub fn format_timestamp(epoch_sec: i64) -> String {
    if epoch_sec <= 0 {
        return "—".into();
    }
    #[allow(deprecated)]
    let t = epoch_sec as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    #[cfg(unix)]
    let failed = unsafe { libc::localtime_r(&t, &mut tm) }.is_null();
    #[cfg(windows)]
    let failed = unsafe { libc::localtime_s(&mut tm, &t) } != 0;
    if failed {
        return "—".into();
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min
    )
}

/// Format a compact relative age string (`12s ago`, `4m ago`, `3h ago`, `2d ago`). A time ahead of the
/// clock is `just now` within a minute (clock skew, rounding) and `in future` beyond that.
pub fn format_relative_age(epoch_sec: i64) -> String {
    let now = now_unix_sec();
    if epoch_sec <= 0 || now <= 0 {
        return "—".into();
    }
    let diff = now.saturating_sub(epoch_sec);
    if diff < -60 {
        "in future".into()
    } else if diff < 0 {
        "just now".into()
    } else if diff < 60 {
        format!("{diff}s ago")
    } else if diff < 3600 {
        format!("{}m ago", diff / 60)
    } else if diff < 86_400 {
        format!("{}h ago", diff / 3600)
    } else if diff < 30 * 86_400 {
        format!("{}d ago", diff / 86_400)
    } else {
        format_timestamp(epoch_sec)
    }
}

/// Format a count with comma thousands separators (`8,121,649`).
pub fn format_count(n: u64) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

#[inline]
pub fn now_unix_sec() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

#[inline]
#[cfg(target_os = "linux")]
pub(crate) fn read_proc_buf<'a>(path: &str, buf: &'a mut [u8]) -> Option<&'a str> {
    use std::io::Read as _;
    let mut f = std::fs::File::open(path).ok()?;
    let n = f.read(buf).ok()?;
    std::str::from_utf8(&buf[..n]).ok()
}

#[inline]
pub(crate) fn trim_allocator() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::malloc_trim(0);
    }
}

/// The socket behind the wake descriptor on Windows, where sockets are not file descriptors.
#[cfg(windows)]
static WAKE_SOCKET: std::sync::OnceLock<std::net::UdpSocket> = std::sync::OnceLock::new();

/// Open a descriptor that [`signal_wake_fd`] makes readable: an `eventfd`, or off Linux a socket that
/// talks to itself. -1 when there is none to be had. On Windows every call returns the same one.
pub fn open_wake_fd() -> i32 {
    #[cfg(target_os = "linux")]
    return unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    #[cfg(not(target_os = "linux"))]
    {
        let open = || {
            let sock = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
            // Connected, it accepts nothing from anyone else.
            sock.connect(sock.local_addr()?)?;
            sock.set_nonblocking(true)?;
            std::io::Result::Ok(sock)
        };
        #[cfg(unix)]
        return open().map_or(-1, std::os::fd::IntoRawFd::into_raw_fd);
        #[cfg(windows)]
        {
            if WAKE_SOCKET.get().is_none()
                && let Ok(sock) = open()
            {
                let _ = WAKE_SOCKET.set(sock);
            }
            if WAKE_SOCKET.get().is_some() { 0 } else { -1 }
        }
    }
}

/// Wake whoever polls `fd` from [`open_wake_fd`]. Safe to call from a signal handler.
pub fn signal_wake_fd(fd: i32) {
    if fd < 0 {
        return;
    }
    let one = 1u64;
    #[cfg(unix)]
    unsafe {
        let _ = libc::write(fd, (&one as *const u64).cast(), size_of::<u64>());
    }
    #[cfg(windows)]
    if let Some(sock) = WAKE_SOCKET.get() {
        let _ = sock.send(&one.to_ne_bytes());
    }
}

/// Take back every wake-up sent to `fd` so far.
pub fn drain_wake_fd(fd: i32) {
    if fd < 0 {
        return;
    }
    let mut buf = [0u8; 8];
    #[cfg(unix)]
    while unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) } == buf.len() as isize {}
    #[cfg(windows)]
    if let Some(sock) = WAKE_SOCKET.get() {
        while sock.recv(&mut buf).is_ok() {}
    }
}

/// Close `fd` from [`open_wake_fd`].
pub fn close_wake_fd(fd: i32) {
    #[cfg(unix)]
    if fd >= 0 {
        unsafe { libc::close(fd) };
    }
    #[cfg(windows)]
    let _ = fd;
}

/// What [`protocol::poll_readable`] takes for `fd` from [`open_wake_fd`].
pub fn wake_fd_sock(fd: i32) -> protocol::RawSock {
    #[cfg(unix)]
    return fd;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        let sock = WAKE_SOCKET.get().filter(|_| fd >= 0);
        sock.map_or(protocol::RawSock::MAX, |s| s.as_raw_socket())
    }
}

/// Give `path`, a file or a folder, the modification time `sec`.
#[doc(hidden)]
pub fn set_test_mtime(path: &std::path::Path, sec: i64) {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // `FILE_WRITE_ATTRIBUTES`, and `FILE_FLAG_BACKUP_SEMANTICS` to open folders.
        opts.access_mode(0x100).custom_flags(0x0200_0000);
    }
    let by = std::time::Duration::from_secs(sec.unsigned_abs());
    let epoch = std::time::UNIX_EPOCH;
    let at = if sec < 0 { epoch - by } else { epoch + by };
    let times = std::fs::FileTimes::new().set_modified(at).set_accessed(at);
    opts.open(path).unwrap().set_times(times).unwrap();
}

#[doc(hidden)]
pub fn test_scratch_dir(prefix: &str, tag: &str) -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let user_cache = paths::index_string(&paths::user_cache_dir());
    let valid_tmpdir = std::env::var_os("TMPDIR")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .filter(|p| {
            let s = paths::index_string(p);
            !s.is_empty()
                && !paths::str_is_under_dir(&s, "/tmp")
                && !paths::str_is_under_dir(&s, "/private/tmp")
                // On macOS, `/var/folders/...` expands to `/private/var/folders/...` (~65+ bytes),
                // risking the 104-byte Unix domain socket `SUN_LEN` ceiling during daemon tests.
                && !(cfg!(target_os = "macos")
                    && (paths::str_is_under_dir(&s, "/var/folders")
                        || paths::str_is_under_dir(&s, "/private/var/folders")))
                && (user_cache.is_empty() || !paths::str_is_under_dir(&s, &user_cache))
        });
    let base = valid_tmpdir.unwrap_or_else(|| {
        paths::home_dir()
            .map(|h| h.join(".cache/scratch/zf-t"))
            .unwrap_or_else(|| {
                std::env::current_dir()
                    .unwrap_or_else(|_| std::path::PathBuf::from("."))
                    .join(".zf-t")
            })
    });
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = base.join(format!("{prefix}-{tag}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let canon = std::fs::canonicalize(&dir).unwrap_or(dir);
    paths::index_path(&canon).into_owned()
}

/// Ephemeral test scratch directory (never `/tmp` and never `~/.cache/zenfind`) removed on `Drop`.
#[derive(Debug)]
pub struct TestScratchDir(std::path::PathBuf);

impl TestScratchDir {
    pub fn new(prefix: &str, tag: &str) -> Self {
        Self(test_scratch_dir(prefix, tag))
    }

    pub fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl std::ops::Deref for TestScratchDir {
    type Target = std::path::Path;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<std::path::Path> for TestScratchDir {
    fn as_ref(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TestScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Threads for searching, scanning and building: one per CPU up to 32, and never more than one per
/// 128 MiB of RAM, so only machines short of memory (below 4 GiB) get fewer.
pub fn worker_threads_for(cpus: usize, ram_mib: usize) -> usize {
    cpus.clamp(2, 32).min((ram_mib / 128).max(2))
}

/// [`worker_threads_for`] this machine.
pub fn worker_threads() -> usize {
    let cpus = std::thread::available_parallelism().map_or(8, |n| n.get());
    worker_threads_for(cpus, system_ram_mib())
}

/// Physical CPU cores available to this process (avoiding SMT hyperthread contention on
/// memory-bandwidth-bound index scans).
pub fn physical_cores() -> usize {
    static CORES: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CORES.get_or_init(|| {
        let logical = std::thread::available_parallelism().map_or(8, |n| n.get());
        if logical <= 2 {
            return logical.max(1);
        }
        #[cfg(target_os = "linux")]
        let detected = (|| -> Option<usize> {
            let rd = std::fs::read_dir("/sys/devices/system/cpu").ok()?;
            let mut reps = std::collections::BTreeSet::new();
            for ent in rd.flatten() {
                let name = ent.file_name();
                let Some(s) = name.to_str().and_then(|s| s.strip_prefix("cpu")) else {
                    continue;
                };
                if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                if let Ok(list) =
                    std::fs::read_to_string(ent.path().join("topology/thread_siblings_list"))
                {
                    let first = list
                        .trim()
                        .split([',', '-'])
                        .next()
                        .and_then(|tok| tok.parse::<usize>().ok());
                    if let Some(id) = first {
                        reps.insert(id);
                    }
                }
            }
            (!reps.is_empty()).then(|| reps.len().min(logical))
        })();
        #[cfg(target_os = "macos")]
        let detected = {
            let mut val: u64 = 0;
            let mut len = std::mem::size_of::<u64>();
            let rc = unsafe {
                libc::sysctlbyname(
                    c"hw.physicalcpu".as_ptr(),
                    (&raw mut val).cast(),
                    &mut len,
                    std::ptr::null_mut(),
                    0,
                )
            };
            (rc == 0 && val > 0).then_some((val as usize).min(logical))
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let detected: Option<usize> = None;
        detected.unwrap_or(logical).clamp(2, logical)
    })
}

/// Default Rayon thread count for interactive search queries: physical cores capped at 12,
/// eliminating 2-3x SMT spin/cache-line CPU burn on 16-32 thread desktops with zero latency loss.
pub fn query_worker_threads() -> usize {
    worker_threads_for(physical_cores().min(12), system_ram_mib())
}

/// Lazily configure the global Rayon pool to [`query_worker_threads`] + lean 512 KiB stacks
/// when opening a local `MmapIndex` outside `zenfindd` (no-op if already configured).
pub fn ensure_query_thread_pool() {
    static INIT: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    INIT.get_or_init(|| configure_thread_pool(query_worker_threads()));
}

/// Threshold (`20 GiB`) covering physical 8 GB / 12 GB / 16 GB RAM machines
/// (a physical 16 GB host reports ~15.1–15.9 GiB `MemTotal` after BIOS/iGPU carve-out).
pub const LOW_RAM_THRESHOLD_MIB: usize = 20 * 1024;

/// `(total, available)` RAM in MiB, each `None` when this system does not tell.
fn detect_ram_mib() -> (Option<usize>, Option<usize>) {
    #[cfg(target_os = "linux")]
    {
        let mut buf = [0u8; 512];
        let text = read_proc_buf("/proc/meminfo", &mut buf).unwrap_or("");
        let mib = |field| parse_proc_field_kib(text, field).map(|kib| (kib / 1024) as usize);
        (mib("MemTotal:"), mib("MemAvailable:"))
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let pages = unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) };
        let total = u64::try_from(pages).ok().filter(|&n| n > 0);
        (
            total.map(|n| {
                ((n.saturating_mul(os_page_size() as u64)) >> 20).min(usize::MAX as u64) as usize
            }),
            None,
        )
    }
    #[cfg(windows)]
    {
        win::memory_mib().map_or((None, None), |(total, free)| (Some(total), Some(free)))
    }
}

/// Detected physical system RAM in MiB (`ZENFIND_RAM_MIB` overrides it for testing/tuning).
pub fn system_ram_mib() -> usize {
    if let Ok(raw) = std::env::var("ZENFIND_RAM_MIB")
        && let Ok(mib) = raw.trim().parse::<usize>()
        && mib > 0
    {
        return mib;
    }
    static DETECTED_MIB: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *DETECTED_MIB.get_or_init(|| detect_ram_mib().0.unwrap_or(16 * 1024).max(512))
}

/// RAM in MiB that can be used right now without swapping (`ZENFIND_RAM_MIB` caps it).
pub fn available_ram_mib() -> usize {
    let total = system_ram_mib();
    detect_ram_mib().1.unwrap_or(total / 2).min(total)
}

/// True on `<= 20 GiB` RAM hosts (including 8 GB and 16 GB laptops/workstations), enabling
/// tighter `inotify` watch caps, faster cold-page trimming, and leaner worker thread pools.
#[inline]
pub fn is_low_ram_host() -> bool {
    system_ram_mib() <= LOW_RAM_THRESHOLD_MIB
}

/// Lazily right-size Rayon's global pool (and cap glibc malloc arenas) before a one-shot local
/// `.zfn` search so CLI fallbacks and `--direct` runs spawn at most 8 threads (4 on <=20 GiB
/// hosts) instead of 31+ OS threads on high-core workstations.
pub fn ensure_cli_search_pool() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        unsafe {
            libc::mallopt(libc::M_ARENA_MAX, 2);
        }
        let cap = if is_low_ram_host() { 4 } else { 8 };
        let threads = std::thread::available_parallelism()
            .map(|p| p.get())
            .unwrap_or(4)
            .clamp(1, cap);
        configure_thread_pool(threads);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memtotal_detection_returns_sane_positive_mib() {
        let mib = system_ram_mib();
        assert!(mib >= 512, "unexpected MemTotal MiB: {mib}");
    }

    #[test]
    fn worker_threads_follow_the_cpus_and_shrink_only_when_ram_is_short() {
        for (cpus, ram_gib, want) in [
            (1, 64, 2),
            (4, 8, 4),
            (12, 8, 12),
            (24, 16, 24),
            (64, 128, 32),
            (32, 8, 32),
            (8, 4, 8),
            (32, 4, 32),
            (32, 2, 16),
            (16, 1, 8),
            (8, 0, 2),
        ] {
            let got = worker_threads_for(cpus, ram_gib * 1024);
            assert_eq!(got, want, "{cpus} CPUs, {ram_gib} GiB");
        }
        assert!((1..=system_ram_mib()).contains(&available_ram_mib()));
    }

    #[test]
    fn relative_age_handles_times_ahead_of_the_clock() {
        let now = now_unix_sec();
        assert_eq!(format_relative_age(now + 30), "just now");
        assert_eq!(format_relative_age(now + 4_000_000), "in future");
        assert_eq!(format_relative_age(now - 120), "2m ago");
    }
}

/// The few Windows calls ZenFind needs that `std` does not offer.
#[cfg(windows)]
pub mod win {
    use std::ffi::c_void;

    #[repr(C)]
    struct MemoryStatusEx {
        length: u32,
        load: u32,
        total_phys: u64,
        avail_phys: u64,
        rest: [u64; 5],
    }

    #[repr(C)]
    #[derive(Default)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_faults: u32,
        peak_working_set: usize,
        working_set: usize,
        quota: [usize; 4],
        pagefile: usize,
        peak_pagefile: usize,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalMemoryStatusEx(status: *mut MemoryStatusEx) -> i32;
        fn GetCurrentProcess() -> *mut c_void;
        fn K32GetProcessMemoryInfo(
            process: *mut c_void,
            counters: *mut ProcessMemoryCounters,
            size: u32,
        ) -> i32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn GetExitCodeProcess(process: *mut c_void, code: *mut u32) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn GetLogicalDrives() -> u32;
        fn GetDriveTypeW(root: *const u16) -> u32;
        fn GetVolumeInformationW(
            root: *const u16,
            vol_name: *mut u16,
            vol_name_len: u32,
            serial: *mut u32,
            max_comp: *mut u32,
            flags: *mut u32,
            fs_name: *mut u16,
            fs_name_len: u32,
        ) -> i32;
        fn CreateFileMappingW(
            file: *mut c_void,
            security: *const c_void,
            protect: u32,
            size_high: u32,
            size_low: u32,
            name: *const u16,
        ) -> *mut c_void;
        fn MapViewOfFile(
            mapping: *mut c_void,
            access: u32,
            offset_high: u32,
            offset_low: u32,
            len: usize,
        ) -> *mut c_void;
        fn UnmapViewOfFile(base: *const c_void) -> i32;
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
        fn GetCurrentThread() -> *mut c_void;
        fn SetThreadPriority(thread: *mut c_void, priority: i32) -> i32;
        fn GetProcessTimes(
            process: *mut c_void,
            created: *mut u64,
            exited: *mut u64,
            kernel: *mut u64,
            user: *mut u64,
        ) -> i32;
        fn GetProcessIoCounters(process: *mut c_void, counters: *mut [u64; 6]) -> i32;
    }

    #[repr(C)]
    pub(crate) struct PollFd {
        pub(crate) fd: usize,
        pub(crate) events: i16,
        pub(crate) revents: i16,
    }

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSAPoll(fds: *mut PollFd, count: u32, timeout_ms: i32) -> i32;
        fn WSAGetLastError() -> i32;
    }

    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptGenRandom(alg: *mut c_void, buf: *mut u8, len: u32, flags: u32) -> i32;
    }

    /// `poll` for sockets: how many have something in `revents`.
    pub(crate) fn poll(fds: &mut [PollFd], timeout_ms: i32) -> std::io::Result<usize> {
        let n = unsafe { WSAPoll(fds.as_mut_ptr(), fds.len() as u32, timeout_ms) };
        usize::try_from(n)
            .map_err(|_| std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
    }

    /// Fill `buf` with bytes nobody can guess.
    pub(crate) fn random_bytes(buf: &mut [u8]) -> std::io::Result<()> {
        const USE_SYSTEM_PREFERRED_RNG: u32 = 2;
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(std::io::Error::other("no random numbers available"))
        }
    }

    /// Call `handler` on Ctrl+C, when the console closes and at logoff. It runs on its own thread and
    /// returns nonzero for "dealt with".
    pub fn on_console_stop(handler: unsafe extern "system" fn(u32) -> i32) {
        unsafe { SetConsoleCtrlHandler(Some(handler), 1) };
    }

    /// Give this thread the lowest CPU, disk and memory priority.
    pub fn lower_thread_priority() {
        const THREAD_MODE_BACKGROUND_BEGIN: i32 = 0x0001_0000;
        unsafe { SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN) };
    }

    /// `(bytes read, CPU time in 1/100 s)` of a child process so far.
    pub fn child_progress(child: &std::process::Child) -> Option<(u64, u64)> {
        use std::os::windows::io::AsRawHandle;
        let process = child.as_raw_handle().cast();
        let (mut io, mut t) = ([0u64; 6], [0u64; 4]);
        let [created, exited, kernel, user] = &mut t;
        let known = unsafe {
            GetProcessIoCounters(process, &mut io) != 0
                && GetProcessTimes(process, created, exited, kernel, user) != 0
        };
        // Reads, writes and other calls, then the bytes of each. Times count 100 ns.
        known.then(|| (io[3], (t[2] + t[3]) / 100_000))
    }

    /// `(total, available)` RAM in MiB.
    pub(crate) fn memory_mib() -> Option<(usize, usize)> {
        let mut st: MemoryStatusEx = unsafe { std::mem::zeroed() };
        st.length = size_of::<MemoryStatusEx>() as u32;
        (unsafe { GlobalMemoryStatusEx(&mut st) } != 0).then_some((
            (st.total_phys >> 20) as usize,
            (st.avail_phys >> 20) as usize,
        ))
    }

    /// `(current, peak)` working set of this process in KiB.
    pub(crate) fn working_set_kib() -> (u64, u64) {
        let mut c = ProcessMemoryCounters::default();
        c.cb = size_of::<ProcessMemoryCounters>() as u32;
        if unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut c, c.cb) } == 0 {
            return (0, 0);
        }
        (
            c.working_set as u64 / 1024,
            c.peak_working_set as u64 / 1024,
        )
    }

    /// Stable volume serial number (or UNC share root hash) for `path`.
    pub(crate) fn volume_id(path: &std::path::Path) -> u64 {
        let norm = crate::paths::index_string(path);
        let bytes = norm.as_bytes();
        let root_str = if bytes.get(1) == Some(&b':') && bytes[0].is_ascii_alphabetic() {
            format!("{}:\\", bytes[0].to_ascii_uppercase() as char)
        } else if let Some(rest) = norm.strip_prefix("//") {
            let mut it = rest.splitn(3, '/');
            if let (Some(srv), Some(shr)) = (it.next(), it.next())
                && !srv.is_empty()
                && !shr.is_empty()
            {
                format!("\\\\{srv}\\{shr}\\")
            } else {
                String::new()
            }
        } else {
            String::new()
        };
        if !root_str.is_empty() {
            use std::os::windows::ffi::OsStrExt;
            let wide: Vec<u16> = std::ffi::OsStr::new(&root_str)
                .encode_wide()
                .chain([0])
                .collect();
            let mut serial = 0u32;
            if unsafe {
                GetVolumeInformationW(
                    wide.as_ptr(),
                    std::ptr::null_mut(),
                    0,
                    &mut serial,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    0,
                )
            } != 0
                && serial != 0
            {
                return u64::from(serial);
            }
            let mut h = 0xcbf2_9ce4_8422_2325u64;
            for &b in root_str.as_bytes() {
                h = (h ^ u64::from(b.to_ascii_lowercase())).wrapping_mul(0x0100_0000_01b3);
            }
            return h;
        }
        0
    }

    /// Whether process `pid` is running. One that may not be looked at counts as running.
    pub(crate) fn process_alive(pid: u32) -> bool {
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const ERROR_INVALID_PARAMETER: i32 = 87;
        const STILL_ACTIVE: u32 = 259;
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                let err = std::io::Error::last_os_error().raw_os_error();
                return err != Some(ERROR_INVALID_PARAMETER);
            }
            let mut code = 0u32;
            let known = GetExitCodeProcess(h, &mut code) != 0;
            CloseHandle(h);
            !known || code == STILL_ACTIVE
        }
    }

    /// Letters of the drives in this computer or plugged into it: no network shares, no CD drives.
    pub(crate) fn local_drives() -> Vec<char> {
        const DRIVE_REMOVABLE: u32 = 2;
        const DRIVE_FIXED: u32 = 3;
        let mask = unsafe { GetLogicalDrives() };
        ('A'..='Z')
            .zip(0..)
            .filter(|&(letter, i)| {
                let root = [letter as u16, b':' as u16, b'\\' as u16, 0];
                mask >> i & 1 != 0
                    && matches!(
                        unsafe { GetDriveTypeW(root.as_ptr()) },
                        DRIVE_REMOVABLE | DRIVE_FIXED
                    )
            })
            .map(|(letter, _)| letter)
            .collect()
    }

    /// Map all `len` bytes of `file` for reading. `file` may be closed afterwards.
    pub(crate) fn map_file(file: &std::fs::File, len: usize) -> std::io::Result<*const u8> {
        use std::os::windows::io::AsRawHandle;
        const PAGE_READONLY: u32 = 0x02;
        const FILE_MAP_READ: u32 = 0x04;
        unsafe {
            let mapping = CreateFileMappingW(
                file.as_raw_handle().cast(),
                std::ptr::null(),
                PAGE_READONLY,
                0,
                0,
                std::ptr::null(),
            );
            if mapping.is_null() {
                return Err(std::io::Error::last_os_error());
            }
            let view = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, len);
            let err = std::io::Error::last_os_error();
            // The view keeps the mapping alive.
            CloseHandle(mapping);
            if view.is_null() {
                Err(err)
            } else {
                Ok(view as *const u8)
            }
        }
    }

    /// # Safety
    /// `ptr` must come from [`map_file`] and not be used afterwards.
    pub(crate) unsafe fn unmap_file(ptr: *const u8) {
        unsafe { UnmapViewOfFile(ptr.cast()) };
    }
}
