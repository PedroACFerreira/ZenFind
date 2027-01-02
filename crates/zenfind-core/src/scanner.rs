//! Filesystem discovery and a multi-core scanner: `getdents64` + `statx` on Linux, `std::fs` elsewhere.
//!
//! - Automatically discovers local real mounts from `/proc/self/mountinfo` (including
//!   external/secondary drives under `/run/media/*`, `/media/*`, `/mnt/*`) while skipping
//!   virtual filesystems (`/proc`, `/sys`, `/dev`, `/tmp`, `tmpfs`, `overlay`, `fuse.portal`).
//! - Uses direct Btrfs B-tree reading when privileged (`CAP_SYS_ADMIN`), and falls back
//!   seamlessly to a work-stealing multi-core raw `openat` + `getdents64` + `statx` walker
//!   that works on every Linux filesystem (Btrfs, ext4, XFS, ZFS, exFAT, NTFS3) with or
//!   without root.

#[cfg(target_os = "linux")]
use std::collections::VecDeque;
#[cfg(target_os = "linux")]
use std::ffi::CString;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::ffi::OsString;
use std::io;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Instant;

use crossbeam_channel as channel;
use rustc_hash::FxHashSet;

#[cfg(target_os = "linux")]
use crate::btrfs;
use crate::format::RootMeta;
use crate::paths::OsStrExt;

#[cfg(any(target_os = "linux", target_os = "android"))]
const ALLOWED_FSTYPES: &[&str] = &[
    "btrfs",
    "ext4",
    "ext3",
    "ext2",
    "xfs",
    "zfs",
    "f2fs",
    "bcachefs",
    "ntfs3",
    "ntfs",
    "fuseblk",
    "vfat",
    "exfat",
    "virtiofs",
    "9p",
    "drvfs",
    "lxfs",
    "squashfs",
    "erofs",
    "udf",
    "ecryptfs",
    "fuse.gocryptfs",
];

const EXCLUDED_EXACT: &[&str] = &[
    "/proc",
    "/sys",
    "/dev",
    "/tmp",
    "/boot",
    "/var/swap",
    "/var/lib/docker",
    "/var/lib/containers",
    "/var/lib/flatpak/repo",
    // Holds the other volumes of the startup disk, whose files also show up in their usual places.
    #[cfg(target_os = "macos")]
    "/System/Volumes",
    #[cfg(target_os = "macos")]
    "/private/tmp",
    #[cfg(target_os = "macos")]
    "/private/var/vm",
];

static HAS_CONFIGURED_EXCLUDES: AtomicBool = AtomicBool::new(false);
static EXCLUDES_LAST_REFRESH_SEC: AtomicU64 = AtomicU64::new(0);
static CLI_EXCLUDES: OnceLock<RwLock<Vec<String>>> = OnceLock::new();
static CONFIGURED_EXCLUDES: OnceLock<RwLock<Vec<String>>> = OnceLock::new();
static BUILD_THREADS_OVERRIDE: AtomicUsize = AtomicUsize::new(0);
static NORMALIZED_EXCLUDES: OnceLock<RwLock<Vec<String>>> = OnceLock::new();

fn cli_excludes_lock() -> &'static RwLock<Vec<String>> {
    CLI_EXCLUDES.get_or_init(|| RwLock::new(Vec::new()))
}

fn configured_excludes_lock() -> &'static RwLock<Vec<String>> {
    CONFIGURED_EXCLUDES.get_or_init(|| RwLock::new(Vec::new()))
}

fn normalized_excludes_lock() -> &'static RwLock<Vec<String>> {
    NORMALIZED_EXCLUDES.get_or_init(|| RwLock::new(Vec::new()))
}

fn push_lexical_exclude_path(out: &mut Vec<String>, raw: &Path) {
    if raw.as_os_str().is_empty() {
        return;
    }
    if let Some(norm) = crate::paths::normalize_exclude_path(raw)
        && !out.contains(&norm)
    {
        out.push(norm);
    }
}

/// Parse `~/.config/zenfind/ignore` text (one absolute prefix per line, `#` comments).
/// Strips ONLY `\r\n` / `\n` line terminators without `.trim()` stripping legitimate trailing
/// spaces in folder names.
pub fn parse_ignore_file(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw_line in raw.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        push_lexical_exclude_path(&mut out, Path::new(line));
    }
    out
}

/// Register CLI `--exclude <DIR>` directory prefixes for this process and refresh active excludes.
pub fn set_cli_excludes(dirs: &[PathBuf]) {
    let mut parsed = Vec::new();
    for d in dirs {
        push_lexical_exclude_path(&mut parsed, d);
    }
    if let Ok(mut g) = cli_excludes_lock().write() {
        *g = parsed;
    }
    refresh_configured_excludes();
}

/// Override the scanner worker thread count for this process (`0` clears the override).
pub fn set_build_threads_override(threads: usize) {
    BUILD_THREADS_OVERRIDE.store(threads, Ordering::Relaxed);
}

/// The folders `ignore` lists. While it is there but cannot be read, `last` still counts: what was left
/// out so far would otherwise be indexed.
fn ignored_folders(ignore: &Path, last: &Mutex<Vec<String>>) -> Vec<String> {
    static WARNED: AtomicBool = AtomicBool::new(false);
    let mut last = last
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match std::fs::read(ignore) {
        Ok(bytes) => *last = parse_ignore_file(&String::from_utf8_lossy(&bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => last.clear(),
        Err(e) => {
            if !WARNED.swap(true, Ordering::Relaxed) {
                eprintln!(
                    "[zenfind] warning: cannot read {} ({e}); keeping the {} folder(s) it listed before",
                    ignore.display(),
                    last.len()
                );
            }
            return last.clone();
        }
    }
    WARNED.store(false, Ordering::Relaxed);
    last.clone()
}

/// Re-read `ZENFIND_EXCLUDE` (`:`-separated on Unix, `;` on Windows) and `~/.config/zenfind/ignore`.
pub fn refresh_configured_excludes() {
    let mut lexical: Vec<String> = cli_excludes_lock()
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();

    if let Some(env_os) = std::env::var_os("ZENFIND_EXCLUDE") {
        for part in std::env::split_paths(&env_os) {
            push_lexical_exclude_path(&mut lexical, &part);
        }
    }

    static LAST_IGNORED: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let ignore_path = crate::paths::user_config_dir().join("ignore");
    for ex in ignored_folders(&ignore_path, &LAST_IGNORED) {
        if !lexical.contains(&ex) {
            lexical.push(ex);
        }
    }

    let mut effective = lexical.clone();
    for ex in &lexical {
        if let Ok(canon) = crate::paths::canonicalize(Path::new(ex))
            && let Some(norm) = crate::paths::normalize_exclude_path(&canon)
            && !effective.contains(&norm)
        {
            effective.push(norm);
        }
    }

    let has_any = !effective.is_empty();
    if let Ok(mut g) = normalized_excludes_lock().write() {
        *g = lexical;
    }
    if let Ok(mut g) = configured_excludes_lock().write() {
        *g = effective;
    }
    HAS_CONFIGURED_EXCLUDES.store(has_any, Ordering::Release);
    let now = crate::now_unix_sec().max(1) as u64;
    EXCLUDES_LAST_REFRESH_SEC.store(now, Ordering::Release);
}

#[inline]
fn ensure_excludes_loaded() {
    let last = EXCLUDES_LAST_REFRESH_SEC.load(Ordering::Relaxed);
    if last == 0 {
        refresh_configured_excludes();
    }
}

#[inline]
fn refresh_excludes_if_stale() {
    let now = crate::now_unix_sec().max(1) as u64;
    let last = EXCLUDES_LAST_REFRESH_SEC.load(Ordering::Relaxed);
    if last == 0 || now.saturating_sub(last) >= 2 {
        refresh_configured_excludes();
    }
}

/// Active user/ops excluded prefixes (`--exclude`, `ZENFIND_EXCLUDE`, `~/.config/zenfind/ignore`).
pub fn configured_excludes() -> Vec<String> {
    refresh_excludes_if_stale();
    if !HAS_CONFIGURED_EXCLUDES.load(Ordering::Acquire) {
        return Vec::new();
    }
    configured_excludes_lock()
        .read()
        .map(|g| g.clone())
        .unwrap_or_default()
}

/// Pure normalized fingerprint helper over configured exclude strings (`0` iff empty, else `| 1`).
/// Uses lexical normalization only (never `fs::canonicalize`) so removable-drive mounts/unmounts
/// never flip the excludes fingerprint.
pub fn excludes_fingerprint_for(excludes: &[String]) -> u64 {
    let mut norm: Vec<String> = excludes
        .iter()
        .filter_map(|s| crate::paths::normalize_exclude_path(Path::new(s)))
        .collect();
    if norm.is_empty() {
        return 0;
    }
    norm.sort();
    norm.dedup();
    let mut buf = Vec::with_capacity(norm.len() * 32);
    for item in &norm {
        buf.extend_from_slice(&(item.len() as u64).to_le_bytes());
        buf.extend_from_slice(item.as_bytes());
    }
    crate::format::fx_checksum(&buf) | 1
}

/// Deterministic fingerprint of normalized configured excludes (`0` iff no configured excludes
/// are active, always non-zero when one or more configured excludes exist).
pub fn active_excludes_fingerprint() -> u64 {
    refresh_excludes_if_stale();
    if !HAS_CONFIGURED_EXCLUDES.load(Ordering::Acquire) {
        return 0;
    }
    let lexical = normalized_excludes_lock()
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    excludes_fingerprint_for(&lexical)
}

#[derive(Clone, Debug)]
pub struct DiscoveredMount {
    pub path: PathBuf,
    pub fstype: String,
    pub dev_id: u64,
}

/// Compact 24-byte scanned file record (filename bytes live in `RawDirNode::names`).
/// Eliminates 36M+ per-file `Vec<u8>` heap allocations (~2 GiB RAM saved on whole-disk scans).
#[derive(Clone, Copy, Debug)]
pub struct RawEntry {
    pub size: u64,
    pub mtime_u32: u32,
    pub name_off: u32,
    pub name_len: u16,
    pub is_symlink: bool,
}

impl RawEntry {
    #[inline(always)]
    pub fn name<'a>(&self, names: &'a [u8]) -> &'a [u8] {
        let start = self.name_off as usize;
        &names[start..start + self.name_len as usize]
    }
}

#[derive(Clone, Debug)]
pub struct RawDirNode {
    pub name: Vec<u8>,
    pub mtime_sec: i64,
    pub names: Vec<u8>,
    pub files: Vec<RawEntry>,
    pub subdirs: Vec<RawDirNode>,
}

impl RawDirNode {
    #[inline]
    pub fn empty(name: Vec<u8>, mtime_sec: i64) -> Self {
        Self {
            name,
            mtime_sec,
            names: Vec::new(),
            files: Vec::new(),
            subdirs: Vec::new(),
        }
    }
}

pub struct ScannedRoot {
    pub meta: RootMeta,
    pub tree: RawDirNode,
    /// When the scan began: a folder modified later may differ from what the index says.
    pub started_unix_sec: i64,
}

pub struct ScanProgress {
    pub files: AtomicU64,
    pub dirs: AtomicU64,
    pub errors: AtomicU64,
    pub fatal_errors: AtomicU64,
    pub started: Instant,
}

impl Default for ScanProgress {
    fn default() -> Self {
        Self::new()
    }
}

impl ScanProgress {
    pub fn new() -> Self {
        Self {
            files: AtomicU64::new(0),
            dirs: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            fatal_errors: AtomicU64::new(0),
            started: Instant::now(),
        }
    }

    #[inline(always)]
    pub fn record_entry(&self, is_dir: bool) {
        if is_dir {
            self.dirs.fetch_add(1, Ordering::Relaxed);
        } else {
            self.files.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn total(&self) -> u64 {
        self.files.load(Ordering::Relaxed) + self.dirs.load(Ordering::Relaxed)
    }
}

/// Run `scan_roots` while emitting periodic progress lines to stderr on `interval`.
pub fn scan_roots_logged(
    roots: &[PathBuf],
    interval: std::time::Duration,
    fmt_line: impl Fn(u64, u64, u64, f64) -> String + Send + 'static,
) -> io::Result<Vec<ScannedRoot>> {
    scan_roots_with_excludes_logged(roots, &[], interval, fmt_line)
}

/// Run `scan_roots` with explicit `excludes` while emitting periodic progress lines on `interval`.
pub fn scan_roots_with_excludes_logged(
    roots: &[PathBuf],
    excludes: &[String],
    interval: std::time::Duration,
    fmt_line: impl Fn(u64, u64, u64, f64) -> String + Send + 'static,
) -> io::Result<Vec<ScannedRoot>> {
    let progress = Arc::new(ScanProgress::new());
    let done = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let (p_log, d_log) = (Arc::clone(&progress), Arc::clone(&done));
    let logger = std::thread::spawn(move || {
        let (mtx, cv) = &*d_log;
        let mut guard = mtx.lock().unwrap();
        while !*guard {
            let (g, _) = cv.wait_timeout(guard, interval).unwrap();
            guard = g;
            if !*guard {
                let secs = p_log.started.elapsed().as_secs_f64().max(0.001);
                let files = p_log.files.load(Ordering::Relaxed);
                let dirs = p_log.dirs.load(Ordering::Relaxed);
                eprintln!(
                    "{}",
                    fmt_line(files, dirs, ((files + dirs) as f64 / secs) as u64, secs)
                );
            }
        }
    });
    let res = scan_roots(roots, excludes, Some(progress));
    *done.0.lock().unwrap() = true;
    done.1.notify_all();
    let _ = logger.join();
    res
}

/// Discover the local drives suitable for whole-disk indexing.
#[cfg(windows)]
pub fn discover_local_mounts() -> Vec<DiscoveredMount> {
    refresh_configured_excludes();
    crate::win::local_drives()
        .into_iter()
        .filter_map(|letter| {
            let path = PathBuf::from(format!("{letter}:/"));
            if is_excluded_path(&path.to_string_lossy()) {
                return None;
            }
            // A card reader without a card also has a letter.
            let dev_id = stat_dev(&path)?;
            Some(DiscoveredMount {
                path,
                fstype: "local".into(),
                dev_id,
            })
        })
        .collect()
}

/// Discover real local mounted filesystems suitable for whole-disk indexing.
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
pub fn discover_local_mounts() -> Vec<DiscoveredMount> {
    refresh_configured_excludes();
    const LOCAL: &[&str] = &[
        "apfs", "hfs", "ufs", "ffs", "lfs", "udf", "zfs", "msdosfs", "msdos", "exfat", "ntfs",
        "ext2fs", "fusefs", "pcfs", "hsfs", "udfs",
    ];
    let mut mounts: Vec<DiscoveredMount> = mounted_filesystems()
        .into_iter()
        .filter(|(path, fstype)| {
            let lossy = path.to_string_lossy();
            LOCAL.contains(&fstype.as_str())
                && !is_excluded_path(&lossy)
                && !is_transient_mount_path(&lossy)
        })
        .map(|(path, fstype)| DiscoveredMount {
            dev_id: stat_dev(&path).unwrap_or(0),
            path,
            fstype,
        })
        .collect();
    if !mounts.iter().any(|m| m.path == Path::new("/")) {
        let path = PathBuf::from("/");
        mounts.push(DiscoveredMount {
            dev_id: stat_dev(&path).unwrap_or(0),
            path,
            fstype: "unknown".into(),
        });
    }
    // Parents before the drives mounted inside them.
    mounts.sort_by_key(|m| m.path.as_os_str().len());
    mounts
}

/// `(mount point, filesystem type)` of everything mounted.
#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "dragonfly",
))]
fn mounted_filesystems() -> Vec<(PathBuf, String)> {
    let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    // Room for a few that appear between the two calls.
    let mut buf: Vec<libc::statfs> = Vec::with_capacity(count.max(0) as usize + 8);
    let bytes = buf.capacity() * size_of::<libc::statfs>();
    let filled = unsafe { libc::getfsstat(buf.as_mut_ptr(), bytes as _, libc::MNT_NOWAIT) };
    unsafe { buf.set_len((filled.max(0) as usize).min(buf.capacity())) };
    buf.iter()
        .map(|m| {
            let at = c_chars(&m.f_mntonname);
            let fstype = String::from_utf8_lossy(c_chars(&m.f_fstypename)).into_owned();
            (std::ffi::OsStr::from_bytes(at).into(), fstype)
        })
        .collect()
}

#[cfg(target_os = "netbsd")]
fn mounted_filesystems() -> Vec<(PathBuf, String)> {
    let count = unsafe { libc::getvfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    let mut buf: Vec<libc::statvfs> = Vec::with_capacity(count.max(0) as usize + 8);
    let bytes = buf.capacity() * size_of::<libc::statvfs>();
    let filled = unsafe { libc::getvfsstat(buf.as_mut_ptr(), bytes as _, libc::MNT_NOWAIT) };
    unsafe { buf.set_len((filled.max(0) as usize).min(buf.capacity())) };
    buf.iter()
        .map(|m| {
            let at = c_chars(&m.f_mntonname);
            let fstype = String::from_utf8_lossy(c_chars(&m.f_fstypename)).into_owned();
            (std::ffi::OsStr::from_bytes(at).into(), fstype)
        })
        .collect()
}

#[cfg(any(target_os = "illumos", target_os = "solaris"))]
fn mounted_filesystems() -> Vec<(PathBuf, String)> {
    let Ok(raw) = std::fs::read_to_string("/etc/mnttab") else {
        return Vec::new();
    };
    raw.lines()
        .filter_map(|line| {
            let mut cols = line.split('\t');
            let _special = cols.next()?;
            let mountp = cols.next()?;
            let fstype = cols.next()?;
            Some((PathBuf::from(mountp), fstype.to_owned()))
        })
        .collect()
}

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "illumos",
        target_os = "solaris",
    ))
))]
fn mounted_filesystems() -> Vec<(PathBuf, String)> {
    Vec::new()
}

/// The bytes of a NUL-terminated name in a fixed-size C field.
#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "dragonfly",
    target_os = "netbsd",
))]
fn c_chars(field: &[libc::c_char]) -> &[u8] {
    let bytes = unsafe { std::slice::from_raw_parts(field.as_ptr().cast::<u8>(), field.len()) };
    &bytes[..memchr::memchr(0, bytes).unwrap_or(bytes.len())]
}

/// True for temporary scratch/cache mount paths (`~/.cache/...`, `/var/tmp/...`) that must never
/// be auto-discovered as whole-disk roots or preserved forever as offline drives.
#[inline]
pub fn is_transient_mount_path(path: &str) -> bool {
    path == "/var/tmp"
        || path.starts_with("/var/tmp/")
        || path.ends_with("/.cache")
        || path.contains("/.cache/")
}

/// Discover real local mounted filesystems suitable for whole-disk indexing.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn discover_local_mounts() -> Vec<DiscoveredMount> {
    refresh_excludes_if_stale();
    let Ok(raw_bytes) = std::fs::read("/proc/self/mountinfo") else {
        return vec![DiscoveredMount {
            path: PathBuf::from("/"),
            fstype: "unknown".into(),
            dev_id: stat_dev(Path::new("/")).unwrap_or(0),
        }];
    };
    let content = String::from_utf8_lossy(&raw_bytes);

    let mut raw_mounts: Vec<(PathBuf, String, u64, String, String)> = Vec::new();
    let mut seen_paths: FxHashSet<PathBuf> = FxHashSet::default();

    for line in content.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let lfields: Vec<&str> = left.split_whitespace().collect();
        let rfields: Vec<&str> = right.split_whitespace().collect();
        if lfields.len() < 5 || rfields.is_empty() {
            continue;
        }
        let dev_major_minor = lfields[2].to_string();
        let fs_root = lfields[3].to_string();
        let pb = unescape_mount_path(lfields[4].as_bytes());
        let fstype = rfields[0];
        let mnt_src = rfields.get(1).copied().unwrap_or("");

        if !ALLOWED_FSTYPES.contains(&fstype) {
            continue;
        }
        let mount_lossy = pb.to_string_lossy();
        if is_excluded_path(&mount_lossy) || is_transient_mount_path(&mount_lossy) {
            continue;
        }
        if mnt_src.starts_with("/dev/loop")
            && !mount_lossy.starts_with("/run/media/")
            && !mount_lossy.starts_with("/media/")
        {
            continue;
        }
        // Ignore single-file bind mounts (such as `/etc/hosts` or `/etc/resolv.conf` in containers).
        let Ok(meta) = std::fs::metadata(&pb) else {
            continue;
        };
        if !meta.is_dir() || !seen_paths.insert(pb.clone()) {
            continue;
        }
        let dev_id = std::os::unix::fs::MetadataExt::dev(&meta);
        raw_mounts.push((pb, fstype.to_string(), dev_id, dev_major_minor, fs_root));
    }

    // Container / immutable-OS fallback (e.g. `/` on `overlay` / `composefs` even when child volumes
    // or `/etc` mounts exist on `ext4`/`xfs`).
    if !seen_paths.contains(Path::new("/")) {
        let root_pb = PathBuf::from("/");
        let dev_id = stat_dev(&root_pb).unwrap_or(0);
        raw_mounts.push((root_pb, "overlay".into(), dev_id, String::new(), "/".into()));
    }

    // Sort shortest paths first so parent mounts come before child mounts, and deduplicate
    // bind mounts sharing the exact same `(major:minor, fs_root)`!
    raw_mounts.sort_by_key(|a| a.0.as_os_str().len());
    let mut seen_bind: FxHashSet<(String, String)> = FxHashSet::default();

    raw_mounts
        .into_iter()
        .filter(|(_, _, _, dev_mm, fs_root)| {
            dev_mm.is_empty() || seen_bind.insert((dev_mm.clone(), fs_root.clone()))
        })
        .map(|(path, fstype, dev_id, _, _)| DiscoveredMount {
            path,
            fstype,
            dev_id,
        })
        .collect()
}

/// True only for ZenFind's own atomic index temp files (`<name>.zfn.{tmp,delta,preserved}.<pid>[.<seq>]`),
/// never user files such as `notes.zfn.tmp.md`.
#[inline]
pub fn is_zenfind_temp_name(name: &[u8]) -> bool {
    if name.ends_with(b".zfn.restart.meta")
        || name.ends_with(b".zfn.restart.delta")
        || name.ends_with(b".zfn.excludes")
    {
        return true;
    }
    for marker in [
        b".zfn.tmp.".as_slice(),
        b".zfn.delta.".as_slice(),
        b".zfn.preserved.".as_slice(),
        b".zfn.excludes.tmp.".as_slice(),
        b".zfn.cfold.tmp.".as_slice(),
    ] {
        if let Some(pos) = memchr::memmem::find(name, marker) {
            let tail = &name[pos + marker.len()..];
            if !tail.is_empty()
                && tail[0].is_ascii_digit()
                && tail.iter().all(|&b| b.is_ascii_digit() || b == b'.')
            {
                return true;
            }
        }
    }
    false
}

#[inline]
pub fn is_skipped_entry_name(name: &[u8]) -> bool {
    name == b".snapshots" || name == b"timeshift-btrfs" || is_zenfind_temp_name(name)
}

#[inline]
pub fn push_skipped_bounded(list: &mut Vec<String>, skipped_full: String, parent_fallback: &str) {
    if list.len() < 4_096 {
        if !list.iter().any(|p| p == &skipped_full) {
            list.push(skipped_full);
        }
    } else if !list.iter().any(|p| p == parent_fallback) {
        list.push(parent_fallback.to_string());
    }
}

/// Shared path exclusion predicate for both scanner and live watchers.
pub fn is_excluded_path(path: &str) -> bool {
    ensure_excludes_loaded();
    if HAS_CONFIGURED_EXCLUDES.load(Ordering::Acquire)
        && configured_excludes_lock()
            .read()
            .is_ok_and(|g| g.iter().any(|ex| crate::paths::str_is_under_dir(path, ex)))
    {
        return true;
    }
    let bytes = path.as_bytes();
    // Fast first-component dispatch on absolute Unix paths: skips 9+ prefix checks on `/home/...`, `/usr/...`, etc.
    let maybe_sys_prefix = bytes.first() != Some(&b'/')
        || matches!(
            bytes.get(1),
            Some(b'p' | b's' | b'd' | b't' | b'b' | b'v' | b'r' | b'S')
        );
    if maybe_sys_prefix {
        if EXCLUDED_EXACT
            .iter()
            .any(|ex| crate::paths::str_is_under_dir(path, ex))
        {
            return true;
        }
        // Exclude /run/* EXCEPT /run/media/* (udisks removable/secondary drive mounts).
        if (path == "/run" || path.starts_with("/run/")) && !path.starts_with("/run/media/") {
            return true;
        }
        if path.starts_with("/snap/") || path.starts_with("/var/lib/snapd") {
            return true;
        }
    }
    // Skip read-only Snapper / Timeshift Btrfs snapshot trees by default so snapshots don't multiply index size.
    if memchr::memchr(b'.', bytes).is_some()
        && (path == "/.snapshots" || path.ends_with("/.snapshots") || path.contains("/.snapshots/"))
    {
        return true;
    }
    if memchr::memchr(b't', bytes).is_some()
        && (path.starts_with("/timeshift-btrfs")
            || path.ends_with("/timeshift-btrfs")
            || path.contains("/timeshift-btrfs/"))
    {
        return true;
    }
    // Never index ZenFind's own temporary atomic rebuild files.
    let base = path.rsplit('/').next().unwrap_or(path);
    is_zenfind_temp_name(base.as_bytes())
}

/// True when something strictly below `dir` is never indexed under it: an excluded system folder,
/// a Snapper/Timeshift Btrfs snapshot folder, or another mounted drive.
pub fn has_unindexed_below(dir: &str) -> bool {
    ensure_excludes_loaded();
    let trimmed = dir.trim_end_matches('/');
    let p = Path::new(if trimmed.is_empty() { "/" } else { trimmed });
    if (HAS_CONFIGURED_EXCLUDES.load(Ordering::Acquire)
        && configured_excludes_lock().read().is_ok_and(|g| {
            g.iter()
                .any(|ex| crate::paths::str_is_strictly_under(ex, trimmed))
        }))
        || EXCLUDED_EXACT
            .iter()
            .any(|ex| crate::paths::str_is_strictly_under(ex, trimmed))
        || std::fs::symlink_metadata(p.join(".snapshots")).is_ok()
        || std::fs::symlink_metadata(p.join("timeshift-btrfs")).is_ok()
    {
        return true;
    }
    has_mount_below(trimmed)
}

/// Whether another drive is mounted strictly below `trimmed` (`""` for `/`).
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn has_mount_below(trimmed: &str) -> bool {
    // Drives mounted in a folder are links there on Windows.
    #[cfg(windows)]
    let mounts: Vec<(PathBuf, String)> = Vec::new();
    #[cfg(unix)]
    let mounts = mounted_filesystems();
    mounts.iter().any(|(at, _)| {
        let at = at.to_string_lossy();
        at != "/" && crate::paths::str_is_strictly_under(&at, trimmed)
    })
}

/// Whether another drive is mounted strictly below `trimmed` (`""` for `/`).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn has_mount_below(trimmed: &str) -> bool {
    std::fs::read("/proc/self/mountinfo").map_or(true, |m| lists_mount_below(&m, trimmed))
}

/// Mount points are bytes: one that is not UTF-8 says nothing about the others.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn lists_mount_below(mountinfo: &[u8], trimmed: &str) -> bool {
    let pfx = trimmed.as_bytes();
    mountinfo.split(|&b| b == b'\n').any(|line| {
        let Some(at) = line.split(|&b| b == b' ').nth(4) else {
            return false;
        };
        if !at.contains(&b'\\') {
            return at
                .strip_prefix(pfx)
                .is_some_and(|rel| rel.len() > 1 && rel.starts_with(b"/"));
        }
        let at = unescape_mount_path(at);
        at.as_os_str()
            .as_bytes()
            .strip_prefix(pfx)
            .is_some_and(|rel| rel.len() > 1 && rel.starts_with(b"/"))
    })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn unescape_mount_path(bytes: &[u8]) -> PathBuf {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && let Ok(oct) = std::str::from_utf8(&bytes[i + 1..i + 4])
            && let Ok(val) = u8::from_str_radix(oct, 8)
        {
            out.push(val);
            i += 4;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    PathBuf::from(OsString::from_vec(out))
}

/// Number of the drive holding `path` (on Windows its volume serial), `None` when `path` does not exist.
pub fn stat_dev(path: &Path) -> Option<u64> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    #[cfg(unix)]
    return Some(std::os::unix::fs::MetadataExt::dev(&meta));
    #[cfg(windows)]
    {
        let _ = meta;
        Some(crate::win::volume_id(path))
    }
}

/// Partition an index's roots into `(online_indices, offline_indices_with_reason)`.
///
/// Detects both missing mount paths (e.g. an unplugged `/run/media/<user>/<drive>`)
/// and unmounted mountpoint stubs under `/run/media/*`, `/media/*`, `/mnt/*` whose
/// `st_dev` reverted back to `/` or the parent directory's filesystem!
pub fn partition_roots_mount_state(
    base: &crate::index::MmapIndex,
) -> (Vec<usize>, Vec<(usize, String)>) {
    let live_mounts: std::collections::HashSet<String> = discover_local_mounts()
        .into_iter()
        .filter_map(|m| m.path.to_str().map(str::to_owned))
        .collect();
    partition_roots_with(base, &live_mounts, stat_dev)
}

/// Whether `root` is an empty folder now although the index has entries in it, in a place and on a
/// device that suggest its drive was unplugged rather than its contents deleted.
pub(crate) fn is_emptied_mount_stub(
    base: &crate::index::MmapIndex,
    root: &crate::format::RootMeta,
    cur_dev: u64,
    parent_dev: Option<u64>,
    inside_live_drive: bool,
) -> bool {
    let among_drives = ["/mnt/", "/media/"].iter().any(|x| root.path.contains(x))
        || (cfg!(target_os = "macos") && root.path.starts_with("/Volumes/"));
    let had_children = base
        .entries()
        .get(root.entry_id as usize..)
        .is_some_and(|e| e.len() > 1 && e[1].depth > e[0].depth);
    had_children
        && (cur_dev != root.dev_id || (among_drives && !inside_live_drive))
        && parent_dev == Some(cur_dev)
        && std::fs::read_dir(&root.path).is_ok_and(|mut rd| rd.next().is_none())
}

/// [`partition_roots_mount_state`] against a given set of live mounts and device lookup.
fn partition_roots_with(
    base: &crate::index::MmapIndex,
    live_mounts: &std::collections::HashSet<String>,
    dev_of: impl Fn(&Path) -> Option<u64>,
) -> (Vec<usize>, Vec<(usize, String)>) {
    let on_drive_path = |path: &str| {
        ["/run/media/", "/media/", "/mnt/"]
            .iter()
            .any(|x| path.starts_with(x))
    };
    let root_slash_dev = dev_of(Path::new("/"));
    let mut online = Vec::with_capacity(base.roots.len());
    let mut offline = Vec::new();
    for (idx, r) in base.roots.iter().enumerate() {
        let p = Path::new(&r.path);
        let Some(cur_dev) = dev_of(p) else {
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
        let parent_dev = p.parent().and_then(&dev_of);
        let inside_live_drive = live_mounts
            .iter()
            .any(|m| on_drive_path(m) && crate::paths::str_is_strictly_under(&r.path, m));
        // A folder inside a drive always shares its parent's device, and that device number may
        // change on replug or reboot: neither means "unmounted" while the drive itself is mounted.
        if on_drive_path(&r.path)
            && r.dev_id != 0
            && cur_dev != r.dev_id
            && (root_slash_dev == Some(cur_dev) || parent_dev == Some(cur_dev))
            && !inside_live_drive
        {
            offline.push((
                idx,
                format!(
                    "mountpoint {} appears unmounted (reverted to parent filesystem device)",
                    r.path
                ),
            ));
            continue;
        }
        if is_emptied_mount_stub(base, r, cur_dev, parent_dev, inside_live_drive) {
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

/// The error of a scan whose drive went away.
#[cfg(unix)]
const DRIVE_GONE: i32 = libc::ESTALE;
#[cfg(windows)]
const DRIVE_GONE: i32 = 1167; // ERROR_DEVICE_NOT_CONNECTED

#[cfg(windows)]
#[inline]
pub(crate) fn is_fatal_scan_errno(errno: i32) -> bool {
    // Too many open files, out of memory, drive not ready, CRC, device gone, I/O error.
    matches!(errno, 4 | 8 | 14 | 21 | 23 | 55 | 1117 | DRIVE_GONE)
}

#[cfg(unix)]
#[inline]
pub(crate) fn is_fatal_scan_errno(errno: i32) -> bool {
    matches!(
        errno,
        libc::EIO | libc::EMFILE | libc::ENFILE | libc::ENOMEM | libc::ESTALE
    )
}

pub(crate) fn resolve_explicit_mount(
    r: &Path,
    discovered: &[DiscoveredMount],
) -> io::Result<DiscoveredMount> {
    let canon = crate::paths::canonicalize(r).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("root path cannot be accessed ({}): {e}", r.display()),
        )
    })?;
    let meta = std::fs::metadata(&canon).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("root path cannot be read ({}): {e}", canon.display()),
        )
    })?;
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("root path is not a directory: {}", canon.display()),
        ));
    }
    let dev_id = stat_dev(&canon).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("root path cannot be stat'd: {}", canon.display()),
        )
    })?;
    let fstype = discovered
        .iter()
        .rev()
        .find(|m| canon.starts_with(&m.path))
        .map(|m| m.fstype.clone())
        .unwrap_or_else(|| {
            #[cfg(target_os = "linux")]
            if btrfs::is_btrfs_path(&canon) {
                return "btrfs".into();
            }
            "local".into()
        });
    Ok(DiscoveredMount {
        path: canon,
        fstype,
        dev_id,
    })
}

pub(crate) fn scan_single_root(
    target: &DiscoveredMount,
    all_target_strs: &[String],
    extra_excludes: &[String],
    progress: Option<&ScanProgress>,
) -> io::Result<ScannedRoot> {
    let started_unix_sec = crate::now_unix_sec();
    let tstr = target.path.to_string_lossy().to_string();
    let mut excludes: Vec<String> = EXCLUDED_EXACT.iter().map(|s| (*s).to_string()).collect();
    excludes.extend(configured_excludes());
    excludes.extend(extra_excludes.iter().cloned());
    if tstr == "/" {
        excludes.push("/run".to_string());
    }
    // Exclude any other target root that sits strictly inside `target`.
    for other in all_target_strs {
        let below = other.strip_prefix(&tstr);
        if below.is_some_and(|b| !b.is_empty() && (b.starts_with('/') || tstr.ends_with('/'))) {
            excludes.push(other.clone());
        }
    }

    let make_root = |tree: RawDirNode,
                     btrfs_transid: u64,
                     scan_backend: &'static str,
                     skipped_paths: Vec<String>| ScannedRoot {
        meta: RootMeta {
            path: tstr.clone(),
            fstype: target.fstype.clone(),
            dev_id: target.dev_id,
            entry_id: 0,
            btrfs_subvol_id: 0,
            btrfs_transid,
            scan_backend: scan_backend.into(),
            skipped_paths,
            scanned_unix_sec: started_unix_sec,
        },
        tree,
        started_unix_sec,
    };

    // Flush any uncommitted Btrfs transaction via `syncfs(dir_fd)` and capture committed
    // `/sys/fs/btrfs/<uuid>/generation` BEFORE scanning so any write racing with or after the scan
    // advances `generation > pre_scan_gen` and cannot be skipped as clean.
    #[cfg(target_os = "linux")]
    let pre_scan_gen = if target.fstype == "btrfs" {
        btrfs::sync_and_read_btrfs_generation(&target.path).unwrap_or(0)
    } else {
        0
    };
    #[cfg(not(target_os = "linux"))]
    let pre_scan_gen = 0u64;

    // Tier 1: Try direct Btrfs B-tree reader if on Btrfs and privileged.
    #[cfg(target_os = "linux")]
    if target.fstype == "btrfs"
        && let Ok(Some(mut btrfs_res)) = btrfs::try_scan_btrfs(&target.path, &excludes, progress)
    {
        // Recursively scan any nested Btrfs subvolumes (including multi-level) not already separate roots.
        let mut sub_queue: VecDeque<String> = btrfs_res.subvol_mounts_to_recurse.into();
        let mut seen_subs: FxHashSet<String> = FxHashSet::default();
        while let Some(sub_path_str) = sub_queue.pop_front() {
            if !seen_subs.insert(sub_path_str.clone())
                || all_target_strs.iter().any(|t| t == &sub_path_str)
                || excludes.iter().any(|ex| {
                    sub_path_str == *ex
                        || sub_path_str.starts_with(ex)
                            && sub_path_str.as_bytes().get(ex.len()) == Some(&b'/')
                })
            {
                continue;
            }
            let sub_pb = PathBuf::from(&sub_path_str);
            let (sub_tree, extra_skips) = match btrfs::try_scan_btrfs(&sub_pb, &excludes, progress)
            {
                Ok(Some(res)) => {
                    sub_queue.extend(res.subvol_mounts_to_recurse);
                    (Some(res.root), res.skipped_paths)
                }
                _ => match walk_parallel::<NativeDir>(&sub_pb, &excludes, progress) {
                    Ok((tree, sp)) => (Some(tree), sp),
                    Err(err) if err.raw_os_error().is_some_and(is_fatal_scan_errno) => {
                        return Err(err);
                    }
                    Err(_) => (None, Vec::new()),
                },
            };
            for sp in extra_skips {
                if btrfs_res.skipped_paths.len() < 4_096 {
                    btrfs_res.skipped_paths.push(sp);
                }
            }
            if let Some(mut st) = sub_tree {
                let rel = sub_path_str
                    .strip_prefix(&tstr)
                    .unwrap_or(&sub_path_str)
                    .trim_start_matches('/');
                attach_nested_subtree(&mut btrfs_res.root, rel, &mut st);
            }
        }
        // Only record a clean baseline generation when `syncfs` succeeded before the scan AND
        // B-tree leaves did not observe a newer mid-scan transaction (`max_transid > pre_scan_gen`).
        let transid = if pre_scan_gen > 0
            && btrfs_res.max_transid <= btrfs::btrfs_token_raw_gen(pre_scan_gen)
        {
            pre_scan_gen
        } else {
            0
        };
        return Ok(make_root(
            btrfs_res.root,
            transid,
            "btrfs-btree",
            btrfs_res.skipped_paths,
        ));
    }

    // Tier 2: High-speed multi-core walker.
    let (tree, skipped_paths) = walk_parallel::<NativeDir>(&target.path, &excludes, progress)?;
    Ok(make_root(
        tree,
        pre_scan_gen,
        NativeDir::BACKEND,
        skipped_paths,
    ))
}

/// Scan the requested root paths (or auto-discovered local mounts if `roots` is empty).
///
/// Automatically avoids double-indexing child mounts when scanning parent mounts.
pub fn scan_roots(
    roots: &[PathBuf],
    extra_excludes: &[String],
    progress: Option<Arc<ScanProgress>>,
) -> io::Result<Vec<ScannedRoot>> {
    refresh_configured_excludes();
    let discovered = discover_local_mounts();
    let mut targets: Vec<DiscoveredMount> = if roots.is_empty() {
        // Default whole-disk roots: pick all discovered local mounts.
        discovered.clone()
    } else {
        let mut explicit = Vec::with_capacity(roots.len());
        for r in roots {
            explicit.push(resolve_explicit_mount(r, &discovered)?);
        }
        explicit
    };
    targets.retain(|t| {
        let s = t.path.to_string_lossy();
        !is_excluded_path(&s)
            && !extra_excludes
                .iter()
                .any(|ex| crate::paths::str_is_under_dir(&s, ex))
    });

    if targets.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no readable roots to index",
        ));
    }

    // Build per-root exclusion sets so parent mounts don't re-crawl child mounts we also scan.
    let all_target_strs: Vec<String> = targets
        .iter()
        .map(|t| t.path.to_string_lossy().to_string())
        .collect();

    let refs: Vec<&DiscoveredMount> = targets.iter().collect();
    // One root failing fails the lot, so the ones after it are not worth reading.
    let first_err: Mutex<Option<io::Error>> = Mutex::new(None);
    let scanned = scan_each(&refs, |target| {
        if first_err.lock().unwrap().is_some() {
            return None;
        }
        scan_single_root(
            target,
            &all_target_strs,
            extra_excludes,
            progress.as_deref(),
        )
        .map_err(|e| first_err.lock().unwrap().get_or_insert(e).kind())
        .ok()
    });
    match first_err.into_inner().unwrap() {
        Some(e) => Err(e),
        None => Ok(scanned.into_iter().flatten().collect()),
    }
}

/// The scan thread count the user or the daemon asked for, if any.
fn requested_build_threads() -> Option<usize> {
    let ov = BUILD_THREADS_OVERRIDE.load(Ordering::Relaxed);
    if ov > 0 {
        return Some(ov.clamp(1, 32));
    }
    let n = std::env::var("ZENFIND_BUILD_THREADS")
        .ok()?
        .parse::<usize>();
    n.ok().map(|n| n.clamp(1, 32))
}

/// Run `scan` on every target and return the results in the same order. Targets on different physical
/// disks run at the same time, as one disk seeking does not slow down another.
pub(crate) fn scan_each<R: Send>(
    targets: &[&DiscoveredMount],
    scan: impl Fn(&DiscoveredMount) -> R + Sync,
) -> Vec<R> {
    // An explicit thread count is a promise about the total, and folders of several disks in memory at
    // once are too much for a small machine.
    let groups = if requested_build_threads().is_some() || crate::system_ram_mib() < 7 * 1024 {
        None
    } else {
        group_by_disk(targets, disk_of_mount)
    };
    scan_groups(targets, groups.unwrap_or_default(), scan)
}

/// Indexes into `targets`, one list per disk. `None` unless there are several disks and every target's
/// disk is known: two targets that might share one are better read one after the other.
fn group_by_disk(
    targets: &[&DiscoveredMount],
    disk_of: impl Fn(&DiscoveredMount) -> Option<String>,
) -> Option<Vec<Vec<usize>>> {
    if targets.len() < 2 {
        return None;
    }
    let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
    for (i, t) in targets.iter().enumerate() {
        let disk = disk_of(t)?;
        match groups.iter_mut().find(|(d, _)| *d == disk) {
            Some((_, g)) => g.push(i),
            None => groups.push((disk, vec![i])),
        }
    }
    (groups.len() > 1).then(|| groups.into_iter().map(|(_, g)| g).collect())
}

fn scan_groups<R: Send>(
    targets: &[&DiscoveredMount],
    groups: Vec<Vec<usize>>,
    scan: impl Fn(&DiscoveredMount) -> R + Sync,
) -> Vec<R> {
    const MAX_DISKS_AT_ONCE: usize = 4;
    if groups.len() < 2 {
        return targets.iter().map(|t| scan(t)).collect();
    }
    let next = AtomicUsize::new(0);
    let done: Mutex<Vec<(usize, R)>> = Mutex::new(Vec::with_capacity(targets.len()));
    std::thread::scope(|s| {
        for _ in 0..groups.len().min(MAX_DISKS_AT_ONCE) {
            s.spawn(|| {
                while let Some(group) = groups.get(next.fetch_add(1, Ordering::Relaxed)) {
                    for &i in group {
                        let res = scan(targets[i]);
                        done.lock().unwrap().push((i, res));
                    }
                }
            });
        }
    });
    let mut done = done.into_inner().unwrap();
    done.sort_unstable_by_key(|&(i, _)| i);
    done.into_iter().map(|(_, r)| r).collect()
}

/// Drives are read one after the other where their disk is not looked up.
#[cfg(not(target_os = "linux"))]
fn disk_of_mount(_mount: &DiscoveredMount) -> Option<String> {
    None
}

/// Resolve the backing block device `rdev` and mount source for the deepest enclosing mount of `path`.
#[cfg(target_os = "linux")]
pub(crate) fn enclosing_mount_rdev(path: &Path, req_fstype: Option<&str>) -> Option<(u64, String)> {
    use std::os::unix::fs::MetadataExt;
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let info = std::fs::read("/proc/self/mountinfo").ok()?;
    let info = String::from_utf8_lossy(&info);
    let source = info
        .lines()
        .filter_map(|l| {
            let (left, right) = l.split_once(" - ")?;
            let at = unescape_mount_path(left.split(' ').nth(4)?.as_bytes());
            let mut rparts = right.split(' ');
            let fstype = rparts.next()?;
            let source_raw = rparts.next()?;
            if req_fstype.is_some_and(|want| fstype != want) || !canon.starts_with(&at) {
                return None;
            }
            let src = unescape_mount_path(source_raw.as_bytes())
                .to_string_lossy()
                .into_owned();
            src.starts_with("/dev/")
                .then_some((at.as_os_str().len(), src))
        })
        .max_by_key(|&(len, _)| len)?
        .1;
    let rdev = std::fs::metadata(&source).ok()?.rdev();
    Some((rdev, source))
}

#[cfg(target_os = "linux")]
fn physical_block_sysfs(dev_id: u64, path: &Path) -> Option<PathBuf> {
    let real = if libc::major(dev_id) == 0 {
        enclosing_mount_rdev(path, None)?.0
    } else {
        dev_id
    };
    let sys = format!("/sys/dev/block/{}:{}", libc::major(real), libc::minor(real));
    let mut node = std::fs::canonicalize(sys).ok()?;
    for _ in 0..8 {
        let mut below = std::fs::read_dir(node.join("slaves")).into_iter().flatten();
        let Some(slave) = below.next() else {
            break;
        };
        if below.next().is_some() {
            return None;
        }
        node = std::fs::canonicalize(slave.ok()?.path()).ok()?;
    }
    Some(node)
}

/// Name of the physical disk holding `mount` (`nvme0n1`, `sda`), looking through partitions, encryption
/// and volume managers. `None` when it is not a single known disk.
#[cfg(target_os = "linux")]
fn disk_of_mount(mount: &DiscoveredMount) -> Option<String> {
    let node = physical_block_sysfs(mount.dev_id, &mount.path)?;
    let mut parts = node.iter().skip_while(|c| *c != "block").skip(1);
    Some(parts.next()?.to_string_lossy().into_owned())
}

/// True for external USB/removable block devices or slow/FUSE/network/FAT/NTFS filesystems.
pub fn is_slow_or_removable_mount(path: &Path, fstype: &str) -> bool {
    let slow_fs = [
        "ntfs", "ntfs3", "fuseblk", "exfat", "vfat", "msdos", "cifs", "smb3", "nfs", "nfs4",
        "sshfs",
    ]
    .iter()
    .any(|s| fstype.eq_ignore_ascii_case(s))
        || (fstype.len() >= 5 && fstype[..5].eq_ignore_ascii_case("fuse."));
    if slow_fs {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        let read_one = |p: PathBuf| {
            std::fs::read_to_string(p)
                .ok()
                .is_some_and(|s| s.trim() == "1")
        };
        if let Some(dev_id) = stat_dev(path) {
            if libc::major(dev_id) != 0 {
                let raw = PathBuf::from(format!(
                    "/sys/dev/block/{}:{}/removable",
                    libc::major(dev_id),
                    libc::minor(dev_id)
                ));
                if read_one(raw) {
                    return true;
                }
            }
            if let Some(node) = physical_block_sysfs(dev_id, path) {
                let s = node.to_string_lossy();
                if s.contains("/usb") {
                    return true;
                }
                if read_one(node.join("removable"))
                    || node.parent().is_some_and(|p| read_one(p.join("removable")))
                {
                    return true;
                }
                let mut parts = node.iter().skip_while(|c| *c != "block").skip(1);
                if let Some(disk) = parts.next() {
                    let cls = Path::new("/sys/class/block").join(disk);
                    if std::fs::read_link(&cls)
                        .ok()
                        .is_some_and(|l| l.to_string_lossy().contains("/usb"))
                        || read_one(cls.join("removable"))
                    {
                        return true;
                    }
                }
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = path;
    false
}

#[cfg(target_os = "linux")]
fn attach_nested_subtree(root: &mut RawDirNode, rel_path: &str, subtree: &mut RawDirNode) {
    let parts: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return;
    }
    let mut cur = root;
    for &seg in &parts[..parts.len() - 1] {
        let idx = match cur.subdirs.iter().position(|d| d.name == seg.as_bytes()) {
            Some(i) => i,
            None => {
                cur.subdirs
                    .push(RawDirNode::empty(seg.as_bytes().to_vec(), 0));
                cur.subdirs.len() - 1
            }
        };
        cur = &mut cur.subdirs[idx];
    }
    let mut node = std::mem::replace(subtree, RawDirNode::empty(Vec::new(), 0));
    node.name = parts[parts.len() - 1].as_bytes().to_vec();
    cur.subdirs.push(node);
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct LinuxDirent64Header {
    d_ino: u64,
    d_off: i64,
    d_reclen: u16,
    d_type: u8,
}

/// Zero-allocation `SYS_getdents64` directory reader yielding `(entry_name_bytes, d_type, d_ino)`
/// for every entry except `.` and `..`.
#[cfg(target_os = "linux")]
pub fn read_dirents64(
    dir_fd: i32,
    dent_buf: &mut [u8],
    mut on_entry: impl FnMut(&[u8], u8, u64),
) -> io::Result<()> {
    loop {
        let nread = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                dir_fd,
                dent_buf.as_mut_ptr(),
                dent_buf.len(),
            )
        };
        if nread < 0 {
            return Err(io::Error::last_os_error());
        }
        if nread == 0 {
            return Ok(());
        }
        let nread = nread as usize;
        let mut offset = 0usize;
        while offset + std::mem::size_of::<LinuxDirent64Header>() <= nread {
            let hdr = unsafe {
                std::ptr::read_unaligned(dent_buf.as_ptr().add(offset) as *const LinuxDirent64Header)
            };
            let reclen = hdr.d_reclen as usize;
            if reclen < 20 || offset + reclen > nread {
                break;
            }
            let raw_slice = &dent_buf[offset + 19..offset + reclen];
            let nul_pos = memchr::memchr(0, raw_slice).unwrap_or(raw_slice.len());
            let name = &raw_slice[..nul_pos];
            offset += reclen;
            if !name.is_empty() && name != b"." && name != b".." {
                on_entry(name, hdr.d_type, hdr.d_ino);
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[inline(always)]
fn set_cstr(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.clear();
    buf.extend_from_slice(bytes);
    buf.push(0);
}

/// What the walker needs to know about one entry. `dev` may be packed its own way, so compare it only
/// with another `EntryStat`. `ino` is 0 where the system does not say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EntryStat {
    is_dir: bool,
    is_symlink: bool,
    size: u64,
    mtime_sec: i64,
    ino: u64,
    dev: u64,
}

/// One opened folder, however this system reads them.
trait DirReader: Sized {
    const BACKEND: &'static str;

    /// `lstat` of the folder the walk starts in.
    fn stat_root(path: &Path) -> io::Result<EntryStat>;

    /// Open the folder `path`, which lies on the drive `dev`. Fails if it is a symlink.
    fn open(path: &Path, dev: u64, bufs: &mut DirBufs) -> io::Result<Self>;

    /// Call `on_entry` with each name in the folder and a way to look at that entry, which answers
    /// `None` if it is gone.
    fn list(
        self,
        bufs: &mut DirBufs,
        on_entry: impl FnMut(&[u8], &mut dyn FnMut() -> Option<EntryStat>),
    ) -> io::Result<()>;
}

/// Buffers a [`DirReader`] uses over and over.
#[derive(Default)]
struct DirBufs {
    #[cfg(target_os = "linux")]
    dents: Vec<u8>,
    #[cfg(target_os = "linux")]
    cstr: Vec<u8>,
}

#[cfg(target_os = "linux")]
type NativeDir = LinuxDir;
#[cfg(not(target_os = "linux"))]
type NativeDir = StdDir;

#[cfg(target_os = "linux")]
struct LinuxDir {
    fd: std::os::fd::OwnedFd,
    dev: u64,
}

#[cfg(target_os = "linux")]
impl DirReader for LinuxDir {
    const BACKEND: &'static str = "getdents64-parallel";

    fn stat_root(path: &Path) -> io::Result<EntryStat> {
        stat_entry(
            libc::AT_FDCWD,
            CString::new(path.as_os_str().as_bytes())?.as_ptr(),
        )
    }

    #[inline]
    fn open(path: &Path, dev: u64, bufs: &mut DirBufs) -> io::Result<Self> {
        set_cstr(&mut bufs.cstr, path.as_os_str().as_bytes());
        let fd = unsafe {
            libc::open(
                bufs.cstr.as_ptr() as *const libc::c_char,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { std::os::fd::FromRawFd::from_raw_fd(fd) };
        Ok(Self { fd, dev })
    }

    #[inline]
    fn list(
        self,
        bufs: &mut DirBufs,
        mut on_entry: impl FnMut(&[u8], &mut dyn FnMut() -> Option<EntryStat>),
    ) -> io::Result<()> {
        let fd = std::os::fd::AsRawFd::as_raw_fd(&self.fd);
        bufs.dents.resize(64 * 1024, 0);
        read_dirents64(fd, &mut bufs.dents, |name, d_type, d_ino| {
            on_entry(name, &mut || {
                // Single-hop stat relative to `fd` — zero full-path VFS walk!
                set_cstr(&mut bufs.cstr, name);
                match stat_entry(fd, bufs.cstr.as_ptr() as *const libc::c_char) {
                    Ok(st) => Some(st),
                    // Deleted since it was listed: recording it would leave a 0-byte ghost.
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => None,
                    // A restricted entry: all there is to know is what the listing said.
                    Err(_) => Some(EntryStat {
                        is_dir: d_type == libc::DT_DIR,
                        is_symlink: d_type == libc::DT_LNK,
                        size: 0,
                        mtime_sec: 0,
                        ino: d_ino,
                        dev: self.dev,
                    }),
                }
            });
        })
    }
}

/// Reads folders through `std` alone, so it works everywhere.
#[cfg(any(not(target_os = "linux"), test))]
struct StdDir {
    entries: std::fs::ReadDir,
    dev: u64,
}

#[cfg(any(not(target_os = "linux"), test))]
impl StdDir {
    fn entry_stat(m: &std::fs::Metadata) -> EntryStat {
        #[cfg(unix)]
        let (ino, dev) = {
            use std::os::unix::fs::MetadataExt;
            (m.ino(), m.dev())
        };
        // Whatever leads to another drive counts as a symlink on Windows.
        #[cfg(windows)]
        let (ino, dev) = (0, 0);
        EntryStat {
            is_dir: m.is_dir(),
            is_symlink: m.is_symlink(),
            size: m.len(),
            mtime_sec: crate::paths::MetadataExt::mtime(m),
            ino,
            dev,
        }
    }
}

#[cfg(any(not(target_os = "linux"), test))]
impl DirReader for StdDir {
    const BACKEND: &'static str = "readdir-parallel";

    fn stat_root(path: &Path) -> io::Result<EntryStat> {
        Ok(Self::entry_stat(&std::fs::symlink_metadata(path)?))
    }

    fn open(path: &Path, dev: u64, _bufs: &mut DirBufs) -> io::Result<Self> {
        if std::fs::symlink_metadata(path)?.is_symlink() {
            return Err(io::ErrorKind::NotADirectory.into());
        }
        let entries = std::fs::read_dir(path)?;
        Ok(Self { entries, dev })
    }

    fn list(
        self,
        _bufs: &mut DirBufs,
        mut on_entry: impl FnMut(&[u8], &mut dyn FnMut() -> Option<EntryStat>),
    ) -> io::Result<()> {
        for entry in self.entries {
            let entry = entry?;
            on_entry(
                entry.file_name().as_bytes(),
                &mut || match entry.metadata() {
                    Ok(m) => Some(Self::entry_stat(&m)),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                    Err(_) => {
                        let kind = entry.file_type().ok();
                        Some(EntryStat {
                            is_dir: kind.is_some_and(|k| k.is_dir()),
                            is_symlink: kind.is_some_and(|k| k.is_symlink()),
                            size: 0,
                            mtime_sec: 0,
                            ino: 0,
                            dev: self.dev,
                        })
                    }
                },
            );
        }
        Ok(())
    }
}

/// Whether the folder `path` (`meta`), found in a folder with details `parent`, is another drive and so
/// not part of the index.
#[cfg(any(not(target_os = "linux"), test))]
pub(crate) fn is_other_drive(
    parent: &std::fs::Metadata,
    meta: &std::fs::Metadata,
    path: &Path,
) -> bool {
    let (parent, child) = (StdDir::entry_stat(parent), StdDir::entry_stat(meta));
    parent.dev != child.dev && !is_inline_volume(path.as_os_str().as_bytes(), child.ino)
}

/// Whether the folder `path` belongs to the drive around it although its device number differs.
fn is_inline_volume(path: &[u8], ino: u64) -> bool {
    #[cfg(target_os = "linux")]
    {
        // A Btrfs subvolume that is not mounted by itself.
        let Ok(cpath) = CString::new(path) else {
            return false;
        };
        let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
        #[allow(clippy::unnecessary_cast)]
        let is_btrfs = |f_type| f_type as u64 == libc::BTRFS_SUPER_MAGIC as u64;
        ino == 256 && unsafe { libc::statfs(cpath.as_ptr(), &mut sfs) } == 0 && is_btrfs(sfs.f_type)
    }
    #[cfg(target_os = "macos")]
    {
        // `/Users` and the like come from the data volume without being mounted there.
        let _ = ino;
        let Ok(cpath) = std::ffi::CString::new(path) else {
            return false;
        };
        let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
        let found = unsafe { libc::statfs(cpath.as_ptr(), &mut sfs) } == 0;
        found && c_chars(&sfs.f_mntonname) == b"/System/Volumes/Data"
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (path, ino);
        false
    }
}

#[cfg(target_os = "linux")]
#[inline(always)]
fn pack_dev(major: u32, minor: u32) -> u64 {
    ((major as u64) << 32) | (minor as u64)
}

/// `lstat` of `name` inside `dir_fd` in a single hop. `statx` is called by number: its libc wrapper would
/// tie the binary to glibc 2.28.
#[cfg(target_os = "linux")]
#[inline]
fn stat_entry(dir_fd: i32, name: *const libc::c_char) -> io::Result<EntryStat> {
    /// `statx` is missing (before Linux 4.11) or a sandbox forbids it (older Docker answers `EPERM`).
    static NO_STATX: AtomicBool = AtomicBool::new(false);
    if NO_STATX.load(Ordering::Relaxed) {
        return fstatat_entry(dir_fd, name);
    }
    let mut stx: libc::statx = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::syscall(
            libc::SYS_statx,
            dir_fd,
            name,
            libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT | libc::AT_STATX_DONT_SYNC,
            libc::STATX_TYPE | libc::STATX_SIZE | libc::STATX_MTIME | libc::STATX_INO,
            &mut stx as *mut libc::statx,
        )
    };
    if rc == 0 {
        let kind = stx.stx_mode as u32 & libc::S_IFMT;
        return Ok(EntryStat {
            is_dir: kind == libc::S_IFDIR,
            is_symlink: kind == libc::S_IFLNK,
            size: stx.stx_size,
            mtime_sec: stx.stx_mtime.tv_sec,
            ino: stx.stx_ino,
            dev: pack_dev(stx.stx_dev_major, stx.stx_dev_minor),
        });
    }
    let err = io::Error::last_os_error();
    let Some(errno @ (libc::ENOSYS | libc::EPERM | libc::EINVAL)) = err.raw_os_error() else {
        return Err(err);
    };
    let res = fstatat_entry(dir_fd, name);
    // `EPERM` may be about this one entry, unless the older call can read it.
    if errno == libc::ENOSYS || (errno == libc::EPERM && res.is_ok()) {
        NO_STATX.store(true, Ordering::Relaxed);
    }
    res
}

/// [`stat_entry`] through the call every kernel has.
#[cfg(target_os = "linux")]
fn fstatat_entry(dir_fd: i32, name: *const libc::c_char) -> io::Result<EntryStat> {
    let mut st: crate::UnixStat = unsafe { std::mem::zeroed() };
    if unsafe { crate::unix_fstatat(dir_fd, name, &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let kind = st.st_mode & libc::S_IFMT;
    Ok(EntryStat {
        is_dir: kind == libc::S_IFDIR,
        is_symlink: kind == libc::S_IFLNK,
        size: st.st_size.max(0) as u64,
        mtime_sec: crate::stat_mtime(&st),
        ino: crate::stat_ino(&st),
        dev: pack_dev(libc::major(st.st_dev), libc::minor(st.st_dev)),
    })
}

#[inline(always)]
fn visited_shard_idx(dev: u64, ino: u64) -> usize {
    (((dev ^ ino) >> 4) as usize) & 63
}

/// Resolve `DT_UNKNOWN` via `fstatat(dir_fd, name, AT_SYMLINK_NOFOLLOW)` only when needed.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[inline]
pub fn resolve_dirent_type(
    dir_fd: i32,
    name: &[u8],
    d_type: u8,
    cstr_buf: &mut Vec<u8>,
) -> io::Result<u8> {
    if d_type != libc::DT_UNKNOWN {
        return Ok(d_type);
    }
    set_cstr(cstr_buf, name);
    let mut st: crate::UnixStat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        crate::unix_fstatat(
            dir_fd,
            cstr_buf.as_ptr() as *const libc::c_char,
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(match st.st_mode & libc::S_IFMT {
        libc::S_IFDIR => libc::DT_DIR,
        libc::S_IFREG => libc::DT_REG,
        libc::S_IFLNK => libc::DT_LNK,
        libc::S_IFIFO => libc::DT_FIFO,
        libc::S_IFSOCK => libc::DT_SOCK,
        libc::S_IFCHR => libc::DT_CHR,
        libc::S_IFBLK => libc::DT_BLK,
        _ => libc::DT_UNKNOWN,
    })
}

struct DirSlot {
    name: Vec<u8>,
    mtime_sec: i64,
    names: Vec<u8>,
    files: Vec<RawEntry>,
    child_slot_ids: Vec<usize>,
}

impl DirSlot {
    #[inline]
    fn empty(name: Vec<u8>, mtime_sec: i64) -> Self {
        Self {
            name,
            mtime_sec,
            names: Vec::new(),
            files: Vec::new(),
            child_slot_ids: Vec::new(),
        }
    }
}

#[inline(always)]
fn join_dir_entry_bytes(buf: &mut Vec<u8>, dir_bytes: &[u8], name: &[u8]) {
    buf.clear();
    buf.extend_from_slice(dir_bytes);
    if !dir_bytes.ends_with(b"/") {
        buf.push(b'/');
    }
    buf.extend_from_slice(name);
}

/// One job taken from the queue, done when this is dropped. The last one sends everybody home.
struct JobDone<'a> {
    inflight: &'a AtomicUsize,
    abort: &'a AtomicBool,
    tx: &'a channel::Sender<Option<WalkJob>>,
    num_workers: usize,
}

impl Drop for JobDone<'_> {
    fn drop(&mut self) {
        // A worker that panicked may have left jobs uncounted, and nobody wants the rest any more.
        let panicked = std::thread::panicking();
        if panicked {
            self.abort.store(true, Ordering::Relaxed);
        }
        if self.inflight.fetch_sub(1, Ordering::AcqRel) == 1 || panicked {
            for _ in 0..self.num_workers {
                let _ = self.tx.send(None);
            }
        }
    }
}

struct WalkJob {
    slot_id: usize,
    dev: u64,
    mtime_sec: i64,
    full_path: PathBuf,
}

fn walk_parallel<D: DirReader>(
    root_path: &Path,
    excludes: &[String],
    progress: Option<&ScanProgress>,
) -> io::Result<(RawDirNode, Vec<String>)> {
    let root_stat = D::stat_root(root_path)?;
    let root_dev = root_stat.dev;
    let root_dev_raw = stat_dev(root_path).unwrap_or(0);

    let exclude_set: FxHashSet<Vec<u8>> = excludes
        .iter()
        .map(|s| s.trim_end_matches('/').as_bytes().to_vec())
        .collect();
    let exclude_parents: FxHashSet<Vec<u8>> = excludes
        .iter()
        .filter_map(|s| {
            let trimmed = s.trim_end_matches('/');
            let p = Path::new(trimmed).parent()?;
            let pb = p.as_os_str().as_bytes();
            Some(if pb.is_empty() {
                b"/".to_vec()
            } else {
                pb.to_vec()
            })
        })
        .collect();

    let next_slot = Arc::new(AtomicUsize::new(1));

    // 64 striped shards eliminate global lock contention across the scan workers.
    let visited_dirs: VisitedDirShards =
        Arc::new((0..64).map(|_| Mutex::new(FxHashSet::default())).collect());
    visited_dirs[visited_shard_idx(root_dev, root_stat.ino)]
        .lock()
        .unwrap()
        .insert((root_dev, root_stat.ino));

    let (tx, rx) = channel::unbounded::<Option<WalkJob>>();
    let inflight = Arc::new(AtomicUsize::new(1));
    tx.send(Some(WalkJob {
        slot_id: 0,
        dev: root_dev,
        mtime_sec: root_stat.mtime_sec,
        full_path: root_path.to_path_buf(),
    }))
    .unwrap();

    let num_workers = requested_build_threads().unwrap_or_else(crate::worker_threads);

    let mut worker_slots: Vec<Vec<(usize, DirSlot)>> =
        (0..num_workers).map(|_| Vec::new()).collect();
    let skipped_paths: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let fatal_err: Mutex<Option<io::Error>> = Mutex::new(None);
    let abort = AtomicBool::new(false);

    std::thread::scope(|scope| {
        for local_out in &mut worker_slots {
            let rx = rx.clone();
            let tx = tx.clone();
            let inflight = Arc::clone(&inflight);
            let next_slot = Arc::clone(&next_slot);
            let visited_dirs = Arc::clone(&visited_dirs);
            let exclude_set = &exclude_set;
            let exclude_parents = &exclude_parents;
            let skipped_ref = &skipped_paths;
            let fatal_ref = &fatal_err;
            let abort_ref = &abort;
            scope.spawn(move || {
                // Reusable per-worker scratch buffers (eliminates allocator slack across millions of dirs).
                let mut dir_bufs = DirBufs::default();
                let mut path_buf = Vec::<u8>::with_capacity(512);
                let mut scratch_files = Vec::<RawEntry>::with_capacity(64);
                let mut scratch_names = Vec::<u8>::with_capacity(2048);

                while let Ok(Some(mut cur)) = rx.recv() {
                    let _done = JobDone {
                        inflight: &inflight,
                        abort: abort_ref,
                        tx: &tx,
                        num_workers,
                    };
                    while let Some(next_local) = scan_single_dir::<D>(
                        cur,
                        exclude_set,
                        exclude_parents,
                        &visited_dirs,
                        &next_slot,
                        local_out,
                        skipped_ref,
                        fatal_ref,
                        abort_ref,
                        &tx,
                        &inflight,
                        progress,
                        &mut dir_bufs,
                        &mut path_buf,
                        &mut scratch_files,
                        &mut scratch_names,
                    ) {
                        cur = next_local;
                    }
                }
            });
        }
        drop(tx);
    });

    if let Some(err) = fatal_err.into_inner().unwrap_or(None) {
        return Err(err);
    }

    // A drive detached mid-walk leaves only unreadable (hence empty) folders: never call that a success.
    if stat_dev(root_path).is_none_or(|d| d != root_dev_raw) {
        return Err(io::Error::from_raw_os_error(DRIVE_GONE));
    }
    // Merge lock-free per-worker slot lists into flat slot array with depth guard.
    let total_slots = next_slot.load(Ordering::Relaxed);
    let mut opt_slots: Vec<Option<DirSlot>> = (0..total_slots).map(|_| None).collect();
    for vec in worker_slots {
        for (sid, slot) in vec {
            opt_slots[sid] = Some(slot);
        }
    }
    debug_assert!(total_slots >= 1);
    if opt_slots[0].is_none() {
        opt_slots[0] = Some(DirSlot::empty(
            root_path.as_os_str().as_bytes().to_vec(),
            root_stat.mtime_sec,
        ));
    }
    let skipped = skipped_paths.into_inner().unwrap_or_default();
    Ok((assemble_node(0, &mut opt_slots, 0), skipped))
}

const MAX_SCAN_DEPTH: usize = 4_096;

fn assemble_node(slot_id: usize, slots: &mut [Option<DirSlot>], depth: usize) -> RawDirNode {
    let slot = slots[slot_id].take().unwrap();
    let mut subdirs = Vec::with_capacity(if depth < MAX_SCAN_DEPTH {
        slot.child_slot_ids.len()
    } else {
        0
    });
    if depth < MAX_SCAN_DEPTH {
        for cid in slot.child_slot_ids {
            subdirs.push(assemble_node(cid, slots, depth + 1));
        }
    }
    RawDirNode {
        name: slot.name,
        mtime_sec: slot.mtime_sec,
        names: slot.names,
        files: slot.files,
        subdirs,
    }
}

type VisitedDirShards = Arc<Vec<Mutex<FxHashSet<(u64, u64)>>>>;

#[allow(clippy::too_many_arguments)]
fn scan_single_dir<D: DirReader>(
    job: WalkJob,
    exclude_set: &FxHashSet<Vec<u8>>,
    exclude_parents: &FxHashSet<Vec<u8>>,
    visited_dirs: &VisitedDirShards,
    next_slot: &AtomicUsize,
    local_out: &mut Vec<(usize, DirSlot)>,
    skipped_paths: &Mutex<Vec<String>>,
    fatal_err: &Mutex<Option<io::Error>>,
    abort: &AtomicBool,
    tx: &channel::Sender<Option<WalkJob>>,
    inflight: &Arc<AtomicUsize>,
    progress: Option<&ScanProgress>,
    dir_bufs: &mut DirBufs,
    path_buf: &mut Vec<u8>,
    scratch_files: &mut Vec<RawEntry>,
    scratch_names: &mut Vec<u8>,
) -> Option<WalkJob> {
    if abort.load(Ordering::Relaxed) {
        return None;
    }
    let parent_dev = job.dev;
    let dir_bytes = job.full_path.as_os_str().as_bytes();
    let check_excludes = exclude_parents.contains(dir_bytes);

    let slot_name = if job.slot_id == 0 {
        dir_bytes.to_vec()
    } else {
        job.full_path
            .file_name()
            .map(|s| s.as_bytes().to_vec())
            .unwrap_or_default()
    };

    let dir = match D::open(&job.full_path, parent_dev, dir_bufs) {
        Ok(dir) => dir,
        Err(err) => {
            if let Some(p) = progress {
                p.errors.fetch_add(1, Ordering::Relaxed);
            }
            if err.raw_os_error().is_some_and(is_fatal_scan_errno) {
                if let Some(p) = progress {
                    p.fatal_errors.fetch_add(1, Ordering::Relaxed);
                }
                abort.store(true, Ordering::Relaxed);
                if let Ok(mut guard) = fatal_err.lock()
                    && guard.is_none()
                {
                    *guard = Some(err);
                }
                return None;
            }
            local_out.push((job.slot_id, DirSlot::empty(slot_name, job.mtime_sec)));
            return None;
        }
    };

    scratch_files.clear();
    scratch_names.clear();
    let mut local_subdirs: Vec<(i64, u64, u64, PathBuf)> = Vec::new();
    let mut local_file_cnt = 0u64;
    let mut local_dir_cnt = 0u64;

    let dent_res = dir.list(dir_bufs, |name, stat| {
        // Skip read-only Snapper / Timeshift Btrfs snapshot trees and ZenFind's own atomic temp files.
        // Record persistent snapshot trees in `skipped_paths` so `zf-shim` delegates on those subtrees,
        // but never poison `skipped_paths` with ZenFind's own ephemeral `.zfn.tmp.*` / `.zfn.delta.*` files.
        if is_skipped_entry_name(name) {
            if !is_zenfind_temp_name(name) {
                join_dir_entry_bytes(path_buf, dir_bytes, name);
                let skipped_str = String::from_utf8_lossy(path_buf).into_owned();
                if let Ok(mut guard) = skipped_paths.lock() {
                    push_skipped_bounded(
                        &mut guard,
                        skipped_str,
                        &String::from_utf8_lossy(dir_bytes),
                    );
                }
            }
            return;
        }

        // Skip full-path exclusion checks on the 99.9%+ of directories with no excluded child.
        if check_excludes {
            join_dir_entry_bytes(path_buf, dir_bytes, name);
            if exclude_set.contains(path_buf.as_slice()) {
                let skipped_str = String::from_utf8_lossy(path_buf);
                if is_excluded_path(&skipped_str)
                    && let Ok(mut guard) = skipped_paths.lock()
                {
                    push_skipped_bounded(
                        &mut guard,
                        skipped_str.into_owned(),
                        &String::from_utf8_lossy(dir_bytes),
                    );
                }
                return;
            }
        }

        let Some(EntryStat {
            is_dir,
            is_symlink,
            size,
            mtime_sec,
            ino,
            dev,
        }) = stat()
        else {
            return;
        };

        if is_dir {
            local_dir_cnt += 1;
        } else {
            local_file_cnt += 1;
        }

        if is_dir && !is_symlink {
            if !check_excludes {
                join_dir_entry_bytes(path_buf, dir_bytes, name);
            }
            // Stay on the current filesystem device, except for volumes that are part of it and not
            // separately mounted roots.
            if dev != parent_dev
                && (exclude_set.contains(path_buf.as_slice()) || !is_inline_volume(path_buf, ino))
            {
                return;
            }
            let child_path = PathBuf::from(std::ffi::OsStr::from_bytes(path_buf.as_slice()));
            local_subdirs.push((mtime_sec, dev, ino, child_path));
        } else if let Ok(off) = u32::try_from(scratch_names.len()) {
            let nlen = name.len().min(u16::MAX as usize);
            scratch_files.push(RawEntry {
                size,
                mtime_u32: mtime_sec.clamp(0, u32::MAX as i64) as u32,
                name_off: off,
                name_len: nlen as u16,
                is_symlink,
            });
            scratch_names.extend_from_slice(&name[..nlen]);
        }
    });

    if let Err(err) = dent_res {
        if let Some(p) = progress {
            p.errors.fetch_add(1, Ordering::Relaxed);
        }
        if err.raw_os_error().is_some_and(is_fatal_scan_errno) {
            if let Some(p) = progress {
                p.fatal_errors.fetch_add(1, Ordering::Relaxed);
            }
            abort.store(true, Ordering::Relaxed);
            if let Ok(mut guard) = fatal_err.lock()
                && guard.is_none()
            {
                *guard = Some(err);
            }
            return None;
        }
    }
    if let Some(p) = progress {
        if local_file_cnt > 0 {
            p.files.fetch_add(local_file_cnt, Ordering::Relaxed);
        }
        if local_dir_cnt > 0 {
            p.dirs.fetch_add(local_dir_cnt, Ordering::Relaxed);
        }
    }
    // Copy exact-sized slices so retained DirSlots carry zero excess Vec capacity slack.
    let exact_files = scratch_files.to_vec();
    let exact_names = scratch_names.to_vec();

    if !local_subdirs.is_empty() {
        local_subdirs.retain(|&(_, dev, ino, _)| {
            ino == 0
                || visited_dirs[visited_shard_idx(dev, ino)]
                    .lock()
                    .unwrap()
                    .insert((dev, ino))
        });
    }

    let mut next_local: Option<WalkJob> = None;
    let mut child_ids = Vec::with_capacity(local_subdirs.len());
    if !local_subdirs.is_empty() {
        let base_cid = next_slot.fetch_add(local_subdirs.len(), Ordering::Relaxed);
        let extra = local_subdirs.len() - 1;
        if extra > 0 {
            inflight.fetch_add(extra, Ordering::AcqRel);
        }
        for (i, (mtime_sec, dev, _ino, child_path)) in local_subdirs.into_iter().enumerate() {
            let cid = base_cid + i;
            child_ids.push(cid);
            let wj = WalkJob {
                slot_id: cid,
                dev,
                mtime_sec,
                full_path: child_path,
            };
            if next_local.is_none() {
                next_local = Some(wj);
            } else {
                let _ = tx.send(Some(wj));
            }
        }
    }
    local_out.push((
        job.slot_id,
        DirSlot {
            name: slot_name,
            mtime_sec: job.mtime_sec,
            names: exact_names,
            files: exact_files,
            child_slot_ids: child_ids,
        },
    ));

    next_local
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// `StdDir` that panics in the folder called `boom`.
    struct Exploding(StdDir);

    impl DirReader for Exploding {
        const BACKEND: &'static str = "exploding";

        fn stat_root(path: &Path) -> io::Result<EntryStat> {
            StdDir::stat_root(path)
        }

        fn open(path: &Path, dev: u64, bufs: &mut DirBufs) -> io::Result<Self> {
            assert!(!path.ends_with("boom"), "expected by this test");
            StdDir::open(path, dev, bufs).map(Self)
        }

        fn list(
            self,
            bufs: &mut DirBufs,
            on_entry: impl FnMut(&[u8], &mut dyn FnMut() -> Option<EntryStat>),
        ) -> io::Result<()> {
            self.0.list(bufs, on_entry)
        }
    }

    #[test]
    fn a_scan_worker_that_panics_does_not_leave_the_others_waiting() {
        let d = crate::TestScratchDir::new("zenfind-test", "scan_panic");
        for sub in ["a/b/c", "boom/x", "d/e", "f"] {
            std::fs::create_dir_all(d.join(sub)).unwrap();
        }
        let root = d.to_path_buf();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let walk = || walk_parallel::<Exploding>(&root, &[], None).map(|_| ());
            let _ = tx.send(std::panic::catch_unwind(walk).is_err());
        });
        let panicked = rx.recv_timeout(std::time::Duration::from_secs(20));
        assert_eq!(panicked, Ok(true), "the scan never came back");
    }

    #[test]
    fn an_ignore_file_that_cannot_be_read_keeps_what_it_said() {
        let d = crate::TestScratchDir::new("zenfind-test", "ignore_io");
        std::fs::create_dir_all(&d).unwrap();
        let (ignore, last) = (d.join("ignore"), Mutex::new(Vec::new()));
        let read = || ignored_folders(&ignore, &last);
        assert!(read().is_empty());
        std::fs::write(&ignore, "/srv/private\n").unwrap();
        let listed = read();
        assert_eq!(listed.len(), 1);
        // A folder in its place cannot be read, whoever runs this.
        std::fs::remove_file(&ignore).unwrap();
        std::fs::create_dir(&ignore).unwrap();
        assert_eq!(read(), listed);
        std::fs::remove_dir(&ignore).unwrap();
        assert!(read().is_empty(), "deleted on purpose");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_mount_point_that_is_not_utf8_hides_no_other() {
        let info = b"22 1 8:1 / / rw - ext4 /dev/a rw\n\
            23 22 8:2 / /mnt/bad\xff rw - ext4 /dev/b rw\n\
            24 22 8:3 / /srv/my\\040disk/in rw - ext4 /dev/c rw\n";
        for (dir, want) in [
            ("", true),
            ("/mnt", true),
            ("/srv", true),
            ("/srv/my disk", true),
            ("/srv/my disk/in", false),
            ("/srv/my", false),
            ("/home", false),
        ] {
            assert_eq!(lists_mount_below(info, dir), want, "{dir:?}");
        }
        assert!(!lists_mount_below(
            b"22 1 8:1 / / rw - ext4 /dev/a rw\n",
            ""
        ));
    }

    /// A folder inside a drive is offline only when the drive is, not when it is empty or renumbered.
    #[test]
    fn explicit_root_inside_a_drive_is_offline_only_when_the_drive_is() {
        let d = crate::TestScratchDir::new("zenfind-test", "drive_subroot");
        let root = d.join("projects");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("a.txt"), b"x").unwrap();
        let scanned = scan_roots(std::slice::from_ref(&root), &[], None).unwrap();
        let mut idx = crate::index::build_and_write_index(scanned, &d.join("i.zfn")).unwrap();

        // Emptied by the user, device unchanged.
        std::fs::remove_file(root.join("a.txt")).unwrap();
        assert_eq!(partition_roots_mount_state(&idx).0, [0]);

        // Device 81 when indexed; the replugged drive is now 104, and `/` is 1.
        idx.roots[0].path = "/mnt/zf_test_drive/projects".into();
        idx.roots[0].dev_id = 81;
        let mounted = HashSet::from(["/".to_string(), "/mnt/zf_test_drive".to_string()]);
        let replugged = |p: &Path| {
            Some(if p.starts_with("/mnt/zf_test_drive") {
                104
            } else {
                1
            })
        };
        assert_eq!(partition_roots_with(&idx, &mounted, replugged).0, [0]);

        // Really unmounted: the same path now sits on the parent filesystem.
        let unmounted = HashSet::from(["/".to_string()]);
        let (online, offline) = partition_roots_with(&idx, &unmounted, |_| Some(1));
        assert!(online.is_empty());
        assert_eq!(offline.len(), 1);
    }

    /// The walker other systems use, against the one for Linux.
    #[test]
    fn portable_walker_finds_the_same_as_the_native_one() {
        fn flatten(node: &RawDirNode, at: &str, out: &mut Vec<String>) {
            let at = format!("{at}/{}", String::from_utf8_lossy(&node.name));
            out.push(format!("{at} {}", node.mtime_sec));
            for f in &node.files {
                let name = String::from_utf8_lossy(f.name(&node.names));
                let (size, mtime, link) = (f.size, f.mtime_u32, f.is_symlink);
                out.push(format!("{at}/{name} {size} {mtime} {link}"));
            }
            for d in &node.subdirs {
                flatten(d, &at, out);
            }
        }
        fn walk<D: DirReader>(root: &Path, excludes: &[String]) -> Vec<String> {
            let mut out = Vec::new();
            flatten(
                &walk_parallel::<D>(root, excludes, None).unwrap().0,
                "",
                &mut out,
            );
            out.sort();
            out
        }
        let d_guard = crate::TestScratchDir::new("zenfind-test", "portable_walk");
        for i in 0..30 {
            let sub = d_guard.join(format!("a{}/b{i}/c", i % 4));
            std::fs::create_dir_all(&sub).unwrap();
            std::fs::write(sub.join(format!("f{i}")), vec![b'x'; i]).unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink("a1", d_guard.join("link")).unwrap();
        let d = crate::paths::canonicalize(&d_guard).unwrap();
        let excludes = [d.join("a1/b1").to_string_lossy().replace('\\', "/")];
        let found = walk::<StdDir>(&d, &excludes);
        assert_eq!(found, walk::<NativeDir>(&d, &excludes));
        assert_eq!(found.iter().filter(|l| l.contains("/f")).count(), 29);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn older_stat_call_reports_the_same_as_statx() {
        let d = crate::TestScratchDir::new("zenfind-test", "fstatat");
        std::fs::create_dir(d.join("dir")).unwrap();
        std::fs::write(d.join("file"), b"12345").unwrap();
        std::os::unix::fs::symlink("file", d.join("link")).unwrap();
        let dir = std::fs::File::open(&*d).unwrap();
        let fd = std::os::fd::AsRawFd::as_raw_fd(&dir);
        for (name, is_dir, is_symlink, size) in [
            (c"dir", true, false, None),
            (c"file", false, false, Some(5)),
            (c"link", false, true, Some(4)),
        ] {
            let old = fstatat_entry(fd, name.as_ptr()).unwrap();
            assert_eq!(old, stat_entry(fd, name.as_ptr()).unwrap());
            assert_eq!((old.is_dir, old.is_symlink), (is_dir, is_symlink));
            assert!(size.is_none_or(|n| n == old.size));
            assert!(crate::now_unix_sec() - old.mtime_sec < 600 && old.ino != 0);
        }
        let gone = fstatat_entry(fd, c"nope".as_ptr()).unwrap_err();
        assert_eq!(gone.raw_os_error(), Some(libc::ENOENT));
    }

    #[test]
    fn disks_are_scanned_side_by_side_and_results_keep_their_order() {
        let mounts: Vec<DiscoveredMount> = ["a1", "b1", "a2", "c1"]
            .map(|p| DiscoveredMount {
                path: p.into(),
                fstype: String::new(),
                dev_id: 0,
            })
            .into();
        let refs: Vec<&DiscoveredMount> = mounts.iter().collect();
        let name = |t: &DiscoveredMount| t.path.to_str().unwrap().to_string();
        let groups = group_by_disk(&refs, |t| Some(name(t)[..1].to_string())).unwrap();
        assert_eq!(groups, [vec![0, 2], vec![1], vec![3]]);
        assert_eq!(
            group_by_disk(&refs, |t| (name(t) != "b1").then(|| name(t))),
            None
        );
        assert_eq!(group_by_disk(&refs, |_| Some("same".into())), None);

        // Passes only if all three disks are being read at once.
        let meet = std::sync::Barrier::new(3);
        let out = scan_groups(&refs, groups, |t| {
            if name(t) != "a2" {
                meet.wait();
            }
            name(t)
        });
        assert_eq!(out, ["a1", "b1", "a2", "c1"]);
        assert_eq!(
            scan_groups(&refs, Vec::new(), name),
            ["a1", "b1", "a2", "c1"]
        );
    }

    #[test]
    fn ephemeral_zfn_tmp_files_are_skipped_without_poisoning_skipped_paths() {
        let d = crate::TestScratchDir::new("zenfind-test", "skip_tmp");
        let root = d.join("root");
        std::fs::create_dir_all(root.join(".snapshots")).unwrap();
        std::fs::write(root.join("keep.txt"), b"ok").unwrap();
        std::fs::write(root.join("index.zfn.tmp.12345"), b"tmp").unwrap();
        std::fs::write(root.join("index.zfn.delta.12345.0"), b"delta").unwrap();
        std::fs::write(root.join(".index.zfn.excludes.tmp.12345"), b"ex").unwrap();

        let (tree, skipped) = walk_parallel::<NativeDir>(&root, &[], None).unwrap();
        assert_eq!(tree.files.len(), 1, "only keep.txt should be indexed");
        assert!(
            skipped.iter().any(|p| p.ends_with("/.snapshots")),
            ".snapshots must still be recorded in skipped_paths: {skipped:?}"
        );
        assert!(
            skipped.iter().all(|p| !p.contains(".zfn.tmp.")
                && !p.contains(".zfn.delta.")
                && !p.contains(".zfn.excludes.tmp.")),
            "ephemeral ZenFind temp files must never appear in skipped_paths: {skipped:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn excludes_fingerprint_stays_stable_across_symlink_mount_presence() {
        let d = crate::TestScratchDir::new("zenfind-test", "ex_fp_mount");
        let target = d.join("mounted_vol/scratch");
        let link = d.join("removable_link");
        let link_str = link.to_string_lossy().into_owned();

        // Unmounted / dangling symlink: `canonicalize` fails, fingerprint uses lexical path.
        let fp_unmounted = excludes_fingerprint_for(std::slice::from_ref(&link_str));
        assert_ne!(fp_unmounted, 0);

        // Mounted / symlink resolves to a distinct canonical path: fingerprint MUST NOT flip!
        std::fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let fp_mounted = excludes_fingerprint_for(std::slice::from_ref(&link_str));
        assert_eq!(fp_unmounted, fp_mounted);
    }
}
