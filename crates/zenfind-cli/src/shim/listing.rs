//! Target resolution, `zenfindd` watched-tree vouching, and persistent 8-worker `direct_walk` for `zf-shim`.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io;
#[cfg(unix)]
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

#[cfg(unix)]
use crate::common::civil_from_days;
use crate::common::{days_from_civil, exact_depth_term, is_digits, one_of};
use crate::fd_engine::{
    TYPE_BLK, TYPE_CHR, TYPE_DIR, TYPE_FIFO, TYPE_FILE, TYPE_SOCK, TYPE_SYMLINK, type_terms,
};
use zenfind_core::paths::{
    canonicalize, is_same_path, is_umbrella_canon_root, lexical_clean_abs, slash_depth,
    str_is_under_dir,
};
use zenfind_core::protocol::{
    RawStream, UNVOUCHED_PREFIX, WatchedGuard, query_live_shim_paths_with_timeout,
};
use zenfind_core::query::{QueryModes, SortBy};
use zenfind_core::scanner::{is_excluded_path, stat_dev};
use zenfind_core::search::SearchOptions;

#[cfg(not(unix))]
use super::portable::{MetadataExt, OsStrExt};
use super::{Stop, base_name, each_path};

pub(super) const STAT_CAP: usize = 200_000;
pub(super) const TYPE_OTHER: u8 = 1 << 7;
pub(super) const SPECIAL_TYPES: u8 = TYPE_FIFO | TYPE_SOCK | TYPE_BLK | TYPE_CHR | TYPE_OTHER;
pub(super) const ALL_TYPES: u8 = TYPE_FILE | TYPE_DIR | TYPE_SYMLINK | SPECIAL_TYPES;

pub(super) struct Target {
    pub(super) raw: String,
    pub(super) canon: String,
    pub(super) prefix: Vec<u8>,
    pub(super) root_kind: u8,
    pub(super) dev: u64,
    pub(super) excluded: bool,
}

impl Target {
    /// The name `find` tests for the target itself.
    pub(super) fn name(&self) -> &[u8] {
        match base_name(self.raw.trim_end_matches('/').as_bytes()) {
            b"" => b"/",
            n => n,
        }
    }

    pub(super) fn printed(&self, rel: &[u8]) -> Vec<u8> {
        [&self.prefix[..], rel].concat()
    }

    pub(super) fn write_printed(&self, rel: &[u8], buf: &mut Vec<u8>) {
        buf.clear();
        buf.extend_from_slice(&self.prefix);
        buf.extend_from_slice(rel);
    }

    pub(super) fn write_canon(&self, rel: &[u8], buf: &mut Vec<u8>) {
        buf.clear();
        buf.extend_from_slice(self.canon.trim_end_matches('/').as_bytes());
        buf.push(b'/');
        buf.extend_from_slice(rel);
    }
}

pub(super) fn logical_cwd() -> Result<PathBuf, &'static str> {
    #[cfg(target_os = "linux")]
    {
        env::current_dir().map_err(|_| "no_cwd")
    }
    #[cfg(not(target_os = "linux"))]
    {
        let cwd = env::current_dir().map_err(|_| "no_cwd")?;
        let canon = canonicalize(&cwd).map_err(|_| "bad_cwd")?;
        is_same_path(&canon, &lexical_clean_abs(&cwd, &cwd))
            .then_some(canon)
            .ok_or("symlink_cwd")
    }
}

fn is_virtual_or_snapshot_root(path: &str) -> bool {
    const VOLATILE: &[&str] = &[
        "/proc",
        "/sys",
        "/dev",
        "/tmp",
        "/var/swap",
        "/System/Volumes",
        "/private/tmp",
        "/private/var/vm",
    ];
    if VOLATILE.iter().any(|ex| str_is_under_dir(path, ex)) {
        return true;
    }
    if (path == "/run" || path.starts_with("/run/")) && !path.starts_with("/run/media/") {
        return true;
    }
    path == "/.snapshots"
        || path.ends_with("/.snapshots")
        || path.contains("/.snapshots/")
        || path.starts_with("/timeshift-btrfs")
        || path.ends_with("/timeshift-btrfs")
        || path.contains("/timeshift-btrfs/")
}

pub(super) fn is_walkable_local_dir(canon: &str) -> bool {
    if is_virtual_or_snapshot_root(canon) || is_umbrella_canon_root(Path::new(canon)) {
        return false;
    }
    for sys in [
        "/usr", "/bin", "/sbin", "/lib", "/lib64", "/System", "/Library",
    ] {
        if str_is_under_dir(canon, sys) {
            return false;
        }
    }
    #[cfg(target_os = "linux")]
    {
        let Ok(c) = std::ffi::CString::new(canon) else {
            return false;
        };
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(c.as_ptr(), &mut st) } != 0 {
            return false;
        }
        // Reject procfs, sysfs, tmpfs, devpts, autofs, NFS, SMB/CIFS/SMB2.
        let f_type = if std::mem::size_of_val(&st.f_type) == 4 {
            u64::from(st.f_type as u32)
        } else {
            st.f_type as u64
        };
        if matches!(
            f_type,
            0x9fa0
                | 0x6265_6572
                | 0x0102_1994
                | 0x1cd1
                | 0x0187
                | 0x6969
                | 0x517b
                | 0xff53_4d42
                | 0xfe53_4d4c
        ) {
            return false;
        }
    }
    true
}

pub(super) fn resolve_target(
    raw: &str,
    cwd: &Path,
    follow_root: bool,
) -> Result<Target, &'static str> {
    if raw.is_empty() {
        return Err("empty_root");
    }
    let canon = if raw == "." || raw == "./" {
        cwd.to_str().ok_or("non_utf8_root")?.to_string()
    } else {
        let p = &cwd.join(raw);
        let meta = if follow_root {
            fs::metadata(p)
        } else {
            fs::symlink_metadata(p)
        }
        .map_err(|_| "missing_root")?;
        if !meta.is_dir() {
            return Err("non_dir_root");
        }
        let canon = canonicalize(p).map_err(|_| "canon_failed")?;
        if !follow_root && !is_same_path(&canon, &lexical_clean_abs(p, cwd)) {
            return Err("symlink_in_root");
        }
        canon.to_str().ok_or("non_utf8_root")?.to_string()
    };
    if is_virtual_or_snapshot_root(&canon) {
        return Err("excluded_root");
    }
    let excluded = is_excluded_path(&canon)
        || zenfind_core::scanner::configured_excludes()
            .iter()
            .any(|ex| str_is_under_dir(ex, &canon));
    let dev = fs::metadata(&canon).map_err(|_| "missing_root")?.dev();
    Ok(Target {
        prefix: with_slash(raw),
        raw: raw.to_string(),
        canon,
        root_kind: TYPE_DIR,
        dev,
        excluded,
    })
}

pub(super) fn resolve_find_target(
    raw: &str,
    cwd: &Path,
    follow_root: bool,
) -> Result<Target, &'static str> {
    if raw.is_empty() {
        return Err("empty_root");
    }
    let p = cwd.join(raw);
    let lmeta = fs::symlink_metadata(&p).map_err(|_| "missing_root")?;
    let is_sym = lmeta.file_type().is_symlink();
    let meta = if follow_root && is_sym {
        fs::metadata(&p).map_err(|_| "broken_or_loop_root")?
    } else {
        lmeta
    };
    if !meta.is_dir() {
        let clean = lexical_clean_abs(&p, cwd);
        if clean.to_str().is_some_and(is_virtual_or_snapshot_root) {
            return Err("excluded_root");
        }
        if p.parent()
            .and_then(|par| canonicalize(par).ok())
            .is_some_and(|c| c.to_str().is_some_and(is_virtual_or_snapshot_root))
        {
            return Err("excluded_root");
        }
        if follow_root
            && is_sym
            && canonicalize(&p)
                .ok()
                .is_some_and(|c| c.to_str().is_some_and(is_virtual_or_snapshot_root))
        {
            return Err("excluded_root");
        }
        return Ok(Target {
            raw: raw.to_string(),
            canon: String::new(),
            prefix: Vec::new(),
            root_kind: type_of(meta.file_type()),
            dev: meta.dev(),
            excluded: false,
        });
    }
    let canon = if (raw == "." || raw == "./") && !is_sym {
        cwd.to_str().ok_or("non_utf8_root")?.to_string()
    } else {
        canonicalize(&p)
            .map_err(|_| "canon_failed")?
            .to_str()
            .ok_or("non_utf8_root")?
            .to_string()
    };
    if is_virtual_or_snapshot_root(&canon) {
        return Err("excluded_root");
    }
    let excluded = is_excluded_path(&canon)
        || zenfind_core::scanner::configured_excludes()
            .iter()
            .any(|ex| str_is_under_dir(ex, &canon));
    let dev = fs::metadata(&canon).map_err(|_| "missing_root")?.dev();
    Ok(Target {
        prefix: with_slash(raw),
        raw: raw.to_string(),
        canon,
        root_kind: TYPE_DIR,
        dev,
        excluded,
    })
}

pub(super) fn resolve_maxdepth0_target(
    raw: &str,
    follow_root: bool,
) -> Result<Target, &'static str> {
    if raw.is_empty() {
        return Err("empty_root");
    }
    let lmeta = fs::symlink_metadata(raw).map_err(|_| "missing_root")?;
    let meta = if follow_root && lmeta.file_type().is_symlink() {
        fs::metadata(raw).map_err(|_| "broken_or_loop_root")?
    } else {
        lmeta
    };
    Ok(Target {
        raw: raw.to_string(),
        canon: String::new(),
        prefix: Vec::new(),
        root_kind: type_of(meta.file_type()),
        dev: meta.dev(),
        excluded: false,
    })
}

pub(super) fn with_slash(dir: &str) -> Vec<u8> {
    let mut v = dir.as_bytes().to_vec();
    if v.last() != Some(&b'/') {
        v.push(b'/');
    }
    v
}

pub(super) fn type_of(ft: fs::FileType) -> u8 {
    if ft.is_dir() {
        return TYPE_DIR;
    }
    if ft.is_symlink() {
        return TYPE_SYMLINK;
    }
    if ft.is_file() {
        return TYPE_FILE;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt as _;
        if ft.is_fifo() {
            return TYPE_FIFO;
        }
        if ft.is_socket() {
            return TYPE_SOCK;
        }
        if ft.is_block_device() {
            return TYPE_BLK;
        }
        if ft.is_char_device() {
            return TYPE_CHR;
        }
    }
    TYPE_OTHER
}

pub(super) fn type_mask_query(mask: u8) -> String {
    match mask {
        ALL_TYPES | 0 => String::new(),
        _ if mask & SPECIAL_TYPES == 0 => one_of(&type_terms(mask)) + " ",
        _ => type_terms(!mask).iter().map(|t| format!("!{t} ")).collect(),
    }
}

pub(super) enum Verdict {
    Filtered,
    Skipped(String),
    Walk(String),
}

const WALK_BUDGET: Duration = Duration::from_millis(2_500);
const DAEMON_ASK_BUDGET: Duration = Duration::from_millis(if cfg!(debug_assertions) {
    900
} else if cfg!(target_os = "macos") {
    350
} else {
    200
});
/// For whole drives and homes, which are not walked instead.
const DAEMON_ASK_BUDGET_UMBRELLA: Duration = Duration::from_millis(if cfg!(debug_assertions) {
    1_100
} else if cfg!(target_os = "macos") {
    450
} else {
    300
});
const SHIM_TOTAL_BUDGET: Duration = Duration::from_millis(3_000);
const DIRECT_WALK_HIT_CAP: usize = if cfg!(target_pointer_width = "64") {
    2_000_000
} else {
    500_000
};
const DIRECT_WALK_SCANNED_CAP: usize = if cfg!(target_pointer_width = "64") {
    8_000_000
} else {
    2_000_000
};

fn empty_raw_stream() -> RawStream<'static> {
    RawStream {
        total_matches: 0,
        elapsed_us: 0,
        indexed_total: 0,
        count: 0,
        offline: false,
        chunks: Box::new(std::iter::empty()),
    }
}

fn sort_dedup_dirs(v: &mut Vec<String>) {
    v.sort_by_key(|p| with_slash(p));
    v.dedup_by(|b, a| with_slash(b).starts_with(&with_slash(a)));
}

pub(super) type StatProbe<'a> = (
    &'a std::cell::Cell<usize>,
    &'a dyn Fn(&Target, &[u8], bool) -> bool,
);
pub(super) type WalkPruned<'a> = &'a (dyn Fn(&[u8], &[u8], usize) -> bool + Sync);
pub(super) type WalkKeepCanon<'a> = &'a (dyn Fn(&[u8], &[u8], u8) -> bool + Sync);

pub(super) struct Listing<'a> {
    pub(super) targets: &'a [Target],
    pub(super) type_mask: u8,
    pub(super) narrow: &'a str,
    pub(super) min_depth: Option<usize>,
    pub(super) max_depth: Option<usize>,
    pub(super) collapse_ignored: bool,
    pub(super) stat_calls: Option<&'a std::cell::Cell<usize>>,
    /// Set when every printed entry costs at least one `lstat`: `false` for entries that names and
    /// types alone rule out, so an over-cap search is handed over before the first `lstat`.
    pub(super) stat_probe: Option<StatProbe<'a>>,
    /// Set when `-xdev` / `-mount` restricts each target walk to that target root's `st_dev`.
    pub(super) xdev: bool,
    walk_keep: &'a (dyn Fn(&[u8], u8) -> bool + Sync),
    pub(super) walk_keep_canon: Option<WalkKeepCanon<'a>>,
    pub(super) walk_pruned: Option<WalkPruned<'a>>,
    pub(super) filtered: Vec<String>,
    pub(super) pruned: Vec<String>,
    skipped: Vec<String>,
    /// Folders the daemon could not vouch for that hold nothing this search lists.
    unlisted: Vec<String>,
    walked: Vec<(Vec<u8>, u8)>,
    vouched: bool,
    settled_walk: bool,
    direct_walked_from: Option<usize>,
    deadline: Instant,
}

#[inline]
fn cmp_dir_vs_path_slash(d: &[u8], path: &[u8]) -> std::cmp::Ordering {
    let n = d.len().min(path.len());
    d[..n].cmp(&path[..n]).then_with(|| {
        if d.len() <= path.len() {
            std::cmp::Ordering::Less
        } else {
            d[path.len()]
                .cmp(&b'/')
                .then(d.len().cmp(&(path.len() + 1)))
        }
    })
}

#[inline]
pub(super) fn is_in_sorted_slash_dirs(left_out: &[Vec<u8>], path: &[u8]) -> bool {
    let before = left_out.partition_point(|d| {
        cmp_dir_vs_path_slash(d.as_slice(), path) != std::cmp::Ordering::Greater
    });
    if before == 0 {
        return false;
    }
    let cand = left_out[before - 1].as_slice();
    path.starts_with(cand) || &cand[..cand.len() - 1] == path
}

/// Binary-searches `walked` (sorted by `(path, kind)`) for entries strictly inside `strip` (`"<canon>/"`),
/// stopping at the first non-matching path (`O(log N + matches)` per target, `O(T log N + N)` total).
#[inline]
pub(super) fn walked_under<'w>(
    walked: &'w [(Vec<u8>, u8)],
    strip: &[u8],
) -> impl Iterator<Item = (&'w [u8], u8)> {
    let start = walked.partition_point(|(path, _)| path.as_slice() < strip);
    walked[start..]
        .iter()
        .map_while(move |(path, kind)| path.strip_prefix(strip).map(|rel| (rel, *kind)))
        .filter(|(rel, _)| !rel.is_empty())
}

/// A listed `path` relative to the target folder `strip`, and whether it is a folder. `None` for the
/// target itself and for anything in a folder that is left out.
fn listed_entry<'p>(
    path: &'p [u8],
    strip: &[u8],
    left_out: &[Vec<u8>],
) -> Option<(&'p [u8], bool)> {
    let (path, is_dir) = path.strip_suffix(b"/").map_or((path, false), |p| (p, true));
    let rel = path.strip_prefix(strip).filter(|r| !r.is_empty())?;
    (!is_in_sorted_slash_dirs(left_out, path)).then_some((rel, is_dir))
}

/// Calls `on_entry` with the name and type of everything in `dir` until it returns `false`. A link in
/// place of `dir` is an error.
#[cfg(target_os = "linux")]
fn list_dir(
    dir: &[u8],
    dent_buf: &mut [u8],
    cstr_buf: &mut Vec<u8>,
    mut on_entry: impl FnMut(&[u8], u8) -> bool,
) -> io::Result<()> {
    cstr_buf.clear();
    cstr_buf.extend_from_slice(dir);
    cstr_buf.push(0);
    let fd = unsafe {
        libc::open(
            cstr_buf.as_ptr().cast(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let (mut more, mut untyped) = (true, Ok(()));
    let read = zenfind_core::scanner::read_dirents64(fd, dent_buf, |name, raw_type, _| {
        if !more || untyped.is_err() {
            return;
        }
        match zenfind_core::scanner::resolve_dirent_type(fd, name, raw_type, cstr_buf) {
            Ok(libc::DT_DIR) => more = on_entry(name, TYPE_DIR),
            Ok(libc::DT_LNK) => more = on_entry(name, TYPE_SYMLINK),
            Ok(libc::DT_REG) => more = on_entry(name, TYPE_FILE),
            Ok(libc::DT_FIFO) => more = on_entry(name, TYPE_FIFO),
            Ok(libc::DT_SOCK) => more = on_entry(name, TYPE_SOCK),
            Ok(libc::DT_BLK) => more = on_entry(name, TYPE_BLK),
            Ok(libc::DT_CHR) => more = on_entry(name, TYPE_CHR),
            Ok(_) => more = on_entry(name, TYPE_OTHER),
            Err(e) => untyped = Err(e),
        }
    });
    unsafe { libc::close(fd) };
    read.and(untyped)
}

#[cfg(not(target_os = "linux"))]
fn list_dir(
    dir: &[u8],
    _dent_buf: &mut [u8],
    _cstr_buf: &mut Vec<u8>,
    mut on_entry: impl FnMut(&[u8], u8) -> bool,
) -> io::Result<()> {
    let dir = Path::new(OsStr::from_bytes(dir));
    if !fs::symlink_metadata(dir)?.is_dir() {
        return Err(io::ErrorKind::NotADirectory.into());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !on_entry(entry.file_name().as_bytes(), type_of(entry.file_type()?)) {
            break;
        }
    }
    Ok(())
}

struct WalkWorkItem {
    dir: Vec<u8>,
    depth: usize,
    root_dev: u64,
    is_root: bool,
}

struct WalkShared {
    todo: std::collections::VecDeque<WalkWorkItem>,
    /// Threads reading a folder right now, out of `workers`.
    active: usize,
    workers: usize,
    abort: Option<&'static str>,
    hits: Vec<(Vec<u8>, u8)>,
    denied: Vec<Vec<u8>>,
}

struct WalkCtx<'a> {
    scanned_total: &'a std::sync::atomic::AtomicUsize,
    max_depth: Option<usize>,
    skipped: &'a [String],
    xdev: bool,
    keep: &'a (dyn Fn(&[u8], u8) -> bool + Sync),
    keep_canon: Option<WalkKeepCanon<'a>>,
    walk_pruned: Option<WalkPruned<'a>>,
    deadline: Instant,
    hit_cap: usize,
    hit_cap_err: &'static str,
}

struct ActiveWalkGuard<'a> {
    lock: &'a std::sync::Mutex<WalkShared>,
    cv: &'a std::sync::Condvar,
    disarmed: bool,
}

impl Drop for ActiveWalkGuard<'_> {
    fn drop(&mut self) {
        if !self.disarmed
            && let Ok(mut st) = self.lock.lock()
        {
            st.active = st.active.saturating_sub(1);
            if st.abort.is_none() {
                st.abort = Some("unwatched_target");
            }
            self.cv.notify_all();
        }
    }
}

const MAX_WALK_WORKERS: usize = 8;

/// How many threads to add for `queued` folders when `idle` of the `workers` have nothing to do.
pub(super) fn walk_workers_wanted(queued: usize, idle: usize, workers: usize) -> usize {
    queued
        .saturating_sub(idle)
        .min(MAX_WALK_WORKERS.saturating_sub(workers))
}

impl WalkShared {
    /// Counts in the threads the queue is worth, for [`spawn_walk_workers`].
    fn claim_workers(&mut self) -> usize {
        let idle = self.workers.saturating_sub(self.active);
        let extra = walk_workers_wanted(self.todo.len(), idle, self.workers);
        self.workers += extra;
        extra
    }
}

fn spawn_walk_workers<'scope, 'env: 'scope>(
    scope: &'scope std::thread::Scope<'scope, 'env>,
    count: usize,
    lock: &'env std::sync::Mutex<WalkShared>,
    cv: &'env std::sync::Condvar,
    ctx: &'env WalkCtx<'env>,
) {
    for _ in 0..count {
        let work = move || {
            let run = || run_walk_worker(scope, lock, cv, ctx);
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).is_err()
                && let Ok(mut st) = lock.lock()
            {
                st.abort.get_or_insert("unwatched_target");
                cv.notify_all();
            }
        };
        let spawned = std::thread::Builder::new()
            .name("zf-shim-walk".into())
            .stack_size(256 * 1024)
            .spawn_scoped(scope, work);
        if spawned.is_err()
            && let Ok(mut st) = lock.lock()
        {
            st.workers -= 1;
        }
    }
}

fn run_walk_worker<'scope, 'env: 'scope>(
    scope: &'scope std::thread::Scope<'scope, 'env>,
    lock: &'env std::sync::Mutex<WalkShared>,
    cv: &'env std::sync::Condvar,
    ctx: &'env WalkCtx<'env>,
) {
    let mut dent_buf = vec![0u8; 32 * 1024];
    let mut cstr_buf = Vec::with_capacity(512);
    let mut path_buf = Vec::with_capacity(512);
    let mut local_subdirs: Vec<WalkWorkItem> = Vec::with_capacity(32);
    let mut local_hits: Vec<(Vec<u8>, u8)> = Vec::with_capacity(256);
    let mut local_denied: Vec<Vec<u8>> = Vec::new();

    loop {
        let item = {
            let mut st = lock.lock().unwrap();
            loop {
                if st.abort.is_some() {
                    return;
                }
                if let Some(it) = st.todo.pop_front() {
                    st.active += 1;
                    break it;
                }
                if st.active == 0 {
                    if !local_hits.is_empty() {
                        if st.hits.len() + local_hits.len() > ctx.hit_cap {
                            st.abort = Some(ctx.hit_cap_err);
                            cv.notify_all();
                            return;
                        }
                        st.hits.append(&mut local_hits);
                    }
                    if !local_denied.is_empty() {
                        st.denied.append(&mut local_denied);
                    }
                    cv.notify_all();
                    return;
                }
                st = cv.wait(st).unwrap();
            }
        };

        let mut active_guard = ActiveWalkGuard {
            lock,
            cv,
            disarmed: false,
        };

        let mut step_err: Option<&'static str> = None;
        if Instant::now() > ctx.deadline {
            step_err = Some("busy_unwatched_folder");
        } else if ctx.scanned_total.load(std::sync::atomic::Ordering::Relaxed)
            > DIRECT_WALK_SCANNED_CAP
        {
            step_err = Some("walk_cap");
        } else if !(ctx.xdev
            && stat_dev(Path::new(OsStr::from_bytes(&item.dir)))
                .is_some_and(|v| v != item.root_dev))
        {
            let next_depth = item.depth + 1;
            let descend = ctx.max_depth.is_none_or(|m| next_depth < m);
            let mut seen = 0usize;
            let read = list_dir(&item.dir, &mut dent_buf, &mut cstr_buf, |name, kind| {
                seen += 1;
                if (seen & 4095) == 0 {
                    if Instant::now() > ctx.deadline {
                        step_err = Some("busy_unwatched_folder");
                        return false;
                    }
                    if ctx
                        .scanned_total
                        .fetch_add(4096, std::sync::atomic::Ordering::Relaxed)
                        + 4096
                        > DIRECT_WALK_SCANNED_CAP
                    {
                        step_err = Some("walk_cap");
                        return false;
                    }
                }
                let want_push = (ctx.keep)(name, kind);
                let maybe_descend = kind == TYPE_DIR && descend;
                if !want_push && !maybe_descend {
                    return true;
                }
                path_buf.clear();
                path_buf.extend_from_slice(&item.dir);
                if item.dir.as_slice() != b"/" {
                    path_buf.push(b'/');
                }
                path_buf.extend_from_slice(name);
                if maybe_descend
                    && !ctx
                        .skipped
                        .iter()
                        .any(|s| s.as_bytes() == path_buf.as_slice())
                    && !ctx
                        .walk_pruned
                        .is_some_and(|wp| wp(&path_buf, name, next_depth))
                {
                    local_subdirs.push(WalkWorkItem {
                        dir: path_buf.clone(),
                        depth: next_depth,
                        root_dev: item.root_dev,
                        is_root: false,
                    });
                }
                if want_push && ctx.keep_canon.is_none_or(|kc| kc(&path_buf, name, kind)) {
                    local_hits.push((path_buf.clone(), kind));
                }
                true
            });
            if step_err.is_none()
                && ctx
                    .scanned_total
                    .fetch_add(seen & 4095, std::sync::atomic::Ordering::Relaxed)
                    + (seen & 4095)
                    > DIRECT_WALK_SCANNED_CAP
            {
                step_err = Some("walk_cap");
            }
            if step_err.is_none()
                && let Err(e) = read
            {
                if !item.is_root
                    && matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    )
                {
                    // Concurrently deleted/replaced subdirectory — skip cleanly.
                } else if !item.is_root && e.kind() == io::ErrorKind::PermissionDenied {
                    local_denied.push(item.dir);
                } else if e.kind() == io::ErrorKind::PermissionDenied {
                    step_err = Some("unreadable_folder");
                } else {
                    step_err = Some("unwatched_target");
                }
            }
        }

        let mut st = lock.lock().unwrap();
        active_guard.disarmed = true;
        st.active -= 1;
        if let Some(err) = step_err {
            local_subdirs.clear();
            if st.abort.is_none() {
                st.abort = Some(err);
            }
            cv.notify_all();
            return;
        }
        if st.abort.is_some() {
            local_subdirs.clear();
            if st.active == 0 {
                cv.notify_all();
            }
            return;
        }
        if local_hits.len() >= 1024 || (local_subdirs.is_empty() && st.todo.is_empty()) {
            if st.hits.len() + local_hits.len() > ctx.hit_cap {
                st.abort = Some(ctx.hit_cap_err);
                cv.notify_all();
                return;
            }
            st.hits.append(&mut local_hits);
        }
        let pushed = local_subdirs.len();
        if pushed > 0 {
            st.todo.extend(local_subdirs.drain(..));
            if pushed == 1 {
                cv.notify_one();
            } else {
                cv.notify_all();
            }
            let extra = st.claim_workers();
            drop(st);
            spawn_walk_workers(scope, extra, lock, cv, ctx);
        } else if st.todo.is_empty() && st.active == 0 {
            if !local_denied.is_empty() {
                st.denied.append(&mut local_denied);
            }
            cv.notify_all();
            return;
        }
    }
}

impl<'a> Listing<'a> {
    pub(super) fn for_targets(
        targets: &'a [Target],
        walk_keep: &'a (dyn Fn(&[u8], u8) -> bool + Sync),
    ) -> Self {
        Self {
            targets,
            type_mask: ALL_TYPES,
            narrow: "",
            min_depth: None,
            max_depth: None,
            collapse_ignored: true,
            stat_calls: None,
            stat_probe: None,
            xdev: false,
            walk_keep,
            walk_keep_canon: None,
            walk_pruned: None,
            filtered: Vec::new(),
            pruned: Vec::new(),
            skipped: Vec::new(),
            unlisted: Vec::new(),
            walked: Vec::new(),
            vouched: false,
            settled_walk: false,
            direct_walked_from: None,
            deadline: Instant::now() + SHIM_TOTAL_BUDGET,
        }
    }

    pub(super) fn any_direct_walked(&self) -> bool {
        self.direct_walked_from.is_some()
    }

    pub(super) fn any_settled_walk(&self) -> bool {
        self.settled_walk
    }

    fn stat_cap_budget(&self) -> Option<u64> {
        self.stat_calls
            .map(|sc| effective_stat_cap().saturating_sub(sc.get()) as u64)
    }

    pub(super) fn run(
        &mut self,
        judge: impl FnMut(&str, bool) -> Result<Verdict, &'static str>,
        on_target: impl FnMut(&Target) -> Result<bool, Stop>,
        f: impl FnMut(&Target, &[u8], bool, Option<u8>) -> Result<bool, Stop>,
    ) -> Result<(), Stop> {
        self.run_with_post(judge, on_target, f, |_| Ok(true))
    }

    pub(super) fn run_with_post(
        &mut self,
        mut judge: impl FnMut(&str, bool) -> Result<Verdict, &'static str>,
        mut on_target: impl FnMut(&Target) -> Result<bool, Stop>,
        mut f: impl FnMut(&Target, &[u8], bool, Option<u8>) -> Result<bool, Stop>,
        mut on_target_done: impl FnMut(&Target) -> Result<bool, Stop>,
    ) -> Result<(), Stop> {
        let mut left_out: Option<Vec<Vec<u8>>> = None;
        let pass_q = type_mask_query(self.type_mask);
        let wanted = self.type_mask;
        for (target_idx, target) in self.targets.iter().enumerate() {
            if target.root_kind != TYPE_DIR {
                if !on_target(target)? {
                    return Ok(());
                }
                continue;
            }
            let base = slash_depth(&target.canon);
            let mut q = pass_q.clone();
            for (op, depth) in [
                ("<=", self.max_depth),
                (">=", self.min_depth.filter(|&d| d > 1)),
            ] {
                if let Some(d) = depth {
                    let term = exact_depth_term(op, base, d).ok_or(Stop::Source("deep_depth"))?;
                    q += &(term + " ");
                }
            }
            q += self.narrow;
            let target_scope = if target.canon == "/" {
                Vec::new()
            } else {
                vec![target.canon.clone()]
            };
            let resp = self
                .ask_vouched(target_idx, target, &q, target_scope, &mut judge)
                .map_err(Stop::Source)?;
            let left_out = left_out.get_or_insert_with(|| {
                let mut dirs: Vec<_> = self
                    .skipped
                    .iter()
                    .chain(&self.pruned)
                    .map(|p| with_slash(p))
                    .collect();
                dirs.sort_unstable();
                dirs.dedup_by(|b, a| b.starts_with(a));
                dirs
            });
            let strip = with_slash(&target.canon);
            let depths = self.min_depth.unwrap_or(0)..=self.max_depth.unwrap_or(usize::MAX);
            let resp_total = resp.total_matches;
            let mut chunks = Some(resp.chunks);
            let mut walked_cands = 0usize;
            if let Some((calls, may_match)) = self.stat_probe {
                let budget = effective_stat_cap().saturating_sub(calls.get());
                if self.walked.len() > budget
                    || resp_total.saturating_add(self.walked.len() as u64) > budget as u64
                {
                    for (rel, kind) in walked_under(&self.walked, &strip) {
                        if kind & wanted != 0
                            && depths.contains(&(1 + memchr::memchr_iter(b'/', rel).count()))
                            && may_match(target, rel, kind == TYPE_DIR)
                        {
                            walked_cands += 1;
                            if walked_cands > budget {
                                return Err(Stop::Source("stat_cap"));
                            }
                        }
                    }
                }
            }
            let held_resp = if let Some((calls, may_match)) = self.stat_probe
                && resp_total.saturating_add(walked_cands as u64)
                    > effective_stat_cap().saturating_sub(calls.get()) as u64
            {
                let budget = effective_stat_cap()
                    .saturating_sub(calls.get())
                    .saturating_sub(walked_cands);
                let mut held: Vec<(Vec<u8>, bool)> = Vec::new();
                each_path(chunks.take().unwrap(), |path| {
                    if let Some((rel, is_dir)) = listed_entry(path, &strip, left_out)
                        && may_match(target, rel, is_dir)
                    {
                        if held.len() == budget {
                            return Err(Stop::Source("stat_cap"));
                        }
                        held.push((rel.to_vec(), is_dir));
                    }
                    Ok(true)
                })?;
                Some(held)
            } else {
                None
            };
            if !on_target(target)? {
                return Ok(());
            }
            let mut walk_it = walked_under(&self.walked, &strip)
                .filter(|(rel, kind)| {
                    kind & wanted != 0
                        && depths.contains(&(1 + memchr::memchr_iter(b'/', rel).count()))
                })
                .peekable();
            let more = if let Some(held) = held_resp {
                let mut more = true;
                for (rel, is_dir) in &held {
                    while let Some(&(w_rel, w_kind)) = walk_it.peek() {
                        if w_rel > rel.as_slice() {
                            break;
                        }
                        walk_it.next();
                        if w_rel == rel.as_slice() {
                            continue;
                        }
                        if !f(target, w_rel, w_kind == TYPE_DIR, Some(w_kind))? {
                            return Ok(());
                        }
                    }
                    more = f(target, rel, *is_dir, None)?;
                    if !more {
                        break;
                    }
                }
                more
            } else {
                each_path(chunks.take().unwrap(), |path| {
                    let Some((rel, is_dir)) = listed_entry(path, &strip, left_out) else {
                        return Ok(true);
                    };
                    while let Some(&(w_rel, w_kind)) = walk_it.peek() {
                        if w_rel > rel {
                            break;
                        }
                        walk_it.next();
                        if w_rel == rel {
                            continue;
                        }
                        if !f(target, w_rel, w_kind == TYPE_DIR, Some(w_kind))? {
                            return Ok(false);
                        }
                    }
                    f(target, rel, is_dir, None)
                })?
            };
            if !more {
                return Ok(());
            }
            for (w_rel, w_kind) in walk_it {
                if !f(target, w_rel, w_kind == TYPE_DIR, Some(w_kind))? {
                    return Ok(());
                }
            }
            if !on_target_done(target)? {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Read matching entries inside `dirs` (scoped to `active_targets`) straight from disk via a queue
    /// that up to 8 workers join as it fills.
    fn walk_many(
        &mut self,
        dirs: &[String],
        active_targets: &[Target],
        deadline: Instant,
    ) -> Result<Vec<Vec<u8>>, &'static str> {
        let mut todo: std::collections::VecDeque<WalkWorkItem> =
            std::collections::VecDeque::with_capacity(dirs.len().max(16));
        for dir in dirs {
            if (self.walk_keep)(base_name(dir.as_bytes()), TYPE_DIR)
                && self
                    .walk_keep_canon
                    .is_none_or(|kc| kc(dir.as_bytes(), base_name(dir.as_bytes()), TYPE_DIR))
                && !dirs
                    .iter()
                    .any(|anc| anc != dir && str_is_under_dir(dir, anc))
            {
                self.walked.push((dir.as_bytes().to_vec(), TYPE_DIR));
            }
            let is_root = active_targets.iter().any(|t| t.canon == *dir);
            let push_seed = |todo: &mut std::collections::VecDeque<WalkWorkItem>,
                             start_depth: usize,
                             root_dev: u64| {
                if self.max_depth.is_none_or(|m| start_depth < m)
                    && !self.walk_pruned.is_some_and(|wp| {
                        wp(dir.as_bytes(), base_name(dir.as_bytes()), start_depth)
                    })
                {
                    todo.push_back(WalkWorkItem {
                        dir: dir.as_bytes().to_vec(),
                        depth: start_depth,
                        root_dev,
                        is_root,
                    });
                }
            };
            if self.xdev {
                let mut dev_depths: Vec<(u64, usize)> = Vec::new();
                for t in active_targets {
                    let Some(d) = (t.canon == *dir)
                        .then_some(0)
                        .or_else(|| below(t, dir).map(|r| 1 + slash_depth(r)))
                    else {
                        continue;
                    };
                    match dev_depths.iter_mut().find(|(dev, _)| *dev == t.dev) {
                        Some((_, min_d)) => *min_d = (*min_d).min(d),
                        None => dev_depths.push((t.dev, d)),
                    }
                }
                for (dev, start_depth) in dev_depths {
                    push_seed(&mut todo, start_depth, dev);
                }
            } else {
                let start_depth = active_targets
                    .iter()
                    .filter_map(|t| {
                        (t.canon == *dir)
                            .then_some(0)
                            .or_else(|| below(t, dir).map(|r| 1 + slash_depth(r)))
                    })
                    .min()
                    .unwrap_or(0);
                push_seed(&mut todo, start_depth, 0);
            }
        }
        if todo.is_empty() {
            self.walked
                .sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
            self.walked.dedup();
            return Ok(Vec::new());
        }
        let existing_hits = self.walked.len();
        let (hit_cap, hit_cap_err) = match self
            .stat_cap_budget()
            .filter(|_| self.min_depth.unwrap_or(0) <= 1)
        {
            Some(budget) if (budget as usize) <= DIRECT_WALK_HIT_CAP => {
                ((budget as usize).saturating_sub(existing_hits), "stat_cap")
            }
            _ => (
                DIRECT_WALK_HIT_CAP.saturating_sub(existing_hits),
                "walk_cap",
            ),
        };
        let all_skipped = [&self.skipped[..], &self.pruned].concat();
        let scanned_total = std::sync::atomic::AtomicUsize::new(0);
        let ctx = WalkCtx {
            scanned_total: &scanned_total,
            max_depth: self.max_depth,
            skipped: &all_skipped,
            xdev: self.xdev,
            keep: self.walk_keep,
            keep_canon: self.walk_keep_canon,
            walk_pruned: self.walk_pruned,
            deadline,
            hit_cap,
            hit_cap_err,
        };
        let mut shared = WalkShared {
            todo,
            active: 0,
            workers: 1,
            abort: None,
            hits: Vec::new(),
            denied: Vec::new(),
        };
        let extra = shared.claim_workers();
        let lock = std::sync::Mutex::new(shared);
        let cv = std::sync::Condvar::new();
        std::thread::scope(|scope| {
            spawn_walk_workers(scope, extra, &lock, &cv, &ctx);
            run_walk_worker(scope, &lock, &cv, &ctx);
        });
        let mut st = lock.into_inner().map_err(|_| "unwatched_target")?;
        if let Some(err) = st.abort {
            return Err(err);
        }
        self.walked.extend(st.hits);
        if self.walked.len() > DIRECT_WALK_HIT_CAP {
            return Err("walk_cap");
        }
        if self.min_depth.unwrap_or(0) <= 1
            && let Some(budget) = self.stat_cap_budget()
            && (self.walked.len() as u64) > budget
        {
            return Err("stat_cap");
        }
        self.walked
            .sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        self.walked.dedup();
        st.denied.sort_unstable();
        st.denied.dedup();
        Ok(st.denied)
    }

    fn can_direct_walk_slice(targets: &[Target]) -> bool {
        !targets.is_empty()
            && targets
                .iter()
                .filter(|t| t.root_kind == TYPE_DIR)
                .all(|t| is_walkable_local_dir(&t.canon))
    }

    fn dirs_to_vouch_for_walk(&self, targets: &[Target]) -> Vec<String> {
        if !self.xdev {
            let mut roots: Vec<String> = targets
                .iter()
                .filter(|t| {
                    t.root_kind == TYPE_DIR
                        && !self.skipped.iter().any(|s| str_is_under_dir(&t.canon, s))
                })
                .map(|t| t.canon.clone())
                .collect();
            sort_dedup_dirs(&mut roots);
            return roots;
        }
        let mut pairs: Vec<(u64, String)> = targets
            .iter()
            .filter(|t| {
                t.root_kind == TYPE_DIR
                    && !self.skipped.iter().any(|s| str_is_under_dir(&t.canon, s))
            })
            .map(|t| (t.dev, t.canon.clone()))
            .collect();
        pairs.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| with_slash(&a.1).cmp(&with_slash(&b.1)))
        });
        pairs.dedup_by(|b, a| b.0 == a.0 && with_slash(&b.1).starts_with(&with_slash(&a.1)));
        let mut roots: Vec<String> = pairs.into_iter().map(|(_, p)| p).collect();
        roots.sort();
        roots.dedup();
        roots
    }

    /// Walks only the unserved target slice `&self.targets[from_idx..]` when `targets[..from_idx]`
    /// already succeeded via `zenfindd`, avoiding re-walking already-emitted targets.
    fn walk_direct_from(
        &mut self,
        from_idx: usize,
        judge: &mut impl FnMut(&str, bool) -> Result<Verdict, &'static str>,
    ) -> Result<RawStream<'static>, &'static str> {
        let end_idx = self.direct_walked_from.unwrap_or(self.targets.len());
        let unserved = self.targets.get(from_idx..end_idx).unwrap_or(&[]);
        if !unserved.is_empty() {
            if !Self::can_direct_walk_slice(unserved) {
                return Err("direct_walk_umbrella");
            }
            let served = &self.targets[..from_idx];
            let keep_for_served = |p: &str| {
                served
                    .iter()
                    .any(|t| t.root_kind == TYPE_DIR && str_is_under_dir(p, &t.canon))
                    && !unserved
                        .iter()
                        .any(|t| t.root_kind == TYPE_DIR && str_is_under_dir(p, &t.canon))
            };
            self.walked
                .retain(|(p, _)| std::str::from_utf8(p).is_ok_and(keep_for_served));
            self.skipped.retain(|s| keep_for_served(s));
            let roots = self.dirs_to_vouch_for_walk(unserved);
            if !roots.is_empty() {
                let denied = self
                    .walk_many(&roots, unserved, Instant::now() + WALK_BUDGET)
                    .map_err(|e| match e {
                        "busy_unwatched_folder" => "direct_walk_budget",
                        "walk_cap" => "direct_walk_cap",
                        other => other,
                    })?;
                for raw_dir in denied {
                    let canon = std::str::from_utf8(&raw_dir).map_err(|_| "unreadable_folder")?;
                    let _ = judge(canon, true)?;
                }
                self.skipped.extend(roots);
                sort_dedup_dirs(&mut self.skipped);
            }
        }
        self.direct_walked_from = Some(
            self.direct_walked_from
                .map_or(from_idx, |prev| prev.min(from_idx)),
        );
        self.vouched = true;
        Ok(empty_raw_stream())
    }

    fn ask_vouched(
        &mut self,
        target_idx: usize,
        target: &Target,
        q: &str,
        target_dirs: Vec<String>,
        judge: &mut impl FnMut(&str, bool) -> Result<Verdict, &'static str>,
    ) -> Result<RawStream<'static>, &'static str> {
        if self
            .direct_walked_from
            .is_some_and(|from| target_idx >= from)
        {
            return Ok(empty_raw_stream());
        }
        let dir_targets = self
            .targets
            .iter()
            .filter(|t| t.root_kind == TYPE_DIR)
            .count();
        if self.max_depth == Some(1)
            && dir_targets == 1
            && Self::can_direct_walk_slice(self.targets)
        {
            return self.walk_direct_from(target_idx, judge);
        }
        let mut dirs = Vec::new();
        if !self.vouched {
            match self.ask(
                target.excluded,
                q,
                self.dirs_to_vouch(),
                target_dirs.clone(),
            ) {
                Ok(resp) => {
                    self.vouched = true;
                    return Ok(resp);
                }
                Err(Refusal::Reason(
                    "unwatched_or_offline"
                    | "excluded_root"
                    | "unwatched_verify_budget"
                    | "unwatched_too_many",
                )) => {
                    return self.walk_direct_from(target_idx, judge);
                }
                Err(Refusal::Reason(r)) => return Err(r),
                Err(Refusal::Unvouched(folders)) => self.settle(&folders, judge)?,
            }
            self.vouched = true;
            // Reading those folders took time, so everything else has to be vouched for again.
            dirs = self.dirs_to_vouch();
        }
        match self.ask(target.excluded, q, dirs, target_dirs) {
            Ok(resp) => Ok(resp),
            Err(Refusal::Reason(
                "unwatched_or_offline"
                | "excluded_root"
                | "unwatched_verify_budget"
                | "unwatched_too_many",
            ))
            | Err(Refusal::Unvouched(_)) => self.walk_direct_from(target_idx, judge),
            Err(Refusal::Reason(r)) => Err(r),
        }
    }

    /// The targets whose listing comes from the index, so not excluded ones or those already read from disk.
    fn dirs_to_vouch(&self) -> Vec<String> {
        self.targets
            .iter()
            .filter(|t| {
                t.root_kind == TYPE_DIR
                    && !t.excluded
                    && !self.skipped.iter().any(|s| str_is_under_dir(&t.canon, s))
            })
            .map(|t| t.canon.clone())
            .collect()
    }

    fn settle(
        &mut self,
        folders: &str,
        judge: &mut impl FnMut(&str, bool) -> Result<Verdict, &'static str>,
    ) -> Result<(), &'static str> {
        let mut to_walk: Vec<String> = Vec::new();
        // Repeated or nested targets name a folder once each, but `judge` already covers every target.
        let mut seen = HashSet::new();
        for named in folders
            .split('\0')
            .filter(|n| !n.is_empty() && seen.insert(*n))
        {
            let canon = named.get(1..).unwrap_or("");
            match judge(canon, named.starts_with('!'))? {
                Verdict::Filtered => self.unlisted.push(canon.to_string()),
                Verdict::Skipped(p) => self.skipped.push(p),
                Verdict::Walk(p) => to_walk.push(p),
            }
        }
        sort_dedup_dirs(&mut self.skipped);
        sort_dedup_dirs(&mut to_walk);
        for s in &self.skipped {
            if !to_walk.iter().any(|w| str_is_under_dir(s, w))
                && fs::symlink_metadata(s).is_ok_and(|m| m.is_dir())
                && (self.walk_keep)(base_name(s.as_bytes()), TYPE_DIR)
                && self
                    .walk_keep_canon
                    .is_none_or(|kc| kc(s.as_bytes(), base_name(s.as_bytes()), TYPE_DIR))
            {
                self.walked.push((s.as_bytes().to_vec(), TYPE_DIR));
            }
        }
        if !to_walk.is_empty() {
            self.settled_walk = true;
            let denied = self.walk_many(&to_walk, self.targets, Instant::now() + WALK_BUDGET)?;
            for raw_dir in denied {
                let canon = std::str::from_utf8(&raw_dir).map_err(|_| "unreadable_folder")?;
                let _ = judge(canon, true)?;
            }
            self.skipped.extend(to_walk);
            sort_dedup_dirs(&mut self.skipped);
        } else if self.walked.len() > 1 {
            self.walked
                .sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
            self.walked.dedup();
        }
        Ok(())
    }

    fn ask(
        &self,
        target_excluded: bool,
        q: &str,
        dirs: Vec<String>,
        target_dirs: Vec<String>,
    ) -> Result<RawStream<'static>, Refusal> {
        if target_excluded {
            return Err(Refusal::Reason("excluded_root"));
        }
        let guard = WatchedGuard {
            dirs,
            filtered: self.filtered.clone(),
            // Settled folders are exempt, or the daemon would refuse over them again.
            pruned: [&self.pruned[..], &self.skipped, &self.unlisted].concat(),
            target_dirs,
            skip_dirs: [&self.skipped[..], &self.pruned].concat(),
            dir_trailing_slash: true,
            max_depth: self.max_depth,
            collapse_ignored: self.collapse_ignored,
            require_whole_fs: None,
        };
        let budget = if has_umbrella(self.targets) {
            DAEMON_ASK_BUDGET_UMBRELLA
        } else {
            DAEMON_ASK_BUDGET
        };
        let rem = self
            .deadline
            .saturating_duration_since(Instant::now())
            .min(budget);
        let resp = query_live_shim_paths_with_timeout(
            q,
            QueryModes::default(),
            &shim_search_opts(usize::MAX / 2),
            guard,
            rem,
        )
        .map_err(|e| {
            let msg = e.to_string();
            if let Some(folders) = msg.strip_prefix(UNVOUCHED_PREFIX) {
                Refusal::Unvouched(folders.to_string())
            } else if msg.contains("excluded_root") {
                Refusal::Reason("excluded_root")
            } else if msg.contains("unwatched_verify_budget") || msg.contains("verify_budget") {
                Refusal::Reason("unwatched_verify_budget")
            } else if msg.contains("unwatched_too_many") || msg.contains("too_many_unvouched") {
                Refusal::Reason("unwatched_too_many")
            } else {
                Refusal::Reason("unwatched_or_offline")
            }
        })?;
        if let Some(budget) = self.stat_cap_budget() {
            let skipped_root =
                u64::from(self.min_depth == Some(1) && (self.type_mask & TYPE_DIR) != 0);
            if resp.total_matches.saturating_sub(skipped_root) > budget {
                return Err(Refusal::Reason("stat_cap"));
            }
        }
        Ok(resp)
    }
}

pub(super) fn shim_search_opts(limit: usize) -> SearchOptions {
    SearchOptions {
        sort: SortBy::PathAsc,
        limit,
        offset: 0,
        include_hidden: true,
        skip_ignored: false,
    }
}

enum Refusal {
    Unvouched(String),
    Reason(&'static str),
}

pub(super) fn below<'a>(target: &Target, canon: &'a str) -> Option<&'a str> {
    if target.root_kind != TYPE_DIR || target.canon.is_empty() {
        return None;
    }
    canon
        .strip_prefix(target.canon.trim_end_matches('/'))?
        .strip_prefix('/')
        .filter(|r| !r.is_empty())
}

/// Whether some target is another one or lies inside it.
pub(super) fn has_overlap(targets: &[Target]) -> bool {
    let within = |a: &Target, b: &Target| {
        a.root_kind == TYPE_DIR && b.root_kind == TYPE_DIR && str_is_under_dir(&a.canon, &b.canon)
    };
    (1..targets.len()).any(|i| {
        targets[..i]
            .iter()
            .any(|u| within(&targets[i], u) || within(u, &targets[i]))
    })
}

pub(super) fn has_umbrella(targets: &[Target]) -> bool {
    targets
        .iter()
        .any(|t| t.root_kind == TYPE_DIR && is_umbrella_canon_root(Path::new(&t.canon)))
}

pub(super) fn is_closed(path: &str) -> bool {
    fs::read_dir(path).is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied)
}

pub(super) fn effective_stat_cap() -> usize {
    static CAP: OnceLock<usize> = OnceLock::new();
    *CAP.get_or_init(|| {
        env::var("ZENFIND_SHIM_STAT_CAP")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&n| (1..=STAT_CAP).contains(&n))
            .unwrap_or(STAT_CAP)
    })
}

pub(super) fn charge_stat(stat_calls: &Cell<usize>) -> Result<(), &'static str> {
    let cur = stat_calls.get();
    if cur >= effective_stat_cap() {
        return Err("stat_cap");
    }
    stat_calls.set(cur + 1);
    Ok(())
}

pub(super) fn is_broken_or_loop_link_err(e: &io::Error) -> bool {
    if e.kind() == io::ErrorKind::NotFound {
        return true;
    }
    #[cfg(unix)]
    if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
        return true;
    }
    false
}

/// Cached `st_dev` checks for `find -xdev` / `-mount` and `fd --one-file-system` / `--mount` / `--xdev`.
pub(super) struct DevTracker<'a> {
    stat_calls: &'a Cell<usize>,
    dir_devs: RefCell<HashMap<Vec<u8>, Option<u64>>>,
    last_parent: RefCell<(usize, Vec<u8>, bool)>,
}

impl<'a> DevTracker<'a> {
    pub(super) fn new(stat_calls: &'a Cell<usize>) -> Self {
        Self {
            stat_calls,
            dir_devs: RefCell::new(HashMap::new()),
            last_parent: RefCell::new((usize::MAX, Vec::new(), false)),
        }
    }

    fn dir_dev(&self, dir: &[u8]) -> Result<Option<u64>, &'static str> {
        if let Some(&dev) = self.dir_devs.borrow().get(dir) {
            return Ok(dev);
        }
        charge_stat(self.stat_calls)?;
        let dev = match fs::symlink_metadata(Path::new(OsStr::from_bytes(dir))) {
            Ok(m) => m.file_type().is_dir().then(|| m.dev()),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                None
            }
            Err(_) => return Err("lstat_error"),
        };
        self.dir_devs.borrow_mut().insert(dir.to_vec(), dev);
        Ok(dev)
    }

    /// Whether `rel` and every folder strictly between it and `t` lies on `t.dev`.
    pub(super) fn on_target_dev(&self, t: &Target, rel: &[u8]) -> Result<bool, &'static str> {
        let mut full = Vec::with_capacity(t.canon.len() + 1 + rel.len());
        t.write_canon(rel, &mut full);
        let base = full.len() - rel.len();
        for end in memchr::memchr_iter(b'/', rel).chain([rel.len()]) {
            if self.dir_dev(&full[..base + end])? != Some(t.dev) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn parent_on_dev(&self, t: &Target, parent: &[u8]) -> Result<bool, Stop> {
        let id = std::ptr::from_ref(t).addr();
        {
            let lp = self.last_parent.borrow();
            if lp.0 == id && lp.1 == parent {
                return Ok(lp.2);
            }
        }
        let ok = self.on_target_dev(t, parent).map_err(Stop::Source)?;
        *self.last_parent.borrow_mut() = (id, parent.to_vec(), ok);
        Ok(ok)
    }
}

#[cfg(unix)]
pub(super) fn lookup_uid_by_name_or_num(spec: &str) -> Option<u32> {
    if spec.is_empty() || spec.contains('\0') {
        return None;
    }
    if let Ok(cstr) = std::ffi::CString::new(spec) {
        let mut buf = vec![0u8; 1024];
        while buf.len() <= 65_536 {
            let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
            let mut res: *mut libc::passwd = std::ptr::null_mut();
            let rc = unsafe {
                libc::getpwnam_r(
                    cstr.as_ptr(),
                    &mut pwd,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    &mut res,
                )
            };
            if rc == 0 && !res.is_null() {
                #[allow(clippy::unnecessary_cast)]
                return Some(pwd.pw_uid as u32);
            }
            if rc != libc::ERANGE {
                break;
            }
            buf.resize(buf.len() * 2, 0);
        }
    }
    is_digits(spec).then(|| spec.parse::<u32>().ok()).flatten()
}

#[cfg(not(unix))]
pub(super) fn lookup_uid_by_name_or_num(_spec: &str) -> Option<u32> {
    None
}

#[cfg(unix)]
pub(super) fn lookup_gid_by_name_or_num(spec: &str) -> Option<u32> {
    if spec.is_empty() || spec.contains('\0') {
        return None;
    }
    if let Ok(cstr) = std::ffi::CString::new(spec) {
        let mut buf = vec![0u8; 1024];
        while buf.len() <= 65_536 {
            let mut grp: libc::group = unsafe { std::mem::zeroed() };
            let mut res: *mut libc::group = std::ptr::null_mut();
            let rc = unsafe {
                libc::getgrnam_r(
                    cstr.as_ptr(),
                    &mut grp,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    &mut res,
                )
            };
            if rc == 0 && !res.is_null() {
                #[allow(clippy::unnecessary_cast)]
                return Some(grp.gr_gid as u32);
            }
            if rc != libc::ERANGE {
                break;
            }
            buf.resize(buf.len() * 2, 0);
        }
    }
    is_digits(spec).then(|| spec.parse::<u32>().ok()).flatten()
}

#[cfg(not(unix))]
pub(super) fn lookup_gid_by_name_or_num(_spec: &str) -> Option<u32> {
    None
}

#[cfg(unix)]
pub(super) fn passwd_home_dir() -> Option<PathBuf> {
    let uid = unsafe { libc::geteuid() };
    let mut buf = vec![0u8; 1024];
    while buf.len() <= 65_536 {
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut res: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr().cast(), buf.len(), &mut res)
        };
        if rc == 0 {
            if res.is_null() || pwd.pw_dir.is_null() {
                return None;
            }
            let bytes = unsafe { std::ffi::CStr::from_ptr(pwd.pw_dir) }.to_bytes();
            return (!bytes.is_empty()).then(|| PathBuf::from(OsStr::from_bytes(bytes)));
        }
        if rc != libc::ERANGE {
            break;
        }
        buf.resize(buf.len() * 2, 0);
    }
    None
}

#[cfg(not(unix))]
pub(super) fn passwd_home_dir() -> Option<PathBuf> {
    None
}

#[cfg(unix)]
pub(super) fn uid_has_passwd_entry(uid: u32) -> bool {
    let mut buf = vec![0u8; 1024];
    while buf.len() <= 65_536 {
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut res: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr().cast(), buf.len(), &mut res)
        };
        if rc == 0 {
            return !res.is_null();
        }
        if rc != libc::ERANGE {
            break;
        }
        buf.resize(buf.len() * 2, 0);
    }
    false
}

#[cfg(not(unix))]
pub(super) fn uid_has_passwd_entry(_uid: u32) -> bool {
    true
}

#[cfg(unix)]
pub(super) fn gid_has_group_entry(gid: u32) -> bool {
    let mut buf = vec![0u8; 1024];
    while buf.len() <= 65_536 {
        let mut grp: libc::group = unsafe { std::mem::zeroed() };
        let mut res: *mut libc::group = std::ptr::null_mut();
        let rc = unsafe {
            libc::getgrgid_r(gid, &mut grp, buf.as_mut_ptr().cast(), buf.len(), &mut res)
        };
        if rc == 0 {
            return !res.is_null();
        }
        if rc != libc::ERANGE {
            break;
        }
        buf.resize(buf.len() * 2, 0);
    }
    false
}

#[cfg(not(unix))]
pub(super) fn gid_has_group_entry(_gid: u32) -> bool {
    true
}

#[cfg(unix)]
pub(super) fn may_access_bytes(path: &[u8], mode: i32) -> bool {
    if path.contains(&0) {
        return false;
    }
    #[cfg(target_os = "android")]
    const ACCESS_FLAGS: libc::c_int = 0;
    #[cfg(not(target_os = "android"))]
    const ACCESS_FLAGS: libc::c_int = libc::AT_EACCESS;
    let mut stack = [0u8; 512];
    let heap;
    let ptr = if path.len() < stack.len() {
        stack[..path.len()].copy_from_slice(path);
        stack[path.len()] = 0;
        stack.as_ptr().cast::<libc::c_char>()
    } else {
        heap = [path, b"\0"].concat();
        heap.as_ptr().cast::<libc::c_char>()
    };
    unsafe { libc::faccessat(libc::AT_FDCWD, ptr, mode, ACCESS_FLAGS) == 0 }
}

#[cfg(not(unix))]
pub(super) fn may_access_bytes(path: &[u8], _mode: i32) -> bool {
    Path::new(OsStr::from_bytes(path)).exists()
}

#[cfg(unix)]
pub(super) fn ensure_tz_init() {
    static TZ_INIT: OnceLock<()> = OnceLock::new();
    TZ_INIT.get_or_init(|| unsafe {
        libc::tzset();
    });
}

/// The moment a local clock shows `expected` (a `tm`'s year, month, day, hour, minute, second), unless
/// it skips that time or shows it twice.
#[cfg(unix)]
pub(super) fn local_epoch(expected: (i32, i32, i32, i32, i32, i32)) -> Option<i64> {
    ensure_tz_init();
    let try_mk = |isdst: i32| -> Option<i64> {
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        tm.tm_year = expected.0;
        tm.tm_mon = expected.1;
        tm.tm_mday = expected.2;
        tm.tm_hour = expected.3;
        tm.tm_min = expected.4;
        tm.tm_sec = expected.5;
        tm.tm_isdst = isdst;
        // 32-bit on some systems.
        #[allow(clippy::unnecessary_cast)]
        let t = unsafe { libc::mktime(&mut tm) } as i64;
        (t != -1
            && (
                tm.tm_year, tm.tm_mon, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec,
            ) == expected)
            .then_some(t)
    };
    let t_auto = try_mk(-1)?;
    if let (Some(t0), Some(t1)) = (try_mk(0), try_mk(1))
        && t0 != t1
    {
        return None;
    }
    Some(t_auto)
}

#[cfg(not(unix))]
pub(super) fn local_epoch(_expected: (i32, i32, i32, i32, i32, i32)) -> Option<i64> {
    None
}

/// Subtracts `months` local calendar months (clamping day-of-month to target month length, matching `jiff`)
/// followed by `days` local calendar days from `start_ns`, returning `None` on DST gap/fold when `!preserve_isdst`.
#[cfg(unix)]
pub(super) fn subtract_local_months_days_ns(
    start_ns: i128,
    months: u64,
    days: u64,
    preserve_isdst: bool,
) -> Option<i128> {
    if months == 0 && days == 0 {
        return Some(start_ns);
    }
    if months > 12_000 || days > 365_000 {
        return None;
    }
    ensure_tz_init();
    let start_sec = start_ns.div_euclid(1_000_000_000) as i64;
    let subsec_ns = start_ns.rem_euclid(1_000_000_000);
    #[allow(deprecated)]
    let raw = start_sec as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&raw, &mut tm) }.is_null() {
        return None;
    }
    let mut y = i64::from(tm.tm_year) + 1900;
    let mut m = i64::from(tm.tm_mon) + 1;
    let mut d = i64::from(tm.tm_mday);
    if months > 0 {
        let ym = (y * 12 + (m - 1)).checked_sub(months as i64)?;
        y = ym.div_euclid(12);
        m = ym.rem_euclid(12) + 1;
        let leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
        let max_d = match m {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            _ => 28,
        };
        d = d.min(max_d);
    }
    let cur_days = days_from_civil(y, m, d);
    let (y2, m2, d2) = civil_from_days(cur_days.checked_sub(days as i64)?);
    let y2_tm = i32::try_from(y2 - 1900).ok()?;
    let m2_tm = (m2 - 1) as i32;
    let d2_tm = d2 as i32;
    let ep = if preserve_isdst {
        tm.tm_year = y2_tm;
        tm.tm_mon = m2_tm;
        tm.tm_mday = d2_tm;
        tm.tm_wday = -1;
        #[allow(deprecated)]
        let t = unsafe { libc::mktime(&mut tm) };
        if tm.tm_wday < 0 {
            return None;
        }
        #[allow(clippy::unnecessary_cast)]
        let secs = t as i64;
        secs
    } else {
        local_epoch((y2_tm, m2_tm, d2_tm, tm.tm_hour, tm.tm_min, tm.tm_sec))?
    };
    Some((ep as i128) * 1_000_000_000 + subsec_ns)
}

#[cfg(not(unix))]
pub(super) fn subtract_local_months_days_ns(
    _start_ns: i128,
    _months: u64,
    _days: u64,
    _preserve_isdst: bool,
) -> Option<i128> {
    None
}

/// Offsets `start_ns` by signed `month_delta` and `day_delta` using POSIX `mktime` unclamped
/// normalization (matching gnulib `parse-datetime` in GNU `find -newermt`, e.g. `2026-03-31 - 1 month`
/// -> `2026-03-03` and `2024-02-29 - 1 year` -> `2023-03-01`).
#[cfg(unix)]
pub(super) fn offset_gnu_calendar_ns(
    start_ns: i128,
    month_delta: i64,
    day_delta: i64,
) -> Option<i128> {
    if month_delta == 0 && day_delta == 0 {
        return Some(start_ns);
    }
    if month_delta.abs() > 12_000 || day_delta.abs() > 365_000 {
        return None;
    }
    ensure_tz_init();
    let start_sec = start_ns.div_euclid(1_000_000_000) as i64;
    let subsec_ns = start_ns.rem_euclid(1_000_000_000);
    #[allow(deprecated)]
    let raw = start_sec as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&raw, &mut tm) }.is_null() {
        return None;
    }
    let y = i64::from(tm.tm_year) + 1900;
    let m = i64::from(tm.tm_mon) + 1;
    let d = i64::from(tm.tm_mday);
    let ym = (y * 12 + (m - 1)).checked_add(month_delta)?;
    let y_t = ym.div_euclid(12);
    let m_t = ym.rem_euclid(12) + 1;
    let target_days = days_from_civil(y_t, m_t, 1)
        .checked_add(d - 1)?
        .checked_add(day_delta)?;
    let (y2, m2, d2) = civil_from_days(target_days);
    tm.tm_year = i32::try_from(y2 - 1900).ok()?;
    tm.tm_mon = (m2 - 1) as i32;
    tm.tm_mday = d2 as i32;
    // Keep `tm.tm_isdst` from `localtime_r(&raw)` to match GNU gnulib `parse-datetime` across DST shifts.
    tm.tm_wday = -1;
    #[allow(deprecated)]
    let t = unsafe { libc::mktime(&mut tm) };
    if tm.tm_wday < 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    let secs = t as i64;
    Some(i128::from(secs) * 1_000_000_000 + subsec_ns)
}

#[cfg(not(unix))]
pub(super) fn offset_gnu_calendar_ns(
    _start_ns: i128,
    _month_delta: i64,
    _day_delta: i64,
) -> Option<i128> {
    None
}

/// Local `00:00:00.000000000` at the start of tomorrow (`find -daystart`), or `None` if a DST gap skips midnight.
#[cfg(unix)]
pub(super) fn next_local_midnight_ns(start_ns: i128) -> Option<i128> {
    ensure_tz_init();
    let start_sec = start_ns.div_euclid(1_000_000_000) as i64;
    #[allow(deprecated)]
    let raw = start_sec as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&raw, &mut tm) }.is_null() {
        return None;
    }
    let cur_days = days_from_civil(
        i64::from(tm.tm_year) + 1900,
        i64::from(tm.tm_mon) + 1,
        i64::from(tm.tm_mday),
    );
    let (y2, m2, d2) = civil_from_days(cur_days.checked_add(1)?);
    let y2_tm = i32::try_from(y2 - 1900).ok()?;
    let ep = local_epoch((y2_tm, (m2 - 1) as i32, d2 as i32, 0, 0, 0))?;
    Some(i128::from(ep) * 1_000_000_000)
}

#[cfg(not(unix))]
pub(super) fn next_local_midnight_ns(_start_ns: i128) -> Option<i128> {
    None
}

pub(super) fn parse_frac_ns(frac: &str) -> Option<i128> {
    if frac.is_empty() || frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut ns = 0i128;
    for k in 0..9 {
        ns = ns * 10 + frac.as_bytes().get(k).map_or(0, |&b| (b - b'0') as i128);
    }
    Some(ns)
}

/// Parses `YYYY-MM-DD` or `YYYY-MM-DD[T ]HH:MM[:SS][.frac][Z|+HH:MM|-HH:MM|+HHMM|-HHMM]` into epoch ns.
pub(super) fn parse_iso_datetime_ns(spec: &str) -> Option<i128> {
    let num = |s: &str, at: usize, len: usize| -> Option<u32> {
        s.get(at..at + len).filter(|d| is_digits(d))?.parse().ok()
    };
    let b = spec.as_bytes();
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let year = num(spec, 0, 4)? as i32;
    let (month, day) = (num(spec, 5, 2)?, num(spec, 8, 2)?);
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return None,
    };
    if !(1..=max_day).contains(&day) {
        return None;
    }

    let tail = &spec[10..];
    let (hour, min, sec, nsec, tz_offset) = if tail.is_empty() {
        (0u32, 0u32, 0u32, 0i128, None)
    } else {
        if !matches!(tail.as_bytes()[0], b'T' | b' ') {
            return None;
        }
        let rest = &tail[1..];
        let (rest, tz_offset) = if let Some(s) = rest.strip_suffix(['Z', 'z']) {
            (s, Some(0i64))
        } else if let Some(idx) = rest.find(['+', '-']) {
            if idx == 0 || rest.as_bytes()[idx - 1].is_ascii_whitespace() {
                return None;
            }
            let tz = &rest[idx..];
            let sign = if tz.as_bytes()[0] == b'+' {
                1i64
            } else {
                -1i64
            };
            let off = &tz[1..];
            let (th, tm) = match off.len() {
                5 if off.as_bytes()[2] == b':' => (num(off, 0, 2)?, num(off, 3, 2)?),
                4 => (num(off, 0, 2)?, num(off, 2, 2)?),
                _ => return None,
            };
            if th > 23 || tm > 59 {
                return None;
            }
            (
                &rest[..idx],
                Some(sign * (i64::from(th) * 3_600 + i64::from(tm) * 60)),
            )
        } else {
            (rest, None)
        };
        let (hms, nsec) = match rest.split_once('.') {
            Some((h, f)) => (h, parse_frac_ns(f)?),
            None => (rest, 0i128),
        };
        let hb = hms.as_bytes();
        let (hh, mm, ss) = match hb.len() {
            5 if hb[2] == b':' => (num(hms, 0, 2)?, num(hms, 3, 2)?, 0),
            8 if hb[2] == b':' && hb[5] == b':' => {
                (num(hms, 0, 2)?, num(hms, 3, 2)?, num(hms, 6, 2)?)
            }
            _ => return None,
        };
        if hh > 23 || mm > 59 || ss > 59 {
            return None;
        }
        (hh, mm, ss, nsec, tz_offset)
    };

    if let Some(off) = tz_offset {
        let days = days_from_civil(year as i64, month as i64, day as i64);
        let epoch = days * 86_400 + (hour as i64) * 3_600 + (min as i64) * 60 + (sec as i64) - off;
        return Some((epoch as i128) * 1_000_000_000 + nsec);
    }

    let epoch = local_epoch((
        year - 1900,
        month as i32 - 1,
        day as i32,
        hour as i32,
        min as i32,
        sec as i32,
    ))?;
    Some((epoch as i128) * 1_000_000_000 + nsec)
}
