//! Symlink-safe VFS operations, bounded subtree listing, background ignored-walk workers,
//! and burst-write coalescers (`EditedFiles`, `WriteRest`).

#[cfg(target_os = "linux")]
use std::collections::VecDeque;
#[cfg(target_os = "linux")]
use std::ffi::CString;
#[allow(unused_imports)]
use std::io;
#[cfg(target_os = "linux")]
use std::os::unix::io::FromRawFd;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::sync::Arc;
use std::sync::Mutex;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "linux")]
use std::thread;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use rustc_hash::FxHashMap;

use crate::index::{LiveIndex, MmapIndex};
use crate::paths::{MetadataExt, OsStrExt};
#[cfg(target_os = "linux")]
use crate::scanner::is_excluded_path;

#[cfg(target_os = "linux")]
use super::linux_backend::{
    FAN_ATTRIB, FAN_CLOSE_WRITE, FAN_CREATE, FAN_DELETE, FAN_MODIFY, FAN_MOVED_FROM, FAN_MOVED_TO,
    FAN_ONDIR,
};
#[cfg(target_os = "linux")]
use super::{
    IGNORED_SUBTREE_MAX_DIRS, IGNORED_SUBTREE_MAX_FILES, IgnoredSubtreeBudget, WalkDir, WatchState,
    is_watch_skipped_dir_name,
};

/// True when `path_bytes` is the root of a read-only filesystem or read-only Btrfs subvolume (`EROFS`),
/// where kernel VFS mutations cannot occur until remounted read-write.
#[inline]
#[cfg(target_os = "linux")]
pub(super) fn is_readonly_subvol_bytes(path_bytes: &[u8]) -> bool {
    with_cstr_path(
        Path::new(std::ffi::OsStr::from_bytes(path_bytes)),
        |cpath| unsafe {
            libc::access(cpath, libc::W_OK) != 0 && *libc::__errno_location() == libc::EROFS
        },
    )
    .unwrap_or(false)
}

pub(super) fn prestatted(m: &std::fs::Metadata) -> crate::index::PreStattedMeta {
    crate::index::PreStattedMeta {
        is_dir: m.is_dir(),
        is_symlink: m.is_symlink(),
        size: if m.is_dir() { 0 } else { m.len() },
        mtime_sec: m.mtime(),
    }
}

pub(super) fn maybe_record_skipped_path(
    live_skipped: Option<&Mutex<Vec<String>>>,
    path: &Path,
    name_bytes: &[u8],
) {
    if crate::scanner::is_skipped_entry_name(name_bytes)
        && !crate::scanner::is_zenfind_temp_name(name_bytes)
        && let Some(mtx) = live_skipped
        && let Ok(mut guard) = mtx.lock()
    {
        let cp = path.to_string_lossy().into_owned();
        if guard.len() < 4_096 && !guard.iter().any(|p| p == &cp) {
            guard.push(cp);
        }
    }
}

#[repr(C)]
#[cfg(target_os = "linux")]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

#[cfg(target_os = "linux")]
const RESOLVE_NO_SYMLINKS: u64 = 0x04;

#[cfg(target_os = "linux")]
pub(super) struct FdGuard(pub(super) i32);
#[cfg(target_os = "linux")]
impl Drop for FdGuard {
    #[inline]
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe { libc::close(self.0) };
        }
    }
}

/// `openat2` refusing symlinks in every component (`O_PATH | O_NOFOLLOW` still opens a leaf symlink itself).
#[inline]
#[cfg(target_os = "linux")]
fn openat2_no_symlinks(cpath: *const libc::c_char, flags: libc::c_int) -> i32 {
    let how = OpenHow {
        flags: flags as u64,
        mode: 0,
        resolve: RESOLVE_NO_SYMLINKS,
    };
    unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            cpath,
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        ) as i32
    }
}

/// The answer of [`openat2_no_symlinks`] on kernels and sandboxes without that call: opens `cpath` one
/// component at a time, so a symlink anywhere on the way is refused. `errno` tells why it failed.
#[cfg(target_os = "linux")]
pub(super) fn open_walk_no_symlinks(cpath: *const libc::c_char, flags: libc::c_int) -> i32 {
    const STEP: libc::c_int = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let bytes = unsafe { std::ffi::CStr::from_ptr(cpath) }.to_bytes();
    let mut parts = bytes
        .split(|&b| b == b'/')
        .filter(|c| !c.is_empty() && *c != b".")
        .peekable();
    let start = if bytes.starts_with(b"/") { c"/" } else { c"." };
    let flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    if parts.peek().is_none() {
        return unsafe { libc::openat(libc::AT_FDCWD, start.as_ptr(), flags) };
    }
    let mut at = FdGuard(unsafe { libc::openat(libc::AT_FDCWD, start.as_ptr(), STEP) });
    let mut name = Vec::with_capacity(256);
    while at.0 >= 0
        && let Some(part) = parts.next()
    {
        name.clear();
        name.extend_from_slice(part);
        name.push(0);
        let leaf = parts.peek().is_none();
        let fd =
            unsafe { libc::openat(at.0, name.as_ptr().cast(), if leaf { flags } else { STEP }) };
        if leaf {
            let errno = unsafe { *libc::__errno_location() };
            drop(at);
            unsafe { *libc::__errno_location() = errno };
            return fd;
        }
        // Closing the previous folder cannot disturb `errno`: a close that works leaves it alone.
        at = FdGuard(fd);
    }
    -1
}

/// Open `cpath` refusing symlinks in every component, on any kernel.
#[cfg(target_os = "linux")]
pub(super) fn open_no_symlinks(cpath: *const libc::c_char, flags: libc::c_int) -> i32 {
    /// `openat2` is missing (before Linux 5.6) or a sandbox forbids it (older Docker answers `EPERM`).
    static NO_OPENAT2: AtomicBool = AtomicBool::new(false);
    if !NO_OPENAT2.load(Ordering::Relaxed) {
        let fd = openat2_no_symlinks(cpath, flags);
        if fd >= 0 {
            return fd;
        }
        match io::Error::last_os_error().raw_os_error() {
            Some(libc::ENOSYS) => NO_OPENAT2.store(true, Ordering::Relaxed),
            Some(libc::EPERM) => {
                let fd = open_walk_no_symlinks(cpath, flags);
                if fd >= 0 {
                    NO_OPENAT2.store(true, Ordering::Relaxed);
                }
                return fd;
            }
            _ => return fd,
        }
    }
    open_walk_no_symlinks(cpath, flags)
}

#[inline]
#[cfg(target_os = "linux")]
fn open_cstr_dir_nofollow(cpath: *const libc::c_char, flags: libc::c_int) -> i32 {
    open_no_symlinks(
        cpath,
        flags | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    )
}

/// Run `f` on `path` as a C string, on the stack for ordinary lengths; `None` if it cannot be one.
#[inline]
#[cfg(target_os = "linux")]
pub(super) fn with_cstr_path<R>(
    path: &Path,
    f: impl FnOnce(*const libc::c_char) -> R,
) -> Option<R> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || memchr::memchr(0, bytes).is_some() {
        return None;
    }
    if bytes.len() < 4096 {
        // Avoid zeroing 4 KiB per path (saves ~9 GB of stack memset across 2.2M inotify watches).
        let mut stack_buf: [std::mem::MaybeUninit<u8>; 4096] =
            [const { std::mem::MaybeUninit::uninit() }; 4096];
        let dst = stack_buf.as_mut_ptr().cast::<u8>();
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
            *dst.add(bytes.len()) = 0;
        }
        Some(f(dst.cast()))
    } else {
        let cpath = CString::new(bytes).ok()?;
        Some(f(cpath.as_ptr()))
    }
}

/// Open `path` as a real directory refusing symlinks in both the leaf and any ancestor component.
#[cfg(target_os = "linux")]
pub(super) fn open_dir_nofollow(path: &Path, flags: libc::c_int) -> Option<i32> {
    with_cstr_path(path, |c| open_cstr_dir_nofollow(c, flags)).filter(|&fd| fd >= 0)
}

/// [`safe_lstat_nofollow`] for a path in one of the indexed `roots`.
#[cfg(target_os = "linux")]
pub(crate) fn lstat_in_roots(p: &Path, _: &[crate::format::RootMeta]) -> Option<std::fs::Metadata> {
    safe_lstat_nofollow(p)
}
#[cfg(not(target_os = "linux"))]
pub(crate) use lstat_below_root as lstat_in_roots;

/// `lstat` that reads a path as gone once a folder between it and its root was swapped for a symlink
/// or junction. What leads to the root itself may be one: `/tmp` on macOS, a mapped drive on Windows.
#[cfg(any(test, not(target_os = "linux")))]
pub(crate) fn lstat_below_root(
    p: &Path,
    roots: &[crate::format::RootMeta],
) -> Option<std::fs::Metadata> {
    let p = crate::paths::index_path(p);
    let bytes = p.as_os_str().as_bytes();
    let root_len = roots
        .iter()
        .map(|r| r.path.as_bytes())
        .filter(|r| crate::paths::bytes_is_under_root(bytes, r))
        .map(<[u8]>::len)
        .max()
        .unwrap_or(0);
    let real = |dir: &Path| std::fs::symlink_metadata(dir).is_ok_and(|m| !m.is_symlink());
    let meta = std::fs::symlink_metadata(&p).ok()?;
    p.ancestors()
        .skip(1)
        .take_while(|dir| dir.as_os_str().len() > root_len)
        .all(real)
        .then_some(meta)
}

/// Tells whether a name directly inside `dir` is gone from disk. Only "no such file" counts. `None` if
/// `dir` is not a real folder.
#[cfg(not(target_os = "linux"))]
pub(crate) fn gone_child_probe<'a>(
    dir: &'a Path,
    roots: &[crate::format::RootMeta],
) -> Option<impl FnMut(&[u8]) -> bool + use<'a>> {
    lstat_in_roots(dir, roots).filter(|m| m.is_dir())?;
    Some(|name: &[u8]| {
        std::fs::symlink_metadata(dir.join(std::ffi::OsStr::from_bytes(name)))
            .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
    })
}

/// `lstat` that also refuses symlinks in every ancestor, so a path whose parent folder was swapped for
/// a symlink reads as gone instead of describing whatever the symlink points at.
#[cfg(target_os = "linux")]
pub(crate) fn safe_lstat_nofollow(p: &Path) -> Option<std::fs::Metadata> {
    const FLAGS: libc::c_int = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let opened = with_cstr_path(p, |c| {
        let fd = open_no_symlinks(c, FLAGS);
        if fd >= 0 {
            Ok(fd)
        } else {
            Err(io::Error::last_os_error().raw_os_error())
        }
    })?;
    match opened {
        Ok(fd) => unsafe { std::fs::File::from_raw_fd(fd) }.metadata().ok(),
        // Running out of descriptors says nothing about `p`.
        Err(Some(libc::EMFILE | libc::ENFILE)) => std::fs::symlink_metadata(p).ok(),
        Err(_) => None,
    }
}

/// Tells whether a name directly inside `dir` is gone from disk. Only "no such file" counts, and it is
/// looked up in the real folder, never through a symlink. `None` if `dir` cannot be opened as one.
#[cfg(target_os = "linux")]
pub(crate) fn gone_child_probe<'a>(
    dir: &'a Path,
    _: &[crate::format::RootMeta],
) -> Option<impl FnMut(&[u8]) -> bool + use<'a>> {
    let fd = open_dir_nofollow(dir, libc::O_PATH);
    if fd.is_none() && !out_of_fds() {
        return None;
    }
    let guard = fd.map(FdGuard);
    let mut cstr_buf = Vec::with_capacity(256);
    Some(move |name: &[u8]| match &guard {
        Some(g) => child_is_gone(g.0, name, &mut cstr_buf),
        // Out of descriptors: the plain path lookup needs none.
        None => std::fs::symlink_metadata(dir.join(std::ffi::OsStr::from_bytes(name)))
            .is_err_and(|e| e.kind() == io::ErrorKind::NotFound),
    })
}

#[cfg(target_os = "linux")]
fn child_is_gone(dir_fd: i32, name: &[u8], cstr_buf: &mut Vec<u8>) -> bool {
    cstr_buf.clear();
    cstr_buf.extend_from_slice(name);
    cstr_buf.push(0);
    let mut st: crate::UnixStat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        crate::unix_fstatat(
            dir_fd,
            cstr_buf.as_ptr().cast(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    rc != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT)
}

/// Whether `p`, which can be statted, is really listed under that exact name. On a drive that ignores
/// case, `foo` still resolves after `mv foo Foo`.
#[cfg(target_os = "linux")]
fn name_is_exact(p: &Path) -> bool {
    let (Some(dir), Some(name)) = (p.parent(), p.file_name().map(OsStrExt::as_bytes)) else {
        return true;
    };
    let Some(fd) = open_dir_nofollow(dir, libc::O_RDONLY).map(FdGuard) else {
        return true;
    };
    let mut cstr_buf = Vec::with_capacity(256);
    let mut flipped = name.to_vec();
    for b in &mut flipped {
        if b.is_ascii_alphabetic() {
            *b ^= 0x20;
        }
    }
    // Case matters here (nearly every drive), so there is nothing to confuse the name with.
    if flipped != name && child_is_gone(fd.0, &flipped, &mut cstr_buf) {
        return true;
    }
    let mut listed = false;
    let mut dent_buf = [0u8; 8192];
    let read = crate::scanner::read_dirents64(fd.0, &mut dent_buf, |n, _, _| listed |= n == name);
    listed || read.is_err()
}

/// A path whose last event is a delete may still be there: `renameat2(RENAME_EXCHANGE)` reports
/// `from a, to b, from b, to a`, and the `to b` is then dated before the `from b`. Follows each such
/// delete with an upsert, so the old entry goes (with everything below it) and the current one comes
/// in. Folders are handed to `on_dir`, as what is inside them is new too.
#[cfg(target_os = "linux")]
pub(super) fn revive_surviving_deletes(
    batch: &mut Vec<(PathBuf, bool, Option<u32>)>,
    mut on_dir: impl FnMut(&Path),
) {
    if batch.iter().all(|e| e.1) {
        return;
    }
    let survivors: Vec<usize> = {
        let mut last: FxHashMap<&Path, usize> =
            FxHashMap::with_capacity_and_hasher(batch.len(), Default::default());
        for (i, (p, ..)) in batch.iter().enumerate() {
            last.insert(p, i);
        }
        let mut found: Vec<usize> = last.into_values().filter(|&i| !batch[i].1).collect();
        found.retain(|&i| {
            let p = &batch[i].0;
            let Some(meta) = safe_lstat_nofollow(p).filter(|_| name_is_exact(p)) else {
                return false;
            };
            if meta.is_dir() {
                on_dir(p);
            }
            true
        });
        found.sort_unstable();
        found
    };
    for i in survivors.into_iter().rev() {
        let (p, _, pid) = &batch[i];
        let upsert = (p.clone(), true, *pid);
        batch.insert(i + 1, upsert);
    }
}

/// The indexed root at `dir`, if it sits inside another indexed root (a drive mounted under `/`).
#[allow(dead_code)]
pub(super) fn nested_root_at<'a>(
    base: &'a MmapIndex,
    dir: &Path,
) -> Option<&'a crate::format::RootMeta> {
    let root = base.roots.iter().find(|r| Path::new(&r.path) == dir)?;
    base.roots
        .iter()
        .any(|o| crate::paths::str_is_strictly_under(&root.path, &o.path))
        .then_some(root)
}

#[inline]
#[cfg(target_os = "linux")]
fn stat_dir_nofollow(path: &Path) -> Option<(u64, u64)> {
    let fd = open_dir_nofollow(path, libc::O_PATH)?;
    let _guard = FdGuard(fd);
    let mut st: crate::UnixStat = unsafe { std::mem::zeroed() };
    let ok = unsafe { crate::unix_fstat(fd, &mut st) == 0 }
        && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
    ok.then_some((st.st_dev, crate::stat_ino(&st)))
}

/// Format `"/proc/self/fd/<fd>/.\0"` into `buf` with zero heap allocation.
#[inline]
#[cfg(target_os = "linux")]
pub(super) fn format_proc_fd_dot(buf: &mut [u8; 32], fd: i32) -> *const libc::c_char {
    const PREFIX: &[u8] = b"/proc/self/fd/";
    buf[..PREFIX.len()].copy_from_slice(PREFIX);
    let mut pos = PREFIX.len();
    let mut n = fd as u32;
    let mut digits = [0u8; 10];
    let mut dlen = 0usize;
    loop {
        digits[dlen] = b'0' + (n % 10) as u8;
        dlen += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for i in (0..dlen).rev() {
        buf[pos] = digits[i];
        pos += 1;
    }
    buf[pos..pos + 3].copy_from_slice(b"/.\0");
    buf.as_ptr().cast()
}

/// Read non-symlink child subdirectories of `dir` without following symlinks.
#[cfg(target_os = "linux")]
pub(super) fn read_real_subdirs_nofollow(
    dir: &Path,
    mut on_subdir: impl FnMut(PathBuf, &[u8]) -> bool,
) -> bool {
    let Some(dir_fd) = open_dir_nofollow(dir, libc::O_RDONLY) else {
        return false;
    };
    let _guard = FdGuard(dir_fd);
    let mut dent_buf = [0u8; 8192];
    let mut cstr_buf = Vec::with_capacity(256);
    let mut keep_going = true;
    let _ = crate::scanner::read_dirents64(dir_fd, &mut dent_buf, |name_bytes, d_type, _ino| {
        if !keep_going {
            return;
        }
        let Ok(resolved) =
            crate::scanner::resolve_dirent_type(dir_fd, name_bytes, d_type, &mut cstr_buf)
        else {
            return;
        };
        if resolved == libc::DT_DIR {
            let ep = dir.join(std::ffi::OsStr::from_bytes(name_bytes));
            keep_going = on_subdir(ep, name_bytes);
        }
    });
    keep_going
}

/// [`vanished_children_by`], checking again through `dir_fd`, which the listing was read from.
#[cfg(target_os = "linux")]
fn vanished_children(
    dir: &Path,
    dir_fd: i32,
    listed: &[(PathBuf, crate::index::PreStattedMeta)],
    live: &LiveIndex,
) -> Vec<(PathBuf, bool)> {
    let mut cstr_buf = Vec::with_capacity(256);
    // Only "no such file" counts: a folder that lost its `x` bit still lists, but refuses every stat.
    vanished_children_by(dir, listed, live, |name| {
        child_is_gone(dir_fd, name, &mut cstr_buf)
    })
}

/// Children the index still holds directly inside `dir` that are gone from disk, as delete events.
/// `listed` is the listing just read; names missing from it are checked again with `is_gone`.
/// A folder with nothing indexed below it yet (nearly every new one) returns without allocating.
pub(super) fn vanished_children_by(
    dir: &Path,
    listed: &[(PathBuf, crate::index::PreStattedMeta)],
    live: &LiveIndex,
    mut is_gone: impl FnMut(&[u8]) -> bool,
) -> Vec<(PathBuf, bool)> {
    let (base, delta) = live.snapshot_state();
    let dir_str = dir.to_string_lossy();
    let base_kids = base
        .resolve_dir_id_bytes(dir.as_os_str().as_bytes())
        .filter(|&id| !delta.is_subtree_deleted(id))
        .map(|id| id + 1..base.subtree_end_of(id).min(base.entry_count() as u32))
        .filter(|kids| !kids.is_empty());
    let has_live_kids = delta.live_in_subtree(&dir_str).next().is_some();
    if base_kids.is_none() && !has_live_kids {
        return Vec::new();
    }

    let listed_names: rustc_hash::FxHashSet<&[u8]> = listed
        .iter()
        .filter_map(|(p, _)| p.file_name().map(|n| n.as_bytes()))
        .collect();
    let mut is_gone = |name: &[u8]| !listed_names.contains(name) && is_gone(name);

    let mut gone: Vec<(PathBuf, bool)> = Vec::new();
    if has_live_kids {
        for le in delta.live_children(&dir_str) {
            // An unplugged drive takes its mount folder along, yet its indexed files must stay.
            if is_gone(le.name().as_bytes())
                && !base.roots.iter().any(|r| r.path == le.full_path.as_ref())
            {
                gone.push((PathBuf::from(le.full_path.as_ref()), false));
            }
        }
    }
    if let Some(kids) = base_kids {
        let mut child = kids.start;
        while child < kids.end {
            let name = base.name_bytes(child);
            if !delta.is_base_deleted(child) && is_gone(name) {
                gone.push((dir.join(std::ffi::OsStr::from_bytes(name)), false));
            }
            child = base.subtree_end_of(child).max(child + 1);
        }
    }
    gone
}

/// Shared symlink-safe directory listing & batch upsert helper used by both
/// `upsert_children_collecting_ignored` and `drain_ignored_queue`:
/// 1. Opens `dir` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` (+ `RESOLVE_NO_SYMLINKS`).
/// 2. Captures `(open_dev, open_ino)` via `fstat(dir_fd)`.
/// 3. Reads entries via `getdents64` and stats children relative to `dir_fd` via `fstatat(..., AT_SYMLINK_NOFOLLOW)`.
/// 4. Drops indexed children that are no longer there, applies the pre-statted batch to `live`, and
///    immediately verifies `dir` still resolves to `(open_dev, open_ino)`.
///
/// Returns `true` iff `dir` remained the exact same real directory after upsert.
#[cfg(target_os = "linux")]
pub(super) fn upsert_children_collecting_ignored(
    dir: &Path,
    live: &LiveIndex,
    st: &WatchState,
    walk_ignored: bool,
    ignored_out: Option<&mut Vec<PathBuf>>,
    on_subdir: impl FnMut(PathBuf),
) -> bool {
    upsert_children_with_budget(dir, live, st, walk_ignored, None, ignored_out, on_subdir)
}

#[cfg(target_os = "linux")]
fn upsert_children_with_budget(
    dir: &Path,
    live: &LiveIndex,
    st: &WatchState,
    walk_ignored: bool,
    ign_budget: Option<&IgnoredSubtreeBudget>,
    mut ignored_out: Option<&mut Vec<PathBuf>>,
    mut on_subdir: impl FnMut(PathBuf),
) -> bool {
    let Some(dir_fd) = open_dir_nofollow(dir, libc::O_RDONLY) else {
        return false;
    };
    let fd_guard = FdGuard(dir_fd);
    let mut open_st: crate::UnixStat = unsafe { std::mem::zeroed() };
    if unsafe { crate::unix_fstat(dir_fd, &mut open_st) } != 0
        || (open_st.st_mode & libc::S_IFMT) != libc::S_IFDIR
    {
        return false;
    }
    let (open_dev, open_ino) = (open_st.st_dev, crate::stat_ino(&open_st));
    live.note_listed(dir);

    let mut dent_buf = [0u8; 8192];
    let mut cstr_buf = Vec::with_capacity(256);
    let mut batch: Vec<(PathBuf, crate::index::PreStattedMeta)> = Vec::new();
    let mut found_ignored: Vec<PathBuf> = Vec::new();
    let mut found_subdirs: Vec<PathBuf> = Vec::new();
    let mut budget_truncated = false;

    let read_res =
        crate::scanner::read_dirents64(dir_fd, &mut dent_buf, |name_bytes, _d_type, _d_ino| {
            if budget_truncated {
                return;
            }
            let ep = dir.join(std::ffi::OsStr::from_bytes(name_bytes));
            if is_excluded_path(&ep.to_string_lossy()) {
                maybe_record_skipped_path(Some(&st.live_skipped_paths), &ep, name_bytes);
                return;
            }
            cstr_buf.clear();
            cstr_buf.extend_from_slice(name_bytes);
            cstr_buf.push(0);
            let mut child_st: crate::UnixStat = unsafe { std::mem::zeroed() };
            if unsafe {
                crate::unix_fstatat(
                    dir_fd,
                    cstr_buf.as_ptr().cast(),
                    &mut child_st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                return;
            }
            let ftype = child_st.st_mode & libc::S_IFMT;
            let is_real_dir = ftype == libc::S_IFDIR;
            if let Some(b) = ign_budget {
                if !is_real_dir && !b.try_claim_file() {
                    budget_truncated = true;
                    return;
                }
                if is_real_dir && batch.len() >= IGNORED_SUBTREE_MAX_FILES {
                    budget_truncated = true;
                    return;
                }
            }
            let is_symlink = ftype == libc::S_IFLNK;
            batch.push((
                ep.clone(),
                crate::index::PreStattedMeta {
                    is_dir: is_real_dir,
                    is_symlink,
                    size: if is_real_dir {
                        0
                    } else {
                        child_st.st_size.max(0) as u64
                    },
                    mtime_sec: crate::stat_mtime(&child_st),
                },
            ));
            if is_real_dir {
                if !walk_ignored
                    && (is_watch_skipped_dir_name(name_bytes)
                        || st.is_user_watch_skipped(ep.as_os_str().as_bytes()))
                {
                    found_ignored.push(ep);
                } else if ign_budget.is_none() || found_subdirs.len() < IGNORED_SUBTREE_MAX_DIRS {
                    found_subdirs.push(ep);
                }
            }
        });
    if read_res.is_err() {
        return false;
    }
    // The folder of an unplugged drive is empty, yet the drive's indexed files must stay.
    let unplugged_dev = batch
        .is_empty()
        .then(|| nested_root_at(&live.snapshot_base(), dir).map(|r| r.dev_id))
        .flatten();
    let gone = if budget_truncated {
        Vec::new()
    } else {
        match unplugged_dev {
            None => vanished_children(dir, dir_fd, &batch, live),
            Some(dev_id) => {
                // Same device as when it was scanned: it may just have been emptied, so have a rescan tell.
                if dev_id == open_dev && !vanished_children(dir, dir_fd, &batch, live).is_empty() {
                    st.mark_dirty_subtree(dir);
                }
                Vec::new()
            }
        }
    };
    drop(fd_guard);

    live.apply_event_batch(&gone);
    if !batch.is_empty() {
        live.apply_prestatted_upserts(&batch);
    }

    // Verify `dir` was not deleted, replaced by a file/symlink, or swapped with another folder mid-walk.
    let nofollow_id = safe_lstat_nofollow(dir)
        .filter(|m| m.is_dir())
        .map(|m| (m.dev(), m.ino()));
    match nofollow_id {
        Some((cur_dev, cur_ino)) if (cur_dev, cur_ino) == (open_dev, open_ino) => {
            if let Some(ref mut ig) = ignored_out {
                ig.extend(found_ignored);
            }
            for sub in found_subdirs {
                on_subdir(sub);
            }
            true
        }
        Some(_) => {
            // Replaced by a different directory mid-walk: wipe stale children and schedule catch-up!
            live.remove_path(dir);
            live.upsert_path(dir);
            st.mark_dirty_subtree(dir);
            st.request_reconcile();
            false
        }
        None => {
            // Deleted or replaced by a file/symlink (or ancestor swapped to symlink) mid-walk!
            live.remove_path(dir);
            if stat_dir_nofollow(dir).is_some() {
                // A new folder took the name since the check above, and `remove_path` may have wiped it.
                live.upsert_path(dir);
                st.mark_dirty_subtree(dir);
                st.request_reconcile();
            } else if safe_lstat_nofollow(dir).is_some_and(|m| !m.is_dir())
                && dir.parent().is_some_and(|p| stat_dir_nofollow(p).is_some())
                && !is_excluded_path(&dir.to_string_lossy())
            {
                live.upsert_path(dir);
            }
            false
        }
    }
}

/// Bounded symlink-safe recursive upsert for moved-in / newly created directories. `on_dir` runs
/// before each walked folder is listed. Returns any remaining unwalked folders if `budget` is hit.
#[cfg(target_os = "linux")]
pub(super) fn upsert_subtree_bounded_opts(
    root_dir: PathBuf,
    live: &LiveIndex,
    st: &WatchState,
    walk_ignored: bool,
    budget: usize,
    mut ignored_out: Option<&mut Vec<PathBuf>>,
    mut on_dir: impl FnMut(&Path),
) -> VecDeque<PathBuf> {
    let mut subq = VecDeque::from([root_dir]);
    for _ in 0..budget {
        let Some(d) = subq.pop_front() else {
            return subq;
        };
        on_dir(&d);
        let listed_ok = upsert_children_collecting_ignored(
            &d,
            live,
            st,
            walk_ignored,
            ignored_out.as_deref_mut(),
            |sub| subq.push_back(sub),
        );
        // Not when we lack permission: a rescan would be refused too, and until it ran every search
        // around `d` would lose the index. A later `chmod` reports itself to the parent's watch.
        if !listed_ok
            && (stat_dir_nofollow(&d).is_some() || out_of_fds())
            && crate::paths::is_access_ok(&d, libc::R_OK)
        {
            // Still there but not listed: nothing else would ever come back to it.
            st.mark_dirty_subtree(&d);
            st.request_reconcile();
        }
    }
    subq
}

/// Whether the call that just failed ran out of file descriptors, which says nothing about its path.
#[cfg(target_os = "linux")]
pub(super) fn out_of_fds() -> bool {
    matches!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE)
    )
}

#[inline]
#[cfg(target_os = "linux")]
pub(super) fn has_ignored_name(dir: &Path) -> bool {
    dir.file_name()
        .is_some_and(|n| is_watch_skipped_dir_name(n.as_bytes()))
}

#[inline]
#[cfg(target_os = "linux")]
pub(super) fn has_watch_skipped_component(path: &Path) -> bool {
    path.components()
        .any(|c| is_watch_skipped_dir_name(c.as_os_str().as_bytes()))
}

#[cfg(target_os = "linux")]
pub(super) fn drain_ignored_queue(
    subq: &mut VecDeque<WalkDir>,
    live: &LiveIndex,
    st: &WatchState,
    steps: usize,
    check_stop: bool,
) {
    for _ in 0..steps {
        if check_stop && st.stop.load(Ordering::Relaxed) {
            break;
        }
        let Some((d, watch_root, ign_budget)) = subq.pop_front() else {
            break;
        };
        if let Some(ref b) = ign_budget
            && (st.pause_ignored_walks.load(Ordering::Relaxed)
                || !b.can_descend()
                || !b.try_claim_dir())
        {
            continue;
        }
        let listed_sec = watch_root.is_some().then(crate::now_unix_sec).unwrap_or(0);
        let listed_ok =
            upsert_children_with_budget(&d, live, st, true, ign_budget.as_deref(), None, |sub| {
                if let Some(ref b) = ign_budget {
                    if b.can_descend() {
                        subq.push_back((sub, None, Some(Arc::clone(b))));
                    }
                    return;
                }
                if has_ignored_name(&sub) {
                    if !st.pause_ignored_walks.load(Ordering::Relaxed) {
                        subq.push_back((
                            sub,
                            None,
                            Some(Arc::new(IgnoredSubtreeBudget::default())),
                        ));
                    }
                } else {
                    subq.push_back((sub, watch_root.clone(), None));
                }
            });
        let Some(root) = watch_root else {
            continue;
        };
        if listed_ok {
            st.queue_watch_at(&d, listed_sec, &root);
        } else if stat_dir_nofollow(&d).is_some() || out_of_fds() {
            // Unlike the inline walk, the parent's watch is only queued (not yet armed), so a
            // closed folder (`chmod 000`) could reopen before the parent watch is active; flag it.
            st.mark_dirty_subtree(&d);
            st.request_reconcile();
        }
    }
}

#[cfg(target_os = "linux")]
fn spawn_ign_walk_thread(live: &Arc<LiveIndex>, st: &Arc<WatchState>, my_token: u64) -> bool {
    let spawn_once = || {
        let (live_bg, st_bg) = (Arc::clone(live), Arc::clone(st));
        thread::Builder::new()
            .name("zenfind-ign-walk".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                crate::lower_background_thread_priority();
                struct WorkerGuard {
                    st: Arc<WatchState>,
                    token: u64,
                }
                impl Drop for WorkerGuard {
                    fn drop(&mut self) {
                        if let Ok(mut g) = self.st.ignored_walk.lock()
                            && g.active_token == self.token
                        {
                            g.active_token = 0;
                        }
                    }
                }
                let _guard = WorkerGuard {
                    st: Arc::clone(&st_bg),
                    token: my_token,
                };
                let mut work_q: VecDeque<WalkDir> = VecDeque::new();
                loop {
                    if st_bg.stop.load(Ordering::Relaxed) {
                        if let Ok(mut g) = st_bg.ignored_walk.lock() {
                            g.queue.clear();
                            if g.active_token == my_token {
                                g.active_token = 0;
                            }
                        }
                        return;
                    }
                    if work_q.is_empty() {
                        let Ok(mut g) = st_bg.ignored_walk.lock() else {
                            return;
                        };
                        if g.queue.is_empty() {
                            if g.active_token == my_token {
                                g.active_token = 0;
                            }
                            return;
                        }
                        std::mem::swap(&mut work_q, &mut g.queue);
                    }
                    drain_ignored_queue(&mut work_q, &live_bg, &st_bg, 256, true);
                }
            })
            .is_ok()
    };
    if spawn_once() {
        return true;
    }
    thread::sleep(Duration::from_millis(2));
    if spawn_once() {
        return true;
    }
    if let Ok(mut guard) = st.ignored_walk.lock()
        && guard.active_token == my_token
    {
        guard.active_token = 0;
    }
    st.wake();
    false
}

/// Restart `zenfind-ign-walk` if pending items remain queued after a transient thread-spawn failure.
#[cfg(target_os = "linux")]
pub(super) fn maybe_kick_background_walk(live: &Arc<LiveIndex>, st: &Arc<WatchState>) -> bool {
    if st.stop.load(Ordering::Relaxed) {
        return false;
    }
    let my_token = {
        let Ok(mut guard) = st.ignored_walk.lock() else {
            return false;
        };
        if guard.queue.is_empty() || guard.active_token != 0 {
            return false;
        }
        guard.next_token = guard.next_token.wrapping_add(1).max(1);
        guard.active_token = guard.next_token;
        guard.active_token
    };
    spawn_ign_walk_thread(live, st, my_token)
}

/// Enqueue remaining directories onto the lossless background `zenfind-ign-walk` queue so oversized
/// `MOVED_TO` / newly created subtrees (>2,048 folders) and large ignored trees finish indexing in
/// milliseconds without dropping entries. Returns `true` iff queued with an active walker thread.
#[cfg(target_os = "linux")]
fn enqueue_background_walk_items(
    live: &Arc<LiveIndex>,
    st: &Arc<WatchState>,
    items: VecDeque<WalkDir>,
) -> bool {
    if items.is_empty() {
        return true;
    }
    if st.stop.load(Ordering::Relaxed) {
        return false;
    }
    let my_token = {
        let Ok(mut guard) = st.ignored_walk.lock() else {
            return false;
        };
        guard.queue.extend(items);
        if st.stop.load(Ordering::Relaxed) {
            guard.queue.clear();
            return false;
        }
        if guard.active_token != 0 {
            return true;
        }
        guard.next_token = guard.next_token.wrapping_add(1).max(1);
        guard.active_token = guard.next_token;
        guard.active_token
    };
    spawn_ign_walk_thread(live, st, my_token)
}

#[cfg(target_os = "linux")]
pub(super) fn enqueue_background_walk(
    live: &Arc<LiveIndex>,
    st: &Arc<WatchState>,
    subq: VecDeque<PathBuf>,
    watch_root: Option<Arc<Path>>,
) -> bool {
    let items: VecDeque<WalkDir> = subq
        .into_iter()
        .map(|d| {
            let ign = (watch_root.is_none() && has_ignored_name(&d))
                .then(|| Arc::new(IgnoredSubtreeBudget::default()));
            (d, watch_root.clone(), ign)
        })
        .collect();
    enqueue_background_walk_items(live, st, items)
}

/// Index newly created ignored directories (`target`, `node_modules`, `CMakeFiles`, `.venv`) without
/// consuming `inotify` watches and WITHOUT raising `needs_reconcile`, capping each ignored subtree
/// to `64` folders and `512` files so active compiler build storms never burn CPU/RAM.
#[cfg(target_os = "linux")]
pub(super) fn index_new_ignored_subtrees(
    live: &Arc<LiveIndex>,
    st: &Arc<WatchState>,
    mut roots: Vec<PathBuf>,
) {
    if roots.is_empty() || st.pause_ignored_walks.load(Ordering::Relaxed) {
        return;
    }
    if roots.len() > 1 {
        roots.sort_unstable();
        roots.dedup();
    }
    let mut subq: VecDeque<WalkDir> = roots
        .into_iter()
        .map(|d| (d, None, Some(Arc::new(IgnoredSubtreeBudget::default()))))
        .collect();
    drain_ignored_queue(&mut subq, live, st, 16, false);
    let _ = enqueue_background_walk_items(live, st, subq);
}

/// Check if an on-disk directory subtree has at most `limit` directories without mutating `live`.
#[cfg(target_os = "linux")]
pub(super) fn subtree_fits_budget(root_dir: &Path, st: &WatchState, limit: usize) -> bool {
    let mut subq = VecDeque::from([root_dir.to_path_buf()]);
    let mut seen = 0usize;
    while let Some(d) = subq.pop_front() {
        seen += 1;
        if seen > limit {
            return false;
        }
        let mut hit_ignored = false;
        read_real_subdirs_nofollow(&d, |ep, name_bytes| {
            if is_watch_skipped_dir_name(name_bytes)
                || st.is_user_watch_skipped(ep.as_os_str().as_bytes())
            {
                hit_ignored = true;
                return false;
            }
            if !is_excluded_path(&ep.to_string_lossy()) {
                subq.push_back(ep);
            }
            true
        });
        if hit_ignored {
            return false;
        }
    }
    true
}

#[derive(Clone, Copy)]
#[cfg(target_os = "linux")]
pub(super) struct WatchMaskClass {
    pub(super) is_dir: bool,
    pub(super) has_del: bool,
    pub(super) has_up: bool,
    pub(super) created_or_moved_in: bool,
    pub(super) mutates_parent_mtime: bool,
    /// Written to or truncated, and nothing else: its size may have changed.
    pub(super) edited_only: bool,
}

/// Shared VFS event-mask classifier used by both `fanotify` and `inotify` loops.
#[inline]
#[cfg(target_os = "linux")]
pub(super) fn classify_watch_mask(mask: u64) -> WatchMaskClass {
    const EV_MODIFY: u64 = libc::IN_MODIFY as u64;
    const EV_ATTRIB: u64 = libc::IN_ATTRIB as u64;
    const EV_CLOSE_WRITE: u64 = libc::IN_CLOSE_WRITE as u64;
    const EV_MOVED_FROM: u64 = libc::IN_MOVED_FROM as u64;
    const EV_MOVED_TO: u64 = libc::IN_MOVED_TO as u64;
    const EV_CREATE: u64 = libc::IN_CREATE as u64;
    const EV_DELETE: u64 = libc::IN_DELETE as u64;
    const EV_ISDIR: u64 = libc::IN_ISDIR as u64;

    const _: () = assert!(
        EV_MODIFY == FAN_MODIFY
            && EV_ATTRIB == FAN_ATTRIB
            && EV_CLOSE_WRITE == FAN_CLOSE_WRITE
            && EV_MOVED_FROM == FAN_MOVED_FROM
            && EV_MOVED_TO == FAN_MOVED_TO
            && EV_CREATE == FAN_CREATE
            && EV_DELETE == FAN_DELETE
            && EV_ISDIR == FAN_ONDIR
    );

    let is_dir = (mask & EV_ISDIR) != 0;
    let has_del = (mask & (EV_DELETE | EV_MOVED_FROM)) != 0;
    let created_or_moved_in = (mask & (EV_CREATE | EV_MOVED_TO)) != 0;
    let has_up = created_or_moved_in || (mask & (EV_CLOSE_WRITE | EV_ATTRIB)) != 0;
    let mutates_parent_mtime = has_del || created_or_moved_in;
    WatchMaskClass {
        is_dir,
        has_del,
        has_up,
        created_or_moved_in,
        mutates_parent_mtime,
        edited_only: (mask & EV_MODIFY) != 0 && !is_dir && !has_del && !has_up,
    }
}

/// Files being written to right now, whose sizes are looked up a few times a second at most, however
/// often they are written to. Everything else about a file is applied at once and never waits here.
#[derive(Default)]
#[cfg(target_os = "linux")]
pub(super) struct EditedFiles {
    pub(super) waiting: rustc_hash::FxHashSet<PathBuf>,
    /// The `inotify` watch and name of files in `waiting`, to pass over the next thousand writes to them.
    pub(super) known: FxHashMap<i32, rustc_hash::FxHashSet<Box<[u8]>>>,
    looked: Option<Instant>,
}

#[cfg(target_os = "linux")]
impl EditedFiles {
    /// Shortest time between two rounds of lookups.
    const GAP: Duration = Duration::from_millis(250);
    /// This many waiting files are looked up without waiting any longer.
    const MAX_WAITING: usize = 4_096;

    #[inline]
    pub(super) fn is_known(&self, wd: i32, name: &[u8]) -> bool {
        self.known
            .get(&wd)
            .is_some_and(|names| names.contains(name))
    }

    /// `path` just had an event that is applied at once.
    pub(super) fn forget(&mut self, path: &Path) {
        if self.waiting.remove(path) {
            self.known.clear();
        }
    }

    /// How long to sleep for the next event: no longer than until the waiting files are due.
    pub(super) fn sleep_ms(&self, otherwise: i32) -> i32 {
        if self.waiting.is_empty() {
            return otherwise;
        }
        let left = self
            .looked
            .map_or(Duration::ZERO, |t| Self::GAP.saturating_sub(t.elapsed()));
        let left = left.as_micros().div_ceil(1_000) as i32;
        if otherwise < 0 {
            left
        } else {
            left.min(otherwise)
        }
    }

    /// Bring the sizes of the waiting files up to date if they are due, or in any case if `now`. Never
    /// drops a file from the index: that is for the event telling that it went.
    pub(super) fn apply(&mut self, live: &LiveIndex, now: bool) {
        if self.waiting.is_empty()
            || !(now || self.waiting.len() >= Self::MAX_WAITING || self.sleep_ms(-1) == 0)
        {
            return;
        }
        self.known.clear();
        let found: Vec<_> = self
            .waiting
            .drain()
            .filter_map(|p| {
                let m = safe_lstat_nofollow(&p).filter(|m| !m.is_dir())?;
                Some((p, prestatted(&m)))
            })
            .collect();
        live.apply_prestatted_upserts(&found);
        self.looked = Some(Instant::now());
    }
}

/// Rests between two reads of an event queue while nothing but writes to open files comes in, which is
/// once per write. The kernel folds repeated writes to one file into the last event of its queue, so left
/// alone, a log written thousands of times a second costs a few reads.
#[cfg(target_os = "linux")]
pub(super) struct WriteRest {
    queue_fd: i32,
    wake_fd: i32,
    /// Reports only what is added to the queue, not that something is in it. A write that is folded into
    /// the last event adds nothing.
    added: i32,
    last: Option<Instant>,
}

#[cfg(target_os = "linux")]
impl WriteRest {
    const LONGEST: Duration = Duration::from_millis(200);
    /// The queue holds 16,384 events by default. Never sleep through more than about this many.
    const EVENTS_PER_REST: u128 = 2_048;

    pub(super) fn new(queue_fd: i32, wake_fd: i32) -> Self {
        let added = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        for (fd, events) in [
            (queue_fd, libc::EPOLLIN | libc::EPOLLET),
            (wake_fd, libc::EPOLLIN),
        ] {
            let mut ev = libc::epoll_event {
                events: events as u32,
                u64: fd as u64,
            };
            unsafe { libc::epoll_ctl(added, libc::EPOLL_CTL_ADD, fd, &mut ev) };
        }
        Self {
            queue_fd,
            wake_fd,
            added,
            last: None,
        }
    }

    /// Call after a read of `events` events of which the last took `event_bytes`, all of them writes.
    /// [`WatchState::wake`] ends the rest at once, and is left for whoever polls next to see.
    pub(super) fn rest(&mut self, events: usize, event_bytes: usize) {
        let now = Instant::now();
        let since = self.last.replace(now).map(|t| now - t);
        // A write now and then is no reason to be late for what comes after it.
        let Some(since) = since.filter(|&d| d < Self::LONGEST * 2 && self.wake_fd >= 0) else {
            return;
        };
        if events > 1 {
            // Several files at once, whose writes do not fold: sleep only as long as the queue has room.
            let ms = since.as_micros() * Self::EVENTS_PER_REST / events as u128 / 1_000;
            let mut wake = libc::pollfd {
                fd: self.wake_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            unsafe { libc::poll(&mut wake, 1, ms.clamp(1, 10) as i32) };
            return;
        }
        while let Some(left) = Self::LONGEST.checked_sub(now.elapsed()) {
            let mut ev = libc::epoll_event { events: 0, u64: 0 };
            let got =
                unsafe { libc::epoll_wait(self.added, &mut ev, 1, left.as_millis() as i32 + 1) };
            if got <= 0 || ev.u64 == self.wake_fd as u64 {
                return;
            }
            // The next write to that file is waiting. Anything more may be of any kind.
            let mut queued: libc::c_int = 0;
            if unsafe { libc::ioctl(self.queue_fd, libc::FIONREAD, &mut queued) } != 0
                || queued as usize != event_bytes
            {
                return;
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for WriteRest {
    fn drop(&mut self) {
        if self.added >= 0 {
            unsafe { libc::close(self.added) };
        }
    }
}
