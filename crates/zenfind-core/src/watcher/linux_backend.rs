//! Linux Tier 1 whole-drive `fanotify` backend and Tier 2 user-mode `inotify` backend.

use std::collections::VecDeque;
use std::ffi::CString;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use rustc_hash::FxHashMap;

use crate::index::{LiveIndex, MmapIndex};
use crate::paths::{MetadataExt, OsStrExt};
use crate::scanner::is_excluded_path;

use super::fs_ops::{
    EditedFiles, WriteRest, classify_watch_mask, enqueue_background_walk, format_proc_fd_dot,
    has_ignored_name, has_watch_skipped_component, index_new_ignored_subtrees,
    is_readonly_subvol_bytes, maybe_kick_background_walk, maybe_record_skipped_path,
    nested_root_at, open_dir_nofollow, read_real_subdirs_nofollow, revive_surviving_deletes,
    safe_lstat_nofollow, subtree_fits_budget, upsert_children_collecting_ignored,
    upsert_subtree_bounded_opts,
};
use super::vouch::{bit, clear_bit, dir_rank, set_bit, subtree_dir_count};
use super::{
    QUEUED_WATCH_SLICE, SUBTREE_DIR_BUDGET, WatchState, WatchedSnapshot,
    bytes_matches_user_watch_skip, bytes_slash_depth, is_watch_skipped_dir_name,
};

// ---------- Tier 1: `fanotify` Whole-Filesystem Watcher ----------

const FAN_CLASS_NOTIF: libc::c_uint = 0x0000_0000;
const FAN_CLOEXEC: libc::c_uint = 0x0000_0001;
const FAN_NONBLOCK: libc::c_uint = 0x0000_0002;
const FAN_REPORT_FID: libc::c_uint = 0x0000_0200;
const FAN_REPORT_DIR_FID: libc::c_uint = 0x0000_0400;
const FAN_REPORT_NAME: libc::c_uint = 0x0000_0800;
const FAN_REPORT_DFID_NAME: libc::c_uint = FAN_REPORT_DIR_FID | FAN_REPORT_NAME;

const FAN_MARK_ADD: libc::c_uint = 0x0000_0001;
const FAN_MARK_FILESYSTEM: libc::c_uint = 0x0000_0100;

pub(super) const FAN_MODIFY: u64 = 0x0000_0002;
pub(super) const FAN_ATTRIB: u64 = 0x0000_0004;
pub(super) const FAN_CLOSE_WRITE: u64 = 0x0000_0008;
pub(super) const FAN_MOVED_FROM: u64 = 0x0000_0040;
pub(super) const FAN_MOVED_TO: u64 = 0x0000_0080;
pub(super) const FAN_CREATE: u64 = 0x0000_0100;
pub(super) const FAN_DELETE: u64 = 0x0000_0200;
const FAN_Q_OVERFLOW: u64 = 0x0000_4000;
pub(super) const FAN_ONDIR: u64 = 0x4000_0000;

const FAN_EVENT_INFO_TYPE_DFID_NAME: u8 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
struct FanotifyEventMetadata {
    event_len: u32,
    vers: u8,
    reserved: u8,
    metadata_len: u16,
    mask: u64,
    fd: i32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FanotifyEventInfoHeader {
    info_type: u8,
    pad: u8,
    len: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FileHandleHeader {
    handle_bytes: u32,
    handle_type: i32,
}

/// Returns the `fanotify` descriptor and how many of `roots` it actually covers.
pub(super) fn init_fanotify_for_mounts(roots: &[PathBuf]) -> io::Result<(i32, usize)> {
    let flags =
        FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK | FAN_REPORT_FID | FAN_REPORT_DFID_NAME;
    let fd = unsafe {
        libc::fanotify_init(
            flags,
            (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let mask = FAN_CREATE
        | FAN_DELETE
        | FAN_MOVED_FROM
        | FAN_MOVED_TO
        | FAN_ATTRIB
        | FAN_MODIFY
        | FAN_CLOSE_WRITE
        | FAN_ONDIR;

    let mut armed = 0usize;
    let mut failed = Vec::new();
    for root in roots {
        let Ok(cpath) = CString::new(root.as_os_str().as_bytes()) else {
            continue;
        };
        let rc = unsafe {
            libc::fanotify_mark(
                fd,
                FAN_MARK_ADD | FAN_MARK_FILESYSTEM,
                mask,
                libc::AT_FDCWD,
                cpath.as_ptr(),
            )
        };
        if rc == 0 {
            armed += 1;
        } else {
            failed.push((root, io::Error::last_os_error()));
        }
    }

    // Require 100% of indexed roots to support whole-filesystem `fanotify` marks!
    // On Fedora/openSUSE Btrfs subvolumes (`subvol=/root`, `subvol=/home`), the Linux kernel rejects
    // `FAN_MARK_FILESYSTEM` + `FAN_REPORT_DFID_NAME` with `EXDEV`: accepting partial `fanotify` on
    // secondary drives would leave `/home` completely unwatched and disable `find`/`fd` vouching!
    if armed == 0 || !failed.is_empty() {
        unsafe { libc::close(fd) };
        if armed > 0 {
            for (root, e) in &failed {
                eprintln!(
                    "[zenfindd] note: kernel fanotify unavailable on {} ({e}); using inotify for 100% live coverage",
                    root.display()
                );
            }
        }
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "not all roots support whole-drive fanotify marks",
        ));
    }

    // Drop `CAP_SYS_ADMIN` immediately after `fanotify_mark` when running unprivileged via file
    // capabilities; `open_by_handle_at` only needs `CAP_DAC_READ_SEARCH` (bit 2).
    if unsafe { libc::geteuid() != 0 && libc::getauxval(libc::AT_SECURE) != 0 } {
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
        let mut hdr = CapHeader {
            version: 0x2008_0522,
            pid: 0,
        };
        let keep_dac_read_search = 1u32 << 2;
        let mut data = [CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }; 2];
        unsafe {
            if libc::syscall(libc::SYS_capget, &mut hdr as *mut _, data.as_mut_ptr()) == 0 {
                data[0].effective &= keep_dac_read_search;
                data[0].permitted &= keep_dac_read_search;
                data[0].inheritable = 0;
                data[1] = CapData {
                    effective: 0,
                    permitted: 0,
                    inheritable: 0,
                };
                let _ = libc::syscall(libc::SYS_capset, &mut hdr as *mut _, data.as_ptr());
            }
        }
    }

    Ok((fd, armed))
}

fn is_under_any_root(path: &str, roots: &[String]) -> bool {
    roots
        .iter()
        .any(|r| crate::paths::str_is_under_dir(path, r))
}

pub(super) fn run_fanotify_loop(fan_fd: i32, live: Arc<LiveIndex>, st: &Arc<WatchState>) {
    // Open one directory fd + its `f_fsid` per root, then immediately drop `MmapIndex` so compaction can free it!
    let (mount_fds, root_prefixes): (Vec<(i32, [u8; 8])>, Vec<String>) = {
        let base = live.snapshot_base();
        let prefixes: Vec<String> = base
            .roots
            .iter()
            .map(|r| {
                if r.path == "/" {
                    "/".to_string()
                } else {
                    r.path.trim_end_matches('/').to_string()
                }
            })
            .collect();
        let fds = base
            .roots
            .iter()
            .filter_map(|r| {
                let c = CString::new(r.path.as_bytes()).ok()?;
                let fd = unsafe {
                    libc::open(
                        c.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    return None;
                }
                let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
                let fsid = if unsafe { libc::fstatfs(fd, &mut sfs) } == 0 {
                    unsafe { std::mem::transmute::<libc::fsid_t, [u8; 8]>(sfs.f_fsid) }
                } else {
                    [0u8; 8]
                };
                Some((fd, fsid))
            })
            .collect();
        (fds, prefixes)
    };

    let mut handle_cache: FxHashMap<Vec<u8>, PathBuf> = FxHashMap::default();
    let mut buf = vec![0u8; 64 * 1024];
    let mut batch: Vec<(PathBuf, bool, Option<u32>)> = Vec::new();
    let mut new_dirs: Vec<PathBuf> = Vec::new();
    let mut dirty_parents: rustc_hash::FxHashSet<PathBuf> = rustc_hash::FxHashSet::default();
    let mut edited = EditedFiles::default();
    let mut writes = WriteRest::new(fan_fd, st.wake_fd);
    let mut mark = QueueMark::default();
    // That is all `FIONREAD` counts per event.
    let counted = std::mem::size_of::<FanotifyEventMetadata>();
    let wait_ms = if st.wake_fd >= 0 { -1 } else { 250 };

    while !st.stop.load(Ordering::Relaxed) {
        if !st.poll_readable(fan_fd, edited.sleep_ms(wait_ms)) {
            edited.apply(&live, false);
            continue;
        }
        let ticket = st.sync_req.load(Ordering::Acquire);
        let waiter = ticket > *st.sync_done.lock().unwrap();
        if waiter {
            mark.place(ticket, fan_fd);
        }
        let read_res = loop {
            let rc =
                unsafe { libc::read(fan_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if rc > 0 {
                break Ok(Some(rc as usize));
            }
            if rc == 0 {
                break Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) if !st.stop.load(Ordering::Relaxed) => continue,
                Some(e) if e == libc::EAGAIN || e == libc::EWOULDBLOCK => break Ok(None),
                _ => break Err(err),
            }
        };
        let nread = match read_res {
            Ok(Some(n)) => n,
            Ok(None) => {
                // Queue empty: everything up to the ticket has been applied. Otherwise come back for it.
                edited.apply(&live, waiter);
                st.ack_sync(ticket);
                mark = QueueMark::default();
                continue;
            }
            Err(err) => {
                if !st.stop.load(Ordering::Relaxed) {
                    eprintln!(
                        "[zenfindd] warning: fanotify read failed ({err}) — scheduling rescan"
                    );
                    st.lose_track();
                }
                edited.apply(&live, waiter);
                st.sync_cv.notify_all();
                mark = QueueMark::default();
                continue;
            }
        };
        // With room left for one more event, this read emptied the queue.
        let drained = nread + MAX_EVENT_BYTES <= buf.len();
        if waiter && !drained {
            st.wake();
        }
        let (mut only_edits, mut events) = (true, 0usize);
        let mut off = 0usize;
        while off + std::mem::size_of::<FanotifyEventMetadata>() <= nread {
            let meta = unsafe {
                std::ptr::read_unaligned(buf.as_ptr().add(off) as *const FanotifyEventMetadata)
            };
            if meta.event_len == 0 || off + (meta.event_len as usize) > nread {
                break;
            }
            let ev_end = off + meta.event_len as usize;
            mark.pass(counted);
            if (meta.mask & FAN_Q_OVERFLOW) != 0 {
                eprintln!(
                    "[zenfindd] warning: fanotify event queue overflowed — scheduling rescan"
                );
                handle_cache.clear();
                st.lose_track();
                off = ev_end;
                continue;
            }
            let mut info_off = off + meta.metadata_len as usize;

            while info_off + 4 <= ev_end {
                let ihdr = unsafe {
                    std::ptr::read_unaligned(
                        buf.as_ptr().add(info_off) as *const FanotifyEventInfoHeader
                    )
                };
                if ihdr.len == 0 || info_off + (ihdr.len as usize) > ev_end {
                    break;
                }
                if ihdr.info_type == FAN_EVENT_INFO_TYPE_DFID_NAME {
                    let fh_start = info_off + 12;
                    if fh_start + 8 <= info_off + (ihdr.len as usize) {
                        let fh_hdr = unsafe {
                            std::ptr::read_unaligned(
                                buf.as_ptr().add(fh_start) as *const FileHandleHeader
                            )
                        };
                        let fh_total = 8 + fh_hdr.handle_bytes as usize;
                        let name_start = fh_start + fh_total;
                        let info_end = info_off + ihdr.len as usize;
                        if name_start < info_end {
                            let event_fsid: [u8; 8] = buf[info_off + 4..info_off + 12]
                                .try_into()
                                .unwrap_or([0u8; 8]);
                            // `fh_key` starts at `info_off + 4`, so it includes `event_fsid` + handle bytes!
                            let fh_key = &buf[info_off + 4..name_start];
                            let name_slice = &buf[name_start..info_end];
                            let nul = memchr::memchr(0, name_slice).unwrap_or(name_slice.len());
                            let name_bytes = &name_slice[..nul];
                            if !name_bytes.is_empty() {
                                match resolve_dir_handle(
                                    fh_key,
                                    &event_fsid,
                                    &buf[fh_start..name_start],
                                    &mount_fds,
                                    &mut handle_cache,
                                ) {
                                    HandleResolve::Stale => {
                                        let cls = classify_watch_mask(meta.mask);
                                        if cls.is_dir && cls.has_del {
                                            handle_cache.clear();
                                        }
                                    }
                                    HandleResolve::Error => {
                                        handle_cache.clear();
                                        st.lose_track();
                                    }
                                    HandleResolve::Resolved(dir_path) => {
                                        let is_self = name_bytes == b".";
                                        let child = if is_self {
                                            dir_path.clone()
                                        } else {
                                            dir_path.join(std::ffi::OsStr::from_bytes(name_bytes))
                                        };
                                        let cls = classify_watch_mask(meta.mask);
                                        only_edits &= cls.edited_only;
                                        events += 1;
                                        // Invalidate handle cache BEFORE exclusion check so stale handles never linger!
                                        if cls.is_dir && cls.has_del {
                                            invalidate_handle_prefix(&mut handle_cache, &child);
                                        } else if cls.is_dir && (meta.mask & FAN_MOVED_TO) != 0 {
                                            handle_cache.clear();
                                        }
                                        let child_str = child.to_string_lossy();
                                        let real_user_can_traverse = unsafe {
                                            libc::geteuid() == 0
                                                || libc::getauxval(libc::AT_SECURE) == 0
                                        }
                                            || crate::paths::is_access_ok(&dir_path, libc::X_OK);
                                        if real_user_can_traverse
                                            && is_under_any_root(&child_str, &root_prefixes)
                                        {
                                            if is_excluded_path(&child_str) {
                                                if cls.created_or_moved_in {
                                                    maybe_record_skipped_path(
                                                        Some(&st.live_skipped_paths),
                                                        &child,
                                                        name_bytes,
                                                    );
                                                }
                                            } else if st.pause_ignored_walks.load(Ordering::Relaxed)
                                                && has_watch_skipped_component(&dir_path)
                                            {
                                                // Storm safety valve: dirty_roots + reconcile already set.
                                            } else {
                                                if !is_self
                                                    && cls.mutates_parent_mtime
                                                    && !dirty_parents.contains(dir_path.as_path())
                                                {
                                                    dirty_parents.insert(dir_path);
                                                }
                                                let need_sub = cls.is_dir
                                                    && !is_self
                                                    && cls.created_or_moved_in;
                                                if cls.has_del && (cls.has_up || need_sub) {
                                                    batch.push((child.clone(), false, None));
                                                } else if cls.has_del {
                                                    batch.push((child, false, None));
                                                    info_off += ihdr.len as usize;
                                                    continue;
                                                }
                                                if cls.edited_only {
                                                    edited.waiting.insert(child);
                                                } else if cls.has_up {
                                                    if need_sub {
                                                        batch.push((child.clone(), true, None));
                                                        new_dirs.push(child);
                                                    } else {
                                                        batch.push((child, true, None));
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                info_off += ihdr.len as usize;
            }
            off = ev_end;
        }
        if !batch.is_empty() {
            revive_surviving_deletes(&mut batch, |dir| new_dirs.push(dir.to_path_buf()));
            for (p, ..) in &batch {
                edited.forget(p);
            }
            live.apply_event_batch_hinted(None, &batch);
            batch.clear();
        }
        if new_dirs.len() > 1 {
            new_dirs.sort_unstable();
            new_dirs.dedup();
        }
        let mut fan_ignored = Vec::new();
        for dirty_ref in new_dirs.drain(..) {
            if has_watch_skipped_component(&dirty_ref) {
                fan_ignored.push(dirty_ref);
                continue;
            }
            let remaining = upsert_subtree_bounded_opts(
                dirty_ref.clone(),
                &live,
                st,
                false,
                SUBTREE_DIR_BUDGET,
                Some(&mut fan_ignored),
                |_| {},
            );
            if !remaining.is_empty() && !enqueue_background_walk(&live, st, remaining, None) {
                st.mark_dirty_subtree(&dirty_ref);
            }
        }
        if !fan_ignored.is_empty() {
            index_new_ignored_subtrees(&live, st, fan_ignored);
        }
        if !dirty_parents.is_empty() {
            let parents: Vec<PathBuf> = dirty_parents.drain().collect();
            live.refresh_surviving_dirs_metadata(&parents);
        }
        let applied = mark.take_applied(drained.then_some(ticket));
        edited.apply(&live, waiter && applied.is_some());
        if let Some(ticket) = applied {
            st.ack_sync(ticket);
        }
        if events > 0 && only_edits && !waiter && drained {
            writes.rest(events, counted);
        }
    }

    for (fd, _) in mount_fds {
        unsafe { libc::close(fd) };
    }
    unsafe { libc::close(fan_fd) };
}

fn invalidate_handle_prefix(cache: &mut FxHashMap<Vec<u8>, PathBuf>, removed: &Path) {
    cache.retain(|_, p| !p.starts_with(removed));
}

enum HandleResolve {
    Resolved(PathBuf),
    Stale,
    Error,
}

fn try_open_handle_on_mount(mfd: i32, raw_fh: &[u8]) -> HandleResolve {
    let dir_fd = unsafe {
        libc::syscall(
            libc::SYS_open_by_handle_at,
            mfd,
            raw_fh.as_ptr(),
            libc::O_RDONLY | libc::O_PATH | libc::O_CLOEXEC,
        ) as i32
    };
    if dir_fd < 0 {
        return match io::Error::last_os_error().raw_os_error() {
            Some(libc::ESTALE | libc::ENOENT) => HandleResolve::Stale,
            _ => HandleResolve::Error,
        };
    }
    let mut fd_st: crate::UnixStat = unsafe { std::mem::zeroed() };
    let fd_ok = unsafe { crate::unix_fstat(dir_fd, &mut fd_st) == 0 };
    let link_res = std::fs::read_link(format!("/proc/self/fd/{dir_fd}"));
    unsafe { libc::close(dir_fd) };

    let p = match link_res {
        Ok(p) => p,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return HandleResolve::Stale,
        Err(_) => return HandleResolve::Error,
    };
    if p.as_os_str().as_bytes().ends_with(b" (deleted)") {
        return HandleResolve::Stale;
    }
    // On multi-subvolume Btrfs, verify `(st_dev, st_ino)` of the resolved path matches `dir_fd`
    // so a handle from `/home` opened via `/` (`subvol=root`) never caches a wrong `/user/...` path!
    if fd_ok && let Ok(cpath) = CString::new(p.as_os_str().as_bytes()) {
        let mut p_st: crate::UnixStat = unsafe { std::mem::zeroed() };
        if unsafe { crate::unix_lstat(cpath.as_ptr(), &mut p_st) } != 0 {
            return match io::Error::last_os_error().raw_os_error() {
                Some(libc::ENOENT) => HandleResolve::Stale,
                _ => HandleResolve::Error,
            };
        }
        if p_st.st_dev != fd_st.st_dev || crate::stat_ino(&p_st) != crate::stat_ino(&fd_st) {
            return HandleResolve::Error;
        }
    }
    HandleResolve::Resolved(p)
}

fn resolve_dir_handle(
    cache_key: &[u8],
    event_fsid: &[u8; 8],
    raw_fh: &[u8],
    mount_fds: &[(i32, [u8; 8])],
    cache: &mut FxHashMap<Vec<u8>, PathBuf>,
) -> HandleResolve {
    if let Some(p) = cache.get(cache_key) {
        return HandleResolve::Resolved(p.clone());
    }
    if cache.len() > 32_768 {
        cache.clear();
        cache.shrink_to(32_768);
    }
    // Pass 1: matching `f_fsid` first; Pass 2: fallback for nested subvolumes/bind mounts.
    let mut matched_fsid_stale = false;
    let mut any_stale = false;
    let mut any_error = false;
    for match_fsid in [true, false] {
        for &(mfd, fsid) in mount_fds {
            if (fsid == *event_fsid) == match_fsid {
                match try_open_handle_on_mount(mfd, raw_fh) {
                    HandleResolve::Resolved(p) => {
                        cache.insert(cache_key.to_vec(), p.clone());
                        return HandleResolve::Resolved(p);
                    }
                    HandleResolve::Stale => {
                        any_stale = true;
                        if match_fsid {
                            matched_fsid_stale = true;
                        }
                    }
                    HandleResolve::Error => {
                        any_error = true;
                    }
                }
            }
        }
    }
    if matched_fsid_stale || (any_stale && !any_error) {
        HandleResolve::Stale
    } else {
        HandleResolve::Error
    }
}

// ---------- Tier 2: Unprivileged User-Mode `inotify` Watcher ----------

/// No event of `inotify` or `fanotify` takes more: headers, a file handle and a name.
const MAX_EVENT_BYTES: usize = 1_024;

// `IN_MODIFY` is the only report of `truncate()` and of writes to a file that stays open. It comes once
// per write, so those go through `EditedFiles` and `WriteRest` instead of being applied one by one.
const INOTIFY_MASK: u32 = libc::IN_CREATE
    | libc::IN_DELETE
    | libc::IN_MOVED_FROM
    | libc::IN_MOVED_TO
    | libc::IN_CLOSE_WRITE
    | libc::IN_MODIFY
    | libc::IN_ATTRIB;

/// Changes applied in one go: past this, the rest of the queue waits for the next round.
const FULL_BATCH: usize = 4_096;

pub(super) const WD_EMPTY: u32 = u32::MAX;
pub(super) const WD_EXTRA_BIT: u32 = 1 << 31;

/// How much of the event queue has to be applied before a waiting `sync` can be answered. While someone
/// keeps writing the queue may never be empty, but what was in it when the question came runs out.
#[derive(Default)]
pub(super) struct QueueMark(Option<(u64, usize)>);

impl QueueMark {
    /// Mark the end of the queue for `ticket`, unless an earlier one is still being waited for.
    /// `ticket` was read before this: everything that preceded it is in the queue, or applied.
    pub(super) fn place(&mut self, ticket: u64, fd: i32) {
        if self.0.is_none() {
            let mut queued: libc::c_int = 0;
            let ok = unsafe { libc::ioctl(fd, libc::FIONREAD, &mut queued) } == 0;
            // Unknown: only an empty queue will do.
            let left = usize::try_from(queued).ok().filter(|_| ok);
            self.0 = Some((ticket, left.unwrap_or(usize::MAX)));
        }
    }

    /// `n` more, as `FIONREAD` counts them, were read from the queue.
    pub(super) fn pass(&mut self, n: usize) {
        if let Some((_, left)) = &mut self.0 {
            *left = left.saturating_sub(n);
        }
    }

    pub(super) fn is_reached(&self) -> bool {
        matches!(self.0, Some((_, 0)))
    }

    /// The ticket to acknowledge once everything read is applied. `emptied` is the ticket read before
    /// the queue was found empty.
    pub(super) fn take_applied(&mut self, emptied: Option<u64>) -> Option<u64> {
        let reached = self.0.filter(|m| m.1 == 0).map(|m| m.0);
        let applied = emptied.max(reached);
        if self.0.is_some_and(|m| Some(m.0) <= applied) {
            self.0 = None;
        }
        applied
    }
}

pub(super) struct Inotify {
    pub(super) fd: i32,
    live: Arc<LiveIndex>,
    st: Arc<WatchState>,
    /// Configured ceiling; `cap` drops below it when the kernel refuses more watches.
    limit: usize,
    cap: usize,
    pub(super) watched: usize,
    /// Snapshot whose `entry_id`s are stored in `wd_to_slot` (remapped in RAM on `rearm`).
    pub(super) watched_base: Arc<MmapIndex>,
    /// Set on `IN_Q_OVERFLOW` so the next `rearm` checks every held watch against its path.
    pub(super) lost_events: bool,
    /// Compact 4-byte-per-watch table: `WD_EMPTY`, base `entry_id`, or `WD_EXTRA_BIT | extra_idx`.
    /// Uses ~0.5 MiB at 120k watches and ~6 MiB at 1.5M watches (vs ~160 MiB storing `Box<Path>`!).
    pub(super) wd_to_slot: Vec<u32>,
    /// Side table ONLY for live directories created after `watched_base` was built.
    extra_paths: Vec<Option<Arc<Path>>>,
    extra_free: Vec<u32>,
    buf: Vec<u8>,
    use_saved_config: bool,
    /// Normalized `skip_watch` prefixes shared across `arm`, `watch_new_subtree`, and `collect_event`.
    user_watch_skips: Vec<Vec<u8>>,
    /// Watch descriptors already torn down during a root `IN_UNMOUNT` so follow-up kernel
    /// `IN_UNMOUNT` events on sibling wds from the same mount do not trip global `blind`.
    unmounted_wds: rustc_hash::FxHashSet<i32>,
    edited: EditedFiles,
    writes: WriteRest,
    mark: QueueMark,
}

impl Drop for Inotify {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

impl Inotify {
    pub(super) fn new(
        live: Arc<LiveIndex>,
        st: Arc<WatchState>,
        limit: usize,
        use_saved_config: bool,
    ) -> Option<Self> {
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            eprintln!(
                "[zenfindd] warning: live watching unavailable: {}",
                io::Error::last_os_error()
            );
            return None;
        }
        st.watch_cap.store(limit, Ordering::Relaxed);
        st.configured_limit.store(limit, Ordering::Release);
        let watched_base = live.snapshot_base();
        let writes = WriteRest::new(fd, st.wake_fd);
        Some(Self {
            fd,
            live,
            st,
            limit,
            cap: limit,
            watched: 0,
            watched_base,
            lost_events: false,
            wd_to_slot: Vec::new(),
            extra_paths: Vec::new(),
            extra_free: Vec::new(),
            buf: vec![0u8; 64 * 1024],
            use_saved_config,
            user_watch_skips: Vec::new(),
            unmounted_wds: rustc_hash::FxHashSet::default(),
            edited: EditedFiles::default(),
            writes,
            mark: QueueMark::default(),
        })
    }

    #[inline]
    fn is_user_watch_skipped(&self, path: &[u8]) -> bool {
        bytes_matches_user_watch_skip(path, &self.user_watch_skips)
    }

    pub(super) fn run(&mut self, roots: &[PathBuf], fresh_scan: bool) {
        self.arm(roots, fresh_scan);
        self.st.armed.store(true, Ordering::Release);
        while !self.stopping() {
            if self.st.rearm.load(Ordering::Acquire) {
                // `armed` goes down before `rearm` is consumed so `is_armed()` never flickers true.
                self.st.armed.store(false, Ordering::Release);
                self.st.rearm.store(false, Ordering::Release);
                self.arm(roots, true);
                self.st.armed.store(true, Ordering::Release);
                // Arming reads events too, so it may have used up the wake-up of a `rearm` or `stop`
                // that came in meanwhile: look at both again before sleeping.
                continue;
            }
            let wait_ms = if self.watch_queued_dirs() {
                0
            } else if self.st.wake_fd >= 0 {
                -1
            } else {
                250
            };
            self.drain_events(wait_ms);
        }
    }

    fn stopping(&self) -> bool {
        self.st.stop.load(Ordering::Relaxed)
    }

    fn set_watched(&mut self, n: usize) {
        self.watched = n;
        self.st.watch_count.store(n, Ordering::Relaxed);
    }

    /// Slots kept free for live-created folders: 5% of the cap (`cap >= 10`, capped at 65,536
    /// so multi-million watch caps do not hold hundreds of thousands of slots idle).
    fn reserve(&self) -> usize {
        if self.cap >= 10 {
            (self.cap / 20).clamp(1, 65_536)
        } else {
            0
        }
    }

    /// `planned` counts the folders this pass wants, NOT the watches already held: a re-arm starts
    /// with every slot of the budget in use and must still walk the tree.
    fn has_arm_room(&self, planned: usize) -> bool {
        self.has_room(planned + self.reserve())
    }

    /// `true` if another folder may be watched; otherwise records that coverage is partial.
    fn has_room(&self, planned: usize) -> bool {
        if planned < self.cap {
            return true;
        }
        self.st.cap_hit.store(true, Ordering::Relaxed);
        false
    }

    #[inline]
    fn live_tracking_active(&self) -> bool {
        !self.stopping()
            && self.st.armed.load(Ordering::Relaxed)
            && !self.st.rearm.load(Ordering::Relaxed)
    }

    #[inline]
    fn adjust_watchable_live(&self, delta: isize) {
        if !self.live_tracking_active() {
            return;
        }
        let floor = self.watched;
        let mut cur = self.st.watchable_dirs.load(Ordering::Relaxed);
        loop {
            let next = if delta >= 0 {
                cur.saturating_add(delta as usize)
            } else {
                cur.saturating_sub((-delta) as usize)
            }
            .max(floor);
            match self.st.watchable_dirs.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    fn alloc_extra(&mut self, path: &Path, publish_live: bool) -> u32 {
        let arc_path: Arc<Path> = Arc::from(path);
        if publish_live
            && let Ok(mut guard) = self.st.watched_snap.write()
            && let Some(snap) = guard.as_mut()
        {
            snap.extra_dirs.insert(Arc::clone(&arc_path));
        }
        let idx = match self.extra_free.pop() {
            Some(idx) => {
                self.extra_paths[idx as usize] = Some(arc_path);
                idx
            }
            None => {
                let idx = self.extra_paths.len() as u32;
                self.extra_paths.push(Some(arc_path));
                idx
            }
        };
        WD_EXTRA_BIT | idx
    }

    fn release_slot(&mut self, slot: u32, publish_live: bool) {
        if slot == WD_EMPTY {
            return;
        }
        if (slot & WD_EXTRA_BIT) != 0 {
            let idx = (slot & !WD_EXTRA_BIT) as usize;
            if let Some(entry) = self.extra_paths.get_mut(idx)
                && let Some(removed) = entry.take()
            {
                if publish_live
                    && let Ok(mut guard) = self.st.watched_snap.write()
                    && let Some(snap) = guard.as_mut()
                {
                    snap.extra_dirs.remove(&removed);
                }
                self.extra_free.push(idx as u32);
            }
        } else if publish_live {
            self.publish_watched(slot, slot + 1, false);
        }
    }

    /// Record in the shared snapshot whether the base folders with ids in `lo..hi` are watched.
    fn publish_watched(&self, lo: u32, hi: u32, on: bool) {
        if lo >= hi {
            return;
        }
        let r_lo = dir_rank(&self.watched_base, lo);
        let r_hi = self.watched_base.dir_rank_inclusive(hi - 1);
        if r_lo >= r_hi {
            return;
        }
        if let Ok(mut guard) = self.st.watched_snap.write()
            && let Some(snap) = guard.as_mut()
            && Arc::ptr_eq(&snap.base, &self.watched_base)
        {
            let mut r = r_lo;
            while r < r_hi && r >> 6 < snap.dir_bits.len() {
                if (r & 63) == 0 && r + 64 <= r_hi {
                    snap.dir_bits[r >> 6] = if on { u64::MAX } else { 0 };
                    r += 64;
                } else {
                    let mask = 1u64 << (r & 63);
                    if on {
                        snap.dir_bits[r >> 6] |= mask;
                    } else {
                        snap.dir_bits[r >> 6] &= !mask;
                    }
                    r += 1;
                }
            }
        }
    }

    /// Build a single-pass `O(D_old + D_new)` DFS mapping from `old_base` directory rank to
    /// `new_base` entry ID using the invariant that child directories are sorted by `cmp_ascii_ci`.
    pub(super) fn merge_dir_ids(old_base: &MmapIndex, new_base: &MmapIndex) -> Vec<u32> {
        let old_dir_count = old_base.dirs().len();
        let mut old_to_new = vec![u32::MAX; old_dir_count];
        let old_entries = old_base.entries();
        let new_entries = new_base.entries();
        let old_n = old_entries.len() as u32;
        let new_n = new_entries.len() as u32;
        let mut stack: Vec<(u32, u32)> = Vec::with_capacity(64);

        for old_root in &old_base.roots {
            let new_root_id = new_base
                .roots
                .iter()
                .find(|r| r.path == old_root.path)
                .map(|r| r.entry_id)
                .or_else(|| new_base.resolve_dir_id(&old_root.path));
            if let Some(nid) = new_root_id
                && (old_root.entry_id as usize) < old_entries.len()
                && (nid as usize) < new_entries.len()
            {
                stack.push((old_root.entry_id, nid));
            }
        }

        let mut old_ties: Vec<u32> = Vec::new();
        let mut new_ties: Vec<u32> = Vec::new();
        while let Some((oid, nid)) = stack.pop() {
            let orank = old_base.dir_rank_inclusive(oid).saturating_sub(1);
            if orank < old_dir_count {
                old_to_new[orank] = nid;
            }
            let oend = old_base.subtree_end_of(oid).min(old_n);
            let nend = new_base.subtree_end_of(nid).min(new_n);
            let mut oc = old_base.first_subdir_child(oid, oend);
            let mut nc = new_base.first_subdir_child(nid, nend);

            while oc < oend && nc < nend {
                let oname = old_base.name_bytes(oc);
                let nname = new_base.name_bytes(nc);
                match crate::index::cmp_ascii_ci(oname, nname) {
                    std::cmp::Ordering::Less => {
                        oc = old_base.subtree_end_of(oc).max(oc + 1);
                    }
                    std::cmp::Ordering::Greater => {
                        nc = new_base.subtree_end_of(nc).max(nc + 1);
                    }
                    std::cmp::Ordering::Equal => {
                        let onext = old_base.subtree_end_of(oc).max(oc + 1);
                        let nnext = new_base.subtree_end_of(nc).max(nc + 1);
                        let o_more = onext < oend
                            && crate::index::cmp_ascii_ci(old_base.name_bytes(onext), oname)
                                == std::cmp::Ordering::Equal;
                        let n_more = nnext < nend
                            && crate::index::cmp_ascii_ci(new_base.name_bytes(nnext), nname)
                                == std::cmp::Ordering::Equal;
                        if !o_more && !n_more {
                            if oname == nname {
                                stack.push((oc, nc));
                            }
                            oc = onext;
                            nc = nnext;
                        } else {
                            // Rare case-only sibling collision (e.g. `Foo` and `foo`): match exact bytes.
                            let collect_ties =
                                |idx: &MmapIndex,
                                 first: u32,
                                 mut cur: u32,
                                 end: u32,
                                 key: &[u8],
                                 out: &mut Vec<u32>| {
                                    out.clear();
                                    out.push(first);
                                    while cur < end
                                        && crate::index::cmp_ascii_ci(idx.name_bytes(cur), key)
                                            == std::cmp::Ordering::Equal
                                    {
                                        out.push(cur);
                                        cur = idx.subtree_end_of(cur).max(cur + 1);
                                    }
                                    cur
                                };
                            oc = collect_ties(old_base, oc, onext, oend, oname, &mut old_ties);
                            nc = collect_ties(new_base, nc, nnext, nend, nname, &mut new_ties);
                            for &o_t in &old_ties {
                                let ob = old_base.name_bytes(o_t);
                                if let Some(&n_t) =
                                    new_ties.iter().find(|&&x| new_base.name_bytes(x) == ob)
                                {
                                    stack.push((o_t, n_t));
                                }
                            }
                        }
                    }
                }
            }
        }
        old_to_new
    }

    fn watched_dir_bits(&self, base: &MmapIndex) -> Vec<u64> {
        let mut bits = vec![0u64; base.dirs().len().div_ceil(64)];
        for &slot in &self.wd_to_slot {
            if slot != WD_EMPTY && (slot & WD_EXTRA_BIT) == 0 {
                let _ = set_bit(&mut bits, dir_rank(base, slot));
            }
        }
        bits
    }

    /// Remap all active watches from the old `watched_base` onto `new_base` in `O(D_old + D_new)`
    /// via one DFS merge walk (avoiding 1.5M root-to-leaf lookups!), and return a bitset of
    /// `new_base` directory ranks already watched so `rearm` skips redundant `inotify_add_watch` calls.
    fn remap_watches_to_base(&mut self, new_base: Arc<MmapIndex>) -> Vec<u64> {
        if Arc::ptr_eq(&self.watched_base, &new_base) {
            return self.watched_dir_bits(&new_base);
        }
        let mut watched_bits = vec![0u64; new_base.dirs().len().div_ceil(64)];

        let old_base = std::mem::replace(&mut self.watched_base, new_base);
        let old_to_new = Self::merge_dir_ids(&old_base, &self.watched_base);
        let old_extra = std::mem::take(&mut self.extra_paths);
        self.extra_free.clear();
        let mut pbuf = Vec::with_capacity(256);

        for slot in &mut self.wd_to_slot {
            let cur = *slot;
            if cur == WD_EMPTY {
                continue;
            }
            if (cur & WD_EXTRA_BIT) == 0 {
                let orank = dir_rank(&old_base, cur);
                let mapped = old_to_new.get(orank).copied().unwrap_or(u32::MAX);
                if mapped != u32::MAX {
                    *slot = mapped;
                    let _ = set_bit(&mut watched_bits, dir_rank(&self.watched_base, mapped));
                    continue;
                }
            }
            let (raw_bytes, keep_arc): (&[u8], Option<Arc<Path>>) = if (cur & WD_EXTRA_BIT) != 0 {
                let idx = (cur & !WD_EXTRA_BIT) as usize;
                let Some(arc_p) = old_extra.get(idx).and_then(|o| o.as_ref()) else {
                    *slot = WD_EMPTY;
                    continue;
                };
                (arc_p.as_os_str().as_bytes(), Some(Arc::clone(arc_p)))
            } else {
                old_base.reconstruct_path_bytes(cur, &mut pbuf);
                (&pbuf, None)
            };
            if let Some(new_id) = self.watched_base.resolve_dir_id_bytes(raw_bytes) {
                *slot = new_id;
                let _ = set_bit(&mut watched_bits, dir_rank(&self.watched_base, new_id));
            } else {
                let arc_p = keep_arc.unwrap_or_else(|| {
                    Arc::from(Path::new(std::ffi::OsStr::from_bytes(raw_bytes)))
                });
                let nidx = self.extra_paths.len() as u32;
                self.extra_paths.push(Some(arc_p));
                *slot = WD_EXTRA_BIT | nidx;
            }
        }
        drop(old_to_new);
        drop(old_extra);
        if !Arc::ptr_eq(&old_base, &self.watched_base) {
            old_base.release_pages();
        }
        drop(old_base);
        self.extra_paths.shrink_to_fit();
        watched_bits
    }

    /// Watch `path`, storing its 4-byte `base_dir_id` directly when known (zero heap alloc!).
    /// Opens `path` with `O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` (+ `RESOLVE_NO_SYMLINKS`)
    /// and watches `"/proc/self/fd/<dir_fd>/."` so a swapped-in symlink can NEVER steal a target
    /// directory's watch while still refusing `0400` un-searchable directories (`/.`).
    /// Returns `Some((is_new, wd))` on success.
    pub(super) fn add_watch(
        &mut self,
        path: &Path,
        base_dir_id: Option<u32>,
        publish_live: bool,
    ) -> Option<(bool, i32)> {
        let dir_fd = open_dir_nofollow(path, libc::O_PATH)?;
        let mut proc_buf = [0u8; 32];
        let proc_ptr = format_proc_fd_dot(&mut proc_buf, dir_fd);
        let wd = unsafe { libc::inotify_add_watch(self.fd, proc_ptr, INOTIFY_MASK) };
        let add_errno = if wd < 0 {
            io::Error::last_os_error().raw_os_error()
        } else {
            None
        };
        unsafe { libc::close(dir_fd) };
        if wd < 0 {
            // ENOSPC: other apps already use the rest of the per-user limit, so stop asking.
            if add_errno == Some(libc::ENOSPC) {
                if !self.st.cap_hit.swap(true, Ordering::Relaxed) {
                    eprintln!(
                        "[zenfindd] warning: kernel watch limit reached after {} folders",
                        self.watched
                    );
                }
                self.cap = self.watched;
                self.st.watch_cap.store(self.cap, Ordering::Relaxed);
            }
            return None;
        }
        let idx = wd as usize;
        self.unmounted_wds.remove(&wd);
        if idx >= self.wd_to_slot.len() {
            self.wd_to_slot.resize(idx + 1, WD_EMPTY);
        }
        let resolved_id = base_dir_id.or_else(|| {
            self.watched_base
                .resolve_dir_id_bytes(path.as_os_str().as_bytes())
        });
        // Release first: re-adding a held watch must not erase the coverage it is about to publish.
        let prev = std::mem::replace(&mut self.wd_to_slot[idx], WD_EMPTY);
        self.release_slot(prev, publish_live);
        self.wd_to_slot[idx] = match resolved_id {
            Some(id) if id < WD_EXTRA_BIT => {
                if publish_live {
                    self.publish_watched(id, id + 1, true);
                }
                id
            }
            _ => self.alloc_extra(path, publish_live),
        };
        let is_new = prev == WD_EMPTY;
        if is_new {
            self.set_watched(self.watched + 1);
            if publish_live {
                let delta = if (self.wd_to_slot[idx] & WD_EXTRA_BIT) != 0 {
                    1
                } else {
                    0
                };
                self.adjust_watchable_live(delta);
            }
        }
        Some((is_new, wd))
    }

    fn drop_watch_inner(&mut self, wd: usize, publish_live: bool) {
        unsafe { libc::inotify_rm_watch(self.fd, wd as i32) };
        let slot = std::mem::replace(&mut self.wd_to_slot[wd], WD_EMPTY);
        if slot != WD_EMPTY {
            self.release_slot(slot, publish_live);
            self.set_watched(self.watched - 1);
        }
    }

    /// After lost events a held watch may sit on a folder that was deleted, moved or replaced.
    /// Re-adding its path returns the same wd only if nothing changed; otherwise drop the old one.
    fn revalidate_watches(&mut self) {
        let base = Arc::clone(&self.watched_base);
        let mut pbuf = Vec::with_capacity(256);
        for wd in 0..self.wd_to_slot.len() {
            if self.stopping() {
                return;
            }
            let slot = self.wd_to_slot[wd];
            if slot == WD_EMPTY {
                continue;
            }
            let base_id = (slot & WD_EXTRA_BIT == 0).then_some(slot);
            if let Some(id) = base_id {
                base.reconstruct_path_bytes(id, &mut pbuf);
            } else if let Some(p) = &self.extra_paths[(slot & !WD_EXTRA_BIT) as usize] {
                pbuf.clear();
                pbuf.extend_from_slice(p.as_os_str().as_bytes());
            }
            let path = Path::new(std::ffi::OsStr::from_bytes(&pbuf));
            let got = self.add_watch(path, base_id, false);
            if got.is_none_or(|(_, w)| w as usize != wd) {
                self.drop_watch_inner(wd, false);
            }
            if let (Some((true, _)), Some(id)) = (got, base_id) {
                self.catch_up(path, &base, id);
            }
            if wd.is_multiple_of(256) {
                self.drain_events(0);
            }
        }
    }

    /// A folder may have changed between being scanned and its watch landing: bring its entries up to
    /// date, including names that vanished and new subfolders with everything inside them.
    fn catch_up(&mut self, path: &Path, base: &MmapIndex, dir_id: u32) {
        let indexed = base.mtime_of(dir_id);
        let root_scan_sec = self.st.scanned_sec_for_entry(base, dir_id);
        // The change time gives away a folder that was closed to us during the scan and opened since.
        // Subtract 1s because kernel coarse inode clocks can lag `SystemTime::now()` across a second tick.
        let same = |m: std::fs::Metadata| {
            m.mtime() == indexed && indexed.max(m.ctime()) < root_scan_sec.saturating_sub(1)
        };
        if safe_lstat_nofollow(path).is_some_and(same) {
            return;
        }
        // The listing below decides for a drive's folder, which is empty while the drive is unplugged.
        let end = if nested_root_at(base, path).is_some() {
            dir_id
        } else {
            base.subtree_end_of(dir_id).min(base.entry_count() as u32)
        };
        let mut child = dir_id + 1;
        while child < end {
            let p = path.join(std::ffi::OsStr::from_bytes(base.name_bytes(child)));
            if safe_lstat_nofollow(&p).is_none() {
                self.live.remove_path(&p);
            }
            child = base.subtree_end_of(child).max(child + 1);
        }
        let mut new_dirs = Vec::new();
        let mut new_ignored = Vec::new();
        upsert_children_collecting_ignored(
            path,
            &self.live,
            &self.st,
            false,
            Some(&mut new_ignored),
            |sub| {
                let known = sub
                    .file_name()
                    .and_then(|n| base.find_direct_child(dir_id, n.as_bytes()));
                if !known.is_some_and(|id| base.entries()[id as usize].is_dir()) {
                    new_dirs.push(sub);
                }
            },
        );
        for dir in new_dirs {
            self.watch_new_subtree(dir);
        }
        if !new_ignored.is_empty() {
            index_new_ignored_subtrees(&self.live, &self.st, new_ignored);
        }
    }

    /// Index and watch a folder that appeared after the scan, with everything inside it.
    fn watch_new_subtree(&mut self, dir: PathBuf) {
        if self.is_user_watch_skipped(dir.as_os_str().as_bytes()) {
            self.live.upsert_path(&dir);
            index_new_ignored_subtrees(&self.live, &self.st, vec![dir]);
            return;
        }
        let live = Arc::clone(&self.live);
        let st = Arc::clone(&self.st);
        let mut refused_watch = false;
        let mut nested_ignored = Vec::new();
        let remaining = upsert_subtree_bounded_opts(
            dir.clone(),
            &live,
            &st,
            false,
            SUBTREE_DIR_BUDGET,
            Some(&mut nested_ignored),
            |d| {
                if self.is_user_watch_skipped(d.as_os_str().as_bytes()) {
                    return;
                }
                // A kernel refusal lowers `cap` to what is held, so look for room again after a failure.
                if !self.has_room(self.watched)
                    || (self.add_watch(d, None, true).is_none() && !self.has_room(self.watched))
                {
                    refused_watch = true;
                }
            },
        );
        if !nested_ignored.is_empty() {
            index_new_ignored_subtrees(&self.live, &self.st, nested_ignored);
        }
        if !remaining.is_empty() {
            if refused_watch || self.st.cap_hit.load(Ordering::Relaxed) {
                self.st.mark_dirty_subtree(&dir);
            }
            let root_arc: Arc<Path> = Arc::from(dir.as_path());
            if !enqueue_background_walk(&self.live, &self.st, remaining, Some(root_arc)) {
                self.st.mark_dirty_subtree(&dir);
            }
        } else if refused_watch {
            // Raises `needs_reconcile` too; without a folder the daemon would find nothing to rescan.
            self.st.mark_dirty_subtree(&dir);
        }
    }

    /// Watch the next few folders the background walk came across; `true` if more are waiting.
    fn watch_queued_dirs(&mut self) -> bool {
        let _ = maybe_kick_background_walk(&self.live, &self.st);
        let batch: Vec<(PathBuf, i64, Arc<Path>)> = match self.st.unwatched_dirs.lock() {
            Ok(mut q) => {
                let n = q.len().min(QUEUED_WATCH_SLICE);
                q.drain(..n).collect()
            }
            Err(_) => return false,
        };
        let mut it = batch.into_iter();
        while let Some((dir, listed_sec, dirty_root)) = it.next() {
            if self.stopping() {
                return false;
            }
            if self.is_user_watch_skipped(dir.as_os_str().as_bytes()) {
                continue;
            }
            if !self.has_room(self.watched) {
                self.st.mark_dirty_subtree(&dirty_root);
                for (_, _, r) in it.by_ref() {
                    self.st.mark_dirty_subtree(&r);
                }
                if let Ok(mut q) = self.st.unwatched_dirs.lock() {
                    let rest: Vec<Arc<Path>> = q.drain(..).map(|(_, _, r)| r).collect();
                    drop(q);
                    for r in rest {
                        self.st.mark_dirty_subtree(&r);
                    }
                }
                return false;
            }
            match self.add_watch(&dir, None, true) {
                Some((true, _)) => {
                    // Kernel coarse `mtime`/`ctime` can lag `SystemTime::now()` (`listed_sec`) by a
                    // tick across a second boundary; `listed_sec.saturating_sub(1)` closes that race.
                    if safe_lstat_nofollow(&dir)
                        .is_some_and(|m| m.mtime().max(m.ctime()) >= listed_sec.saturating_sub(1))
                    {
                        self.relist_after_watch(&dir);
                    }
                }
                None if !self.has_room(self.watched) => {
                    self.st.mark_dirty_subtree(&dirty_root);
                    for (_, _, r) in it.by_ref() {
                        self.st.mark_dirty_subtree(&r);
                    }
                    if let Ok(mut q) = self.st.unwatched_dirs.lock() {
                        let rest: Vec<Arc<Path>> = q.drain(..).map(|(_, _, r)| r).collect();
                        drop(q);
                        for r in rest {
                            self.st.mark_dirty_subtree(&r);
                        }
                    }
                    return false;
                }
                _ => {}
            }
        }
        self.st.unwatched_dirs.lock().is_ok_and(|q| !q.is_empty())
    }

    /// `dir` changed around the time the background walk listed it, maybe before its watch landed: read it
    /// again. Folders the walk already saw are left to it.
    fn relist_after_watch(&mut self, dir: &Path) {
        let live = Arc::clone(&self.live);
        let st = Arc::clone(&self.st);
        let (base_before, delta_before) = live.snapshot_state();
        let known = |sub: &Path| {
            let path = sub.to_string_lossy();
            delta_before.live_dirs.contains_key(path.as_ref())
                || base_before
                    .resolve_dir_id(&path)
                    .is_some_and(|id| !delta_before.is_base_deleted(id))
        };
        let (mut new_dirs, mut new_ignored) = (Vec::new(), Vec::new());
        upsert_children_collecting_ignored(dir, &live, &st, true, None, |sub| {
            if known(&sub) {
                return;
            }
            if has_ignored_name(&sub) {
                new_ignored.push(sub);
            } else {
                new_dirs.push(sub);
            }
        });
        drop(delta_before);
        drop(base_before);
        for d in new_dirs {
            self.watch_new_subtree(d);
        }
        index_new_ignored_subtrees(&live, &st, new_ignored);
    }

    /// Folders created live keep their watch across rescans, so the reserve would fill for good.
    /// Give back half of it, oldest first, from folders this pass did not ask for, and trim any
    /// excess if the user dynamically lowered the watch limit.
    fn refill_reserve(&mut self, base: &MmapIndex, wanted: &[u64], extra_room: usize) {
        let keep = self
            .cap
            .saturating_sub(self.reserve() / 2)
            .saturating_sub(extra_room);
        let mut sweep = |rev: bool, pred: &dyn Fn(u32) -> bool| {
            let len = self.wd_to_slot.len();
            for step in 0..len {
                if self.watched <= keep {
                    break;
                }
                let wd = if rev { len - 1 - step } else { step };
                let slot = self.wd_to_slot[wd];
                if slot != WD_EMPTY && pred(slot) {
                    self.drop_watch_inner(wd, false);
                }
            }
        };
        sweep(false, &|s| {
            s & WD_EXTRA_BIT == 0 && !bit(wanted, dir_rank(base, s))
        });
        sweep(false, &|s| s & WD_EXTRA_BIT != 0);
        sweep(true, &|_| true);
    }

    /// Place watches from the memory-mapped index (zero `read_dir` disk I/O!), falling back to a
    /// BFS `read_dir` only for roots not yet in the index. Re-adding a held watch is a no-op in the
    /// kernel, so `rearming` passes only add what is missing.
    ///
    /// Events are drained while arming: with a million folders to cover, the kernel queue would
    /// otherwise overflow before the first read.
    pub(super) fn arm(&mut self, roots: &[PathBuf], rearming: bool) {
        let lost = std::mem::take(&mut self.lost_events);
        self.limit = self.st.configured_limit.load(Ordering::Acquire);
        self.cap = self.limit;
        self.st.watch_cap.store(self.cap, Ordering::Relaxed);
        self.st.cap_hit.store(false, Ordering::Relaxed);

        let base = self.live.snapshot_base();
        self.st.refresh_root_scan_times(&base);
        if self.use_saved_config {
            self.user_watch_skips = crate::paths::load_saved_watch_skips()
                .into_iter()
                .map(String::into_bytes)
                .collect();
            self.st.set_user_watch_skips(&self.user_watch_skips);
        } else {
            self.user_watch_skips = self.st.user_watch_skips_snapshot();
        }
        let mut watched_bits = self.remap_watches_to_base(Arc::clone(&base));
        if lost {
            self.revalidate_watches();
            watched_bits = self.remap_watches_to_base(Arc::clone(&base));
        }
        // Eagerly drop any already-held watch whose path now matches `user_watch_skips`,
        // even when `self.watched <= keep` so newly added `skip_watch` entries take effect on rearm.
        if !self.user_watch_skips.is_empty() {
            let mut drop_pbuf = Vec::with_capacity(256);
            for wd in 0..self.wd_to_slot.len() {
                let slot = self.wd_to_slot[wd];
                if slot == WD_EMPTY {
                    continue;
                }
                let matched = if (slot & WD_EXTRA_BIT) == 0 {
                    base.reconstruct_path_bytes(slot, &mut drop_pbuf);
                    bytes_matches_user_watch_skip(&drop_pbuf, &self.user_watch_skips)
                } else {
                    self.extra_paths
                        .get((slot & !WD_EXTRA_BIT) as usize)
                        .and_then(|o| o.as_deref())
                        .is_some_and(|p| {
                            bytes_matches_user_watch_skip(
                                p.as_os_str().as_bytes(),
                                &self.user_watch_skips,
                            )
                        })
                };
                if matched {
                    self.drop_watch_inner(wd, false);
                    if (slot & WD_EXTRA_BIT) == 0 {
                        clear_bit(&mut watched_bits, dir_rank(&base, slot));
                    }
                }
            }
        }
        self.drain_events(0);
        self.unmounted_wds.clear();
        self.unmounted_wds.shrink_to_fit();
        let entries = base.entries();
        let mut dir_queue: VecDeque<PathBuf> = VecDeque::new();
        let mut id_queue: VecDeque<u32> = VecDeque::new();
        let mut wanted = vec![0u64; base.dirs().len().div_ceil(64)];

        // Strictly tiered priority order so large archive mounts never starve `$HOME` in BFS:
        // Tier 1: priority `$HOME` workspaces -> Tier 2: rest of `$HOME` -> Tier 3: other mounts -> Tier 4: `/`.
        let mut seed_tiers: VecDeque<Vec<PathBuf>> = VecDeque::new();
        if let Some(home) = std::env::var_os("HOME")
            .map(|h| std::fs::canonicalize(&h).unwrap_or_else(|_| PathBuf::from(h)))
            && roots.iter().any(|r| home.starts_with(r))
        {
            let prio: Vec<PathBuf> = [
                "Desktop",
                "Documents",
                "Downloads",
                "Projects",
                "Pictures",
                "Videos",
            ]
            .into_iter()
            .map(|sub| home.join(sub))
            .filter(|p| !self.is_user_watch_skipped(p.as_os_str().as_bytes()))
            .collect();
            if !prio.is_empty() {
                seed_tiers.push_back(prio);
            }
            if !self.is_user_watch_skipped(home.as_os_str().as_bytes()) {
                seed_tiers.push_back(vec![home]);
            }
        }
        let other_mounts: Vec<PathBuf> = roots
            .iter()
            .filter(|r| {
                *r != Path::new("/") && !self.is_user_watch_skipped(r.as_os_str().as_bytes())
            })
            .cloned()
            .collect();
        if !other_mounts.is_empty() {
            seed_tiers.push_back(other_mounts);
        }
        if let Some(sys) = roots.iter().find(|r| *r == Path::new("/")).cloned() {
            seed_tiers.push_back(vec![sys]);
        }

        let mut path_buf = Vec::with_capacity(256);
        let mut visited = 0usize;
        let mut skipped_dirs = 0usize;
        let mut capped_early = false;
        let mut deferred_ids: Vec<u32> = Vec::new();
        while !self.stopping() {
            let Some(dir_id) = id_queue.pop_front() else {
                let Some(next_tier) = seed_tiers.pop_front() else {
                    break;
                };
                for p in next_tier {
                    if !self.is_user_watch_skipped(p.as_os_str().as_bytes()) {
                        enqueue_seed(&base, p, &mut wanted, &mut id_queue, &mut dir_queue);
                    }
                }
                continue;
            };
            let depth = entries[dir_id as usize].depth as usize;
            let already_watched = bit(&watched_bits, dir_rank(&base, dir_id));
            if !self.has_arm_room(visited) {
                capped_early = true;
                break;
            }
            if !already_watched {
                base.reconstruct_path_bytes(dir_id, &mut path_buf);
                let excluded = match std::str::from_utf8(&path_buf) {
                    Ok(s) => is_excluded_path(s),
                    Err(_) => is_excluded_path(&String::from_utf8_lossy(&path_buf)),
                };
                let is_trash = memchr::memchr(b'T', &path_buf).is_some()
                    && (path_buf.ends_with(b"/.local/share/Trash")
                        || memchr::memmem::find(&path_buf, b"/.local/share/Trash/").is_some());
                let skip_sub = excluded
                    || is_trash
                    || self.is_user_watch_skipped(&path_buf)
                    || (depth <= 4 && is_readonly_subvol_bytes(&path_buf));
                if skip_sub {
                    clear_bit(&mut wanted, dir_rank(&base, dir_id));
                    skipped_dirs += subtree_dir_count(&base, dir_id);
                    continue;
                }
                if self.watched < self.cap {
                    let path = Path::new(std::ffi::OsStr::from_bytes(&path_buf));
                    let Some((is_new, _)) = self.add_watch(path, Some(dir_id), false) else {
                        clear_bit(&mut wanted, dir_rank(&base, dir_id));
                        continue;
                    };
                    if rearming && is_new {
                        self.catch_up(path, &base, dir_id);
                    }
                } else {
                    deferred_ids.push(dir_id);
                }
            }
            visited += 1;
            if visited.is_multiple_of(256) {
                self.drain_events(0);
            }

            let end = base.subtree_end_of(dir_id).min(entries.len() as u32);
            let mut child = base.first_subdir_child(dir_id, end);
            while child < end {
                let rec = &entries[child as usize];
                let c_end = base.subtree_end_of(child).max(child + 1);
                if rec.is_dir() && !rec.is_symlink() {
                    if is_watch_skipped_dir_name(base.name_bytes(child)) {
                        skipped_dirs += subtree_dir_count(&base, child);
                    } else {
                        if !self.has_arm_room(visited + id_queue.len()) {
                            capped_early = true;
                            break;
                        }
                        if set_bit(&mut wanted, dir_rank(&base, child)) {
                            id_queue.push_back(child);
                        }
                    }
                }
                child = c_end;
            }
        }

        let mut seeded: rustc_hash::FxHashSet<PathBuf> = rustc_hash::FxHashSet::default();
        while !self.stopping()
            && let Some(dir) = dir_queue.pop_front()
        {
            if !self.has_arm_room(visited) {
                capped_early = true;
                break;
            }
            let dir_str = dir.to_string_lossy();
            if is_excluded_path(&dir_str)
                || self.is_user_watch_skipped(dir.as_os_str().as_bytes())
                || !seeded.insert(dir.clone())
            {
                continue;
            }
            if self.add_watch(&dir, None, false).is_none() {
                continue;
            }
            visited += 1;
            if visited.is_multiple_of(256) {
                self.drain_events(0);
            }
            let skips_ref = &self.user_watch_skips;
            read_real_subdirs_nofollow(&dir, |ep, name_bytes| {
                if !is_watch_skipped_dir_name(name_bytes)
                    && !bytes_matches_user_watch_skip(ep.as_os_str().as_bytes(), skips_ref)
                {
                    if !self.has_arm_room(visited + dir_queue.len()) {
                        capped_early = true;
                        return false;
                    }
                    dir_queue.push_back(ep);
                }
                true
            });
        }

        self.refill_reserve(&base, &wanted, deferred_ids.len());
        for (i, dir_id) in deferred_ids.into_iter().enumerate() {
            if self.stopping() {
                break;
            }
            if !self.has_room(self.watched) {
                clear_bit(&mut wanted, dir_rank(&base, dir_id));
                continue;
            }
            base.reconstruct_path_bytes(dir_id, &mut path_buf);
            let path = Path::new(std::ffi::OsStr::from_bytes(&path_buf));
            match self.add_watch(path, Some(dir_id), false) {
                Some((is_new, _)) => {
                    if rearming && is_new {
                        self.catch_up(path, &base, dir_id);
                    }
                }
                None => {
                    clear_bit(&mut wanted, dir_rank(&base, dir_id));
                }
            }
            if i.is_multiple_of(256) {
                self.drain_events(0);
            }
        }
        self.refill_reserve(&base, &wanted, 0);

        if capped_early || !self.user_watch_skips.is_empty() {
            skipped_dirs = count_total_skipped_dirs(&base, &self.user_watch_skips);
        }

        let dir_count = base.dirs().len();
        let live_extra = self.extra_paths.len().saturating_sub(self.extra_free.len());
        self.st.skipped_dirs.store(skipped_dirs, Ordering::Relaxed);
        self.st.watchable_dirs.store(
            dir_count
                .saturating_sub(skipped_dirs)
                .saturating_add(live_extra)
                .max(self.watched),
            Ordering::Relaxed,
        );
        let snap_bits = self.watched_dir_bits(&base);
        let extra_dirs = self.extra_paths.iter().flatten().cloned().collect();
        if let Ok(mut guard) = self.st.watched_snap.write() {
            *guard = Some(WatchedSnapshot {
                base: Arc::clone(&base),
                dir_bits: snap_bits,
                extra_dirs,
            });
        }

        // Drop cold `.zfn` arenas faulted during `arm()` while keeping ~2–12 MiB hot lookup headers warm!
        base.release_cold_pages();
        drop(base);
        while self.wd_to_slot.last() == Some(&WD_EMPTY) {
            self.wd_to_slot.pop();
        }
        self.wd_to_slot.shrink_to_fit();
        self.extra_paths.shrink_to_fit();
        self.extra_free.shrink_to_fit();
        crate::trim_allocator();
    }

    /// Wait up to `timeout_ms` for events (waking instantly on `wake_fd`), coalesce burst writes,
    /// deduplicate repeated upserts, and apply in a single hinted batch.
    pub(super) fn drain_events(&mut self, timeout_ms: i32) {
        let sleep_ms = self.edited.sleep_ms(timeout_ms);
        if !self.st.poll_readable(self.fd, sleep_ms) {
            self.edited.apply(&self.live, false);
            return;
        }

        let mut buf = std::mem::take(&mut self.buf);
        let hdr_size = std::mem::size_of::<libc::inotify_event>();
        let mut batch: Vec<(PathBuf, bool, Option<u32>)> = Vec::new();
        let mut new_dirs: Vec<PathBuf> = Vec::new();
        let mut new_ignored_dirs: Vec<PathBuf> = Vec::new();
        let mut dirty_parents: rustc_hash::FxHashSet<PathBuf> = rustc_hash::FxHashSet::default();
        let mut parent_buf = Vec::with_capacity(256);
        let mut cached_parent_slot = WD_EMPTY;
        let mut coalesced_wait = false;
        let mut emptied = None;
        let mut waiter;
        let (mut only_edits, mut events, mut last_event) = (true, 0usize, 0usize);

        let mut read_failed = false;
        loop {
            let asked = self.st.sync_req.load(Ordering::Acquire);
            waiter = asked > *self.st.sync_done.lock().unwrap();
            if waiter {
                self.mark.place(asked, self.fd);
            }
            let nread =
                unsafe { libc::read(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if nread > 0 {
                let nread = nread as usize;
                let mut off = 0usize;
                while off + hdr_size <= nread {
                    let ev = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(off) as *const libc::inotify_event)
                    };
                    let name_start = off + hdr_size;
                    let name_end = (name_start + ev.len as usize).min(nread);
                    off = name_end;
                    last_event = name_end + hdr_size - name_start;
                    events += 1;
                    let is_edit = classify_watch_mask(ev.mask as u64).edited_only;
                    only_edits &= is_edit;
                    let raw_name = &buf[name_start..name_end];
                    let nul = memchr::memchr(0, raw_name).unwrap_or(raw_name.len());
                    if is_edit && self.edited.is_known(ev.wd, &raw_name[..nul]) {
                        continue;
                    }
                    self.collect_event(
                        ev.wd,
                        ev.mask,
                        &raw_name[..nul],
                        &mut parent_buf,
                        &mut cached_parent_slot,
                        &mut batch,
                        &mut new_dirs,
                        &mut new_ignored_dirs,
                        &mut dirty_parents,
                    );
                }
                self.mark.pass(nread);
                // With room left for one more event, this read emptied the queue. Reading on until
                // nothing comes might never end while someone keeps writing.
                if nread + MAX_EVENT_BYTES > buf.len() {
                    if batch.len() >= FULL_BATCH || self.mark.is_reached() {
                        break;
                    }
                    continue;
                }
            } else {
                let err = if nread == 0 {
                    io::Error::from(io::ErrorKind::UnexpectedEof)
                } else {
                    io::Error::last_os_error()
                };
                match err.raw_os_error() {
                    Some(libc::EINTR) if !self.stopping() => continue,
                    Some(e) if e == libc::EAGAIN || e == libc::EWOULDBLOCK => {}
                    _ => {
                        read_failed = true;
                        if !self.stopping() {
                            eprintln!(
                                "[zenfindd] warning: inotify read failed ({err}) — scheduling rescan"
                            );
                            self.lost_events = true;
                            self.st.lose_track();
                        }
                        break;
                    }
                }
            }
            // Queue empty: once this batch is applied, so is everything that preceded the ticket.
            emptied = Some(asked);
            // Brief 20 ms coalescing pause after a non-empty read when running in steady-state
            // (`timeout_ms != 0`) so rapid repeated writes to the same file collapse into 1 stat!
            // A query waiting in `sync` ends the pause at once.
            if timeout_ms != 0
                && !coalesced_wait
                && !waiter
                && !batch.is_empty()
                && batch.len() < FULL_BATCH
                && !self.stopping()
            {
                coalesced_wait = true;
                if self.st.poll_readable(self.fd, 20) {
                    continue;
                }
            }
            break;
        }
        self.buf = buf;

        if !batch.is_empty() {
            // Deduplicate repeated upserts/deletes on the same path, ordering by LAST appearance
            // (matching `coalesce_rebuild_journal`) while preserving `(del_seq, up_seq)` when deleted
            // and recreated in the same burst so a child event before a parent replacement never applies
            // after the parent replacement!
            if batch.len() > 1 {
                #[derive(Clone, Copy)]
                enum BurstOp {
                    Deleted {
                        seq: u32,
                        pid: Option<u32>,
                    },
                    Upsert {
                        seq: u32,
                        pid: Option<u32>,
                    },
                    DeleteThenUpsert {
                        del_seq: u32,
                        up_seq: u32,
                        pid: Option<u32>,
                    },
                }
                impl BurstOp {
                    #[inline]
                    fn pid(self) -> Option<u32> {
                        match self {
                            Self::Deleted { pid, .. }
                            | Self::Upsert { pid, .. }
                            | Self::DeleteThenUpsert { pid, .. } => pid,
                        }
                    }
                }
                let mut seen: FxHashMap<PathBuf, BurstOp> =
                    FxHashMap::with_capacity_and_hasher(batch.len(), Default::default());
                for (idx, (p, is_upsert, pid)) in batch.drain(..).enumerate() {
                    let seq = idx as u32;
                    match seen.entry(p) {
                        std::collections::hash_map::Entry::Occupied(mut o) => {
                            let prev = *o.get();
                            let merged_pid = pid.or_else(|| prev.pid());
                            *o.get_mut() = if !is_upsert {
                                BurstOp::Deleted {
                                    seq,
                                    pid: merged_pid,
                                }
                            } else {
                                match prev {
                                    BurstOp::Deleted { seq: del_seq, .. }
                                    | BurstOp::DeleteThenUpsert { del_seq, .. } => {
                                        BurstOp::DeleteThenUpsert {
                                            del_seq,
                                            up_seq: seq,
                                            pid: merged_pid,
                                        }
                                    }
                                    BurstOp::Upsert { .. } => BurstOp::Upsert {
                                        seq,
                                        pid: merged_pid,
                                    },
                                }
                            };
                        }
                        std::collections::hash_map::Entry::Vacant(v) => {
                            v.insert(if is_upsert {
                                BurstOp::Upsert { seq, pid }
                            } else {
                                BurstOp::Deleted { seq, pid }
                            });
                        }
                    }
                }
                let mut ordered: Vec<(u32, PathBuf, bool, Option<u32>)> =
                    Vec::with_capacity(seen.len() + 8);
                for (p, op) in seen {
                    match op {
                        BurstOp::Deleted { seq, pid } => ordered.push((seq, p, false, pid)),
                        BurstOp::Upsert { seq, pid } => ordered.push((seq, p, true, pid)),
                        BurstOp::DeleteThenUpsert {
                            del_seq,
                            up_seq,
                            pid,
                        } => {
                            ordered.push((del_seq, p.clone(), false, pid));
                            ordered.push((up_seq, p, true, pid));
                        }
                    }
                }
                ordered.sort_unstable_by_key(|e| e.0);
                for (_, p, is_upsert, pid) in ordered {
                    batch.push((p, is_upsert, pid));
                }
            }
            revive_surviving_deletes(&mut batch, |dir| {
                if has_ignored_name(dir) {
                    new_ignored_dirs.push(dir.to_path_buf());
                } else {
                    new_dirs.push(dir.to_path_buf());
                }
            });
            for (p, ..) in &batch {
                self.edited.forget(p);
            }
            self.live
                .apply_event_batch_hinted(Some(&self.watched_base), &batch);
        }
        if !new_dirs.is_empty() {
            if new_dirs.len() > 1 {
                new_dirs.sort_unstable();
                new_dirs.dedup();
            }
            for dir in new_dirs {
                self.watch_new_subtree(dir);
            }
        }
        if !new_ignored_dirs.is_empty() {
            index_new_ignored_subtrees(&self.live, &self.st, new_ignored_dirs);
        }
        if !dirty_parents.is_empty() {
            let parents: Vec<PathBuf> = dirty_parents.into_iter().collect();
            self.live.refresh_surviving_dirs_metadata(&parents);
        }
        let applied = if read_failed {
            self.mark = QueueMark::default();
            None
        } else {
            self.mark.take_applied(emptied)
        };
        self.edited.apply(&self.live, waiter && applied.is_some());
        match applied {
            Some(ticket) => self.st.ack_sync(ticket),
            None => self.st.sync_cv.notify_all(),
        }
        // A full batch stops before the queue is empty: come straight back for whoever is waiting.
        if self.st.sync_req.load(Ordering::Acquire) > applied.unwrap_or(0) {
            self.st.wake();
        } else if timeout_ms != 0 && !waiter && only_edits && events > 0 {
            self.writes.rest(events, last_event);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn collect_event(
        &mut self,
        wd: i32,
        mask: u32,
        name: &[u8],
        parent_buf: &mut Vec<u8>,
        cached_parent_slot: &mut u32,
        batch: &mut Vec<(PathBuf, bool, Option<u32>)>,
        new_dirs: &mut Vec<PathBuf>,
        new_ignored_dirs: &mut Vec<PathBuf>,
        dirty_parents: &mut rustc_hash::FxHashSet<PathBuf>,
    ) {
        if (mask & libc::IN_Q_OVERFLOW) != 0 {
            self.lost_events = true;
            eprintln!("[zenfindd] warning: inotify event queue overflowed — scheduling rescan");
            self.st.lose_track();
            return;
        }
        if (mask & libc::IN_UNMOUNT) != 0 {
            self.handle_unmount_event(wd, parent_buf, cached_parent_slot);
            if (mask & libc::IN_IGNORED) != 0 {
                self.unmounted_wds.remove(&wd);
            }
            return;
        }
        if wd < 0 {
            return;
        }
        if (mask & libc::IN_IGNORED) != 0 {
            self.unmounted_wds.remove(&wd);
            if let Some(slot_ref) = self.wd_to_slot.get_mut(wd as usize) {
                let prev = std::mem::replace(slot_ref, WD_EMPTY);
                if prev != WD_EMPTY {
                    if *cached_parent_slot == prev {
                        *cached_parent_slot = WD_EMPTY;
                    }
                    self.release_slot(prev, true);
                    self.set_watched(self.watched - 1);
                    self.adjust_watchable_live(-1);
                }
            }
            return;
        }
        let Some(&slot) = self.wd_to_slot.get(wd as usize) else {
            return;
        };
        if slot == WD_EMPTY || name.is_empty() {
            return;
        }
        let (parent, parent_base_id): (&Path, Option<u32>) = if (slot & WD_EXTRA_BIT) != 0 {
            let idx = (slot & !WD_EXTRA_BIT) as usize;
            let Some(p) = self.extra_paths.get(idx).and_then(|o| o.as_deref()) else {
                return;
            };
            (p, None)
        } else {
            if *cached_parent_slot != slot {
                self.watched_base.reconstruct_path_bytes(slot, parent_buf);
                *cached_parent_slot = slot;
            }
            (
                Path::new(std::ffi::OsStr::from_bytes(parent_buf)),
                Some(slot),
            )
        };

        let cls = classify_watch_mask(mask as u64);
        let child_path = parent.join(std::ffi::OsStr::from_bytes(name));
        if is_excluded_path(&child_path.to_string_lossy()) {
            if cls.created_or_moved_in {
                maybe_record_skipped_path(Some(&self.st.live_skipped_paths), &child_path, name);
            }
            return;
        }

        if cls.mutates_parent_mtime && !dirty_parents.contains(parent) {
            dirty_parents.insert(parent.to_path_buf());
        }

        // On directory move-out, tear down stale child watches so renamed paths never corrupt `wd_to_slot`.
        if cls.is_dir && (mask & libc::IN_MOVED_FROM) != 0 {
            self.drop_watches_under(&child_path, parent_base_id, name);
        }

        let is_user_skip = self.is_user_watch_skipped(child_path.as_os_str().as_bytes());
        let is_new_dir_ev = cls.is_dir && cls.created_or_moved_in;
        let is_attrib_dir_ev = cls.is_dir
            && (mask & libc::IN_ATTRIB) != 0
            && !cls.created_or_moved_in
            && !is_watch_skipped_dir_name(name)
            && !is_user_skip;

        if cls.edited_only {
            self.edited.waiting.insert(child_path);
            self.edited.known.entry(wd).or_default().insert(name.into());
            return;
        }

        // Fast common path for single-action file events: move `child_path` without `.clone()`!
        if !is_new_dir_ev && !is_attrib_dir_ev {
            if cls.has_del && cls.has_up {
                batch.push((child_path.clone(), false, parent_base_id));
                batch.push((child_path, true, parent_base_id));
            } else if cls.has_del {
                batch.push((child_path, false, parent_base_id));
            } else if cls.has_up {
                batch.push((child_path, true, parent_base_id));
            }
            return;
        }

        // On delete / move-out, remove old base subtree FIRST so rapid delete+recreate never resurrects ghosts!
        // Same for a new folder: a rescan running right now may have read children of it that vanished
        // before its watch landed, and only this delete wipes them when the journal is replayed.
        // Not for an indexed root: a drive's mount folder appearing says nothing about its files.
        let is_indexed_root = |p: &Path| {
            let roots = &self.watched_base.roots;
            roots.iter().any(|r| Path::new(&r.path) == p)
        };
        if cls.has_del || (is_new_dir_ev && !is_indexed_root(&child_path)) {
            batch.push((child_path.clone(), false, parent_base_id));
        }
        if cls.has_up {
            batch.push((child_path.clone(), true, parent_base_id));
        }

        // A `chmod` / `touch` may close a watched folder to us, or open one that could not be watched before.
        if is_attrib_dir_ev {
            let watched = self.is_watched(&child_path, parent_base_id, name);
            if watched && !crate::paths::is_access_ok(&child_path, libc::R_OK | libc::X_OK) {
                self.drop_watches_under(&child_path, parent_base_id, name);
            } else if !watched
                && self.watched < self.cap
                && crate::paths::is_access_ok(&child_path, libc::R_OK | libc::X_OK)
            {
                // NEVER delete an indexed base subtree unless the entire on-disk subtree
                // fits comfortably within `SUBTREE_DIR_BUDGET`! Otherwise keep the entries: the walk
                // below drops only what is gone, adds what appeared while the folder was closed, and
                // watches every folder in it except build/cache ones.
                let base_fits = parent_base_id
                    .and_then(|pid| self.watched_base.find_direct_child(pid, name))
                    .is_none_or(|cid| {
                        subtree_dir_count(&self.watched_base, cid) <= SUBTREE_DIR_BUDGET / 2
                    });
                if base_fits && subtree_fits_budget(&child_path, &self.st, SUBTREE_DIR_BUDGET / 2) {
                    batch.push((child_path.clone(), false, parent_base_id));
                    batch.push((child_path.clone(), true, parent_base_id));
                }
                new_dirs.push(child_path);
                return;
            }
        }

        if is_new_dir_ev {
            if is_watch_skipped_dir_name(name) || is_user_skip {
                // newly created or moved-in ignored or `skip_watch` folders are walked up to a
                // bounded budget without consuming `inotify` watches or forcing a root crawl.
                new_ignored_dirs.push(child_path);
            } else {
                new_dirs.push(child_path);
            }
        }
    }

    /// Map an `IN_UNMOUNT` watch descriptor to its owning indexed root, tear down watches under
    /// that unmounted root/subtree, and mark only that root unmounted/dirty. Falls back to global
    /// `blind` ONLY if `wd` cannot be mapped to a known indexed root.
    fn handle_unmount_event(
        &mut self,
        wd: i32,
        parent_buf: &mut Vec<u8>,
        cached_parent_slot: &mut u32,
    ) {
        if wd >= 0 && self.unmounted_wds.contains(&wd) {
            return;
        }
        let slot = (wd >= 0)
            .then(|| self.wd_to_slot.get(wd as usize).copied())
            .flatten()
            .filter(|&s| s != WD_EMPTY);
        let Some(slot) = slot else {
            self.st.lose_track();
            return;
        };

        let root_still_mounted = |root: &crate::format::RootMeta| -> bool {
            root.path == "/"
                || (root.dev_id != 0
                    && std::fs::symlink_metadata(&root.path)
                        .ok()
                        .is_some_and(|m| m.is_dir() && m.dev() == root.dev_id))
        };

        let mapped = if (slot & WD_EXTRA_BIT) == 0 {
            let pos = self
                .watched_base
                .roots
                .partition_point(|r| r.entry_id <= slot);
            pos.checked_sub(1)
                .and_then(|i| self.watched_base.roots.get(i))
                .map(|root| {
                    if slot == root.entry_id || !root_still_mounted(root) {
                        let lo = root.entry_id;
                        let hi = self.watched_base.subtree_end_of(lo);
                        (PathBuf::from(&root.path), Some((lo, hi)), true)
                    } else {
                        self.watched_base.reconstruct_path_bytes(slot, parent_buf);
                        *cached_parent_slot = slot;
                        let p = PathBuf::from(std::ffi::OsStr::from_bytes(parent_buf));
                        let hi = self.watched_base.subtree_end_of(slot);
                        (p, Some((slot, hi)), false)
                    }
                })
        } else {
            let idx = (slot & !WD_EXTRA_BIT) as usize;
            self.extra_paths
                .get(idx)
                .and_then(|o| o.as_deref())
                .and_then(|p| {
                    let ps = p.to_string_lossy();
                    let best = self
                        .watched_base
                        .roots
                        .iter()
                        .filter(|r| crate::paths::str_is_under_dir(&ps, &r.path))
                        .max_by_key(|r| r.path.len())?;
                    if p == Path::new(&best.path) || !root_still_mounted(best) {
                        let lo = best.entry_id;
                        let hi = self.watched_base.subtree_end_of(lo);
                        Some((PathBuf::from(&best.path), Some((lo, hi)), true))
                    } else {
                        let range = self
                            .watched_base
                            .resolve_dir_id_bytes(p.as_os_str().as_bytes())
                            .map(|id| (id, self.watched_base.subtree_end_of(id)));
                        Some((p.to_path_buf(), range, false))
                    }
                })
        };

        let Some((target_path, base_range, whole_root_unmounted)) = mapped else {
            self.st.lose_track();
            return;
        };

        if let Some((lo, hi)) = base_range
            && *cached_parent_slot != WD_EMPTY
            && (*cached_parent_slot & WD_EXTRA_BIT) == 0
            && *cached_parent_slot >= lo
            && *cached_parent_slot < hi
        {
            *cached_parent_slot = WD_EMPTY;
        } else if *cached_parent_slot == slot {
            *cached_parent_slot = WD_EMPTY;
        }

        self.drop_watches_under_range(&target_path, base_range, true);
        if whole_root_unmounted {
            self.st.mark_unmounted_root(&target_path);
        } else {
            self.st.mark_dirty_subtree(&target_path);
        }
    }

    fn is_watched(&self, dir: &Path, parent_base_id: Option<u32>, name: &[u8]) -> bool {
        let Ok(guard) = self.st.watched_snap.read() else {
            return false;
        };
        let Some(snap) = guard.as_ref() else {
            return false;
        };
        let id = parent_base_id.and_then(|pid| self.watched_base.find_direct_child(pid, name));
        snap.extra_dirs.contains(dir)
            || id.is_some_and(|id| {
                Arc::ptr_eq(&snap.base, &self.watched_base)
                    && bit(&snap.dir_bits, dir_rank(&snap.base, id))
            })
    }

    /// Tear down active watches under `dir` using an `O(1)` DFS subtree range check
    /// (`base_id <= slot < subtree_end`) for base watches — zero `reconstruct_path` calls and
    /// zero `name_arena` page faults (turns 272 ms per rename into <0.3 ms!).
    fn drop_watches_under(&mut self, dir: &Path, parent_base_id: Option<u32>, child_name: &[u8]) {
        let prefix = dir.as_os_str().as_bytes();
        let base_range: Option<(u32, u32)> = parent_base_id
            .and_then(|pid| self.watched_base.find_direct_child(pid, child_name))
            .or_else(|| self.watched_base.resolve_dir_id_bytes(prefix))
            .map(|id| (id, self.watched_base.subtree_end_of(id)));
        self.drop_watches_under_range(dir, base_range, false);
    }

    fn drop_watches_under_range(
        &mut self,
        dir: &Path,
        base_range: Option<(u32, u32)>,
        record_unmounted: bool,
    ) {
        let prefix = dir.as_os_str().as_bytes();
        let mut to_release: Vec<u32> = Vec::new();
        let mut dropped = 0usize;
        if base_range.is_some() || !self.extra_paths.is_empty() {
            for (wd, slot_ref) in self.wd_to_slot.iter_mut().enumerate() {
                let slot = *slot_ref;
                if slot == WD_EMPTY {
                    continue;
                }
                let under = if (slot & WD_EXTRA_BIT) == 0 {
                    base_range.is_some_and(|(lo, hi)| slot >= lo && slot < hi)
                } else {
                    self.extra_paths
                        .get((slot & !WD_EXTRA_BIT) as usize)
                        .and_then(|o| o.as_deref())
                        .is_some_and(|p| {
                            crate::paths::bytes_is_under_root(p.as_os_str().as_bytes(), prefix)
                        })
                };
                if under {
                    unsafe { libc::inotify_rm_watch(self.fd, wd as i32) };
                    *slot_ref = WD_EMPTY;
                    if record_unmounted {
                        self.unmounted_wds.insert(wd as i32);
                    }
                    if (slot & WD_EXTRA_BIT) != 0 {
                        to_release.push(slot);
                    }
                    dropped += 1;
                }
            }
        }
        for s in to_release {
            self.release_slot(s, true);
        }
        if let Some((lo, hi)) = base_range {
            self.publish_watched(lo, hi, false);
        }
        self.set_watched(self.watched - dropped);
        if dropped > 0 {
            self.adjust_watchable_live(-(dropped as isize));
        }
    }
}

/// Exact `O(D)` count of watch-skipped folders across `base` when `arm()` stops early at `watch_cap`.
fn count_total_skipped_dirs(base: &MmapIndex, user_watch_skips: &[Vec<u8>]) -> usize {
    let entries = base.entries();
    let dirs = base.dirs();
    let max_user_depth = user_watch_skips
        .iter()
        .map(|s| bytes_slash_depth(s))
        .max()
        .unwrap_or(0);
    let mut path_buf = Vec::with_capacity(256);
    let mut skipped = 0usize;
    let mut r = 0usize;
    while r < dirs.len() {
        let dir_id = dirs[r].entry_id;
        let Some(rec) = entries.get(dir_id as usize) else {
            break;
        };
        let is_root = base.parent_id_of(dir_id) == u32::MAX;
        let skip_sub = if rec.is_symlink() || is_watch_skipped_dir_name(base.name_bytes(dir_id)) {
            true
        } else if is_root || (rec.depth as usize) <= max_user_depth.max(4) {
            base.reconstruct_path_bytes(dir_id, &mut path_buf);
            let lossy = String::from_utf8_lossy(&path_buf);
            is_excluded_path(&lossy)
                || memchr::memmem::find(&path_buf, b"/.local/share/Trash").is_some()
                || bytes_matches_user_watch_skip(&path_buf, user_watch_skips)
                || ((rec.depth as usize) <= 4 && is_readonly_subvol_bytes(&path_buf))
        } else {
            false
        };
        if skip_sub {
            let cnt = subtree_dir_count(base, dir_id).max(1);
            skipped += cnt;
            r += cnt;
        } else {
            r += 1;
        }
    }
    skipped
}

fn enqueue_seed(
    base: &MmapIndex,
    path: PathBuf,
    wanted: &mut [u64],
    id_queue: &mut VecDeque<u32>,
    dir_queue: &mut VecDeque<PathBuf>,
) {
    if let Some(dir_id) = base.resolve_dir_id(&path.to_string_lossy()) {
        if set_bit(wanted, dir_rank(base, dir_id)) {
            id_queue.push_back(dir_id);
        }
    } else if path.is_dir() {
        dir_queue.push_back(path);
    }
}
