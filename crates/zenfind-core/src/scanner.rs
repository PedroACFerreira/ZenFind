//! High-speed Linux filesystem discovery and multi-core `getdents64` + `statx` scanner.
//!
//! - Automatically discovers local real mounts from `/proc/self/mountinfo` (including
//!   external/secondary drives under `/run/media/*`, `/media/*`, `/mnt/*`) while skipping
//!   virtual filesystems (`/proc`, `/sys`, `/dev`, `/tmp`, `tmpfs`, `overlay`, `fuse.portal`).
//! - Uses direct Btrfs B-tree reading when privileged (`CAP_SYS_ADMIN`), and falls back
//!   seamlessly to a work-stealing multi-core raw `openat` + `getdents64` + `statx` walker
//!   that works on every Linux filesystem (Btrfs, ext4, XFS, ZFS, exFAT, NTFS3) with or
//!   without root.

use std::collections::VecDeque;
use std::ffi::{CString, OsString};
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crossbeam_channel as channel;
use rustc_hash::FxHashSet;

use crate::btrfs;
use crate::format::RootMeta;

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
];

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

/// Discover real local mounted filesystems suitable for whole-disk indexing.
pub fn discover_local_mounts() -> Vec<DiscoveredMount> {
    let Ok(content) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return vec![DiscoveredMount {
            path: PathBuf::from("/"),
            fstype: "unknown".into(),
            dev_id: 0,
        }];
    };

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
        let pb = unescape_mount_path(lfields[4]);
        let fstype = rfields[0];

        if !ALLOWED_FSTYPES.contains(&fstype) {
            continue;
        }
        let mount_lossy = pb.to_string_lossy();
        if is_excluded_path(&mount_lossy) {
            continue;
        }
        if !seen_paths.insert(pb.clone()) {
            continue;
        }
        let dev_id = stat_dev(&pb).unwrap_or(0);
        raw_mounts.push((pb, fstype.to_string(), dev_id, dev_major_minor, fs_root));
    }

    // Container / immutable-OS fallback (e.g. root on `overlay` / `composefs`).
    if raw_mounts.is_empty() {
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

/// True only for ZenFind's own atomic index temp files (`<name>.zfn.tmp.<pid>[.<seq>]`),
/// never user files such as `notes.zfn.tmp.md`.
#[inline]
pub fn is_zenfind_temp_name(name: &[u8]) -> bool {
    let Some(pos) = memchr::memmem::find(name, b".zfn.tmp.") else {
        return false;
    };
    let tail = &name[pos + 9..];
    !tail.is_empty()
        && tail[0].is_ascii_digit()
        && tail.iter().all(|&b| b.is_ascii_digit() || b == b'.')
}

/// Shared path exclusion predicate for both scanner and live watchers.
pub fn is_excluded_path(path: &str) -> bool {
    if EXCLUDED_EXACT.iter().any(|ex| {
        path == *ex || path.starts_with(ex) && path.as_bytes().get(ex.len()) == Some(&b'/')
    }) {
        return true;
    }
    // Exclude /run/* EXCEPT /run/media/* (udisks removable/secondary drive mounts).
    if (path == "/run" || path.starts_with("/run/")) && !path.starts_with("/run/media/") {
        return true;
    }
    if path.starts_with("/snap/") || path.starts_with("/var/lib/snapd") {
        return true;
    }
    // Skip read-only Snapper / Timeshift Btrfs snapshot trees by default so snapshots don't multiply index size.
    if path == "/.snapshots"
        || path.ends_with("/.snapshots")
        || path.contains("/.snapshots/")
        || path.starts_with("/timeshift-btrfs")
        || path.ends_with("/timeshift-btrfs")
        || path.contains("/timeshift-btrfs/")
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
    let trimmed = dir.trim_end_matches('/');
    let prefix = format!("{trimmed}/");
    let p = Path::new(if trimmed.is_empty() { "/" } else { trimmed });
    EXCLUDED_EXACT.iter().any(|ex| ex.starts_with(&prefix))
        || std::fs::symlink_metadata(p.join(".snapshots")).is_ok()
        || std::fs::symlink_metadata(p.join("timeshift-btrfs")).is_ok()
        || std::fs::read_to_string("/proc/self/mountinfo").map_or(true, |m| {
            m.lines().filter_map(|l| l.split(' ').nth(4)).any(|p| {
                p != "/"
                    && unescape_mount_path(p)
                        .as_os_str()
                        .as_bytes()
                        .starts_with(prefix.as_bytes())
            })
        })
}

fn unescape_mount_path(s: &str) -> PathBuf {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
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

fn stat_dev(path: &Path) -> Option<u64> {
    let cpath = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::lstat(cpath.as_ptr(), &mut st) } == 0 {
        Some(st.st_dev)
    } else {
        None
    }
}

/// Scan the requested root paths (or auto-discovered local mounts if `roots` is empty).
///
/// Automatically avoids double-indexing child mounts when scanning parent mounts.
pub fn scan_roots(
    roots: &[PathBuf],
    extra_excludes: &[String],
    progress: Option<Arc<ScanProgress>>,
) -> io::Result<Vec<ScannedRoot>> {
    let started_unix_sec = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let discovered = discover_local_mounts();
    let targets: Vec<DiscoveredMount> = if roots.is_empty() {
        // Default whole-disk roots: pick all discovered local mounts.
        discovered.clone()
    } else {
        let mut explicit = Vec::with_capacity(roots.len());
        for r in roots {
            let canon = std::fs::canonicalize(r).map_err(|e| {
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
                    if btrfs::is_btrfs_path(&canon) {
                        "btrfs".into()
                    } else {
                        "local".into()
                    }
                });
            explicit.push(DiscoveredMount {
                path: canon,
                fstype,
                dev_id,
            });
        }
        explicit
    };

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

    let mut out = Vec::with_capacity(targets.len());
    for target in &targets {
        let tstr = target.path.to_string_lossy().to_string();
        let mut excludes: Vec<String> = EXCLUDED_EXACT.iter().map(|s| (*s).to_string()).collect();
        excludes.extend(extra_excludes.iter().cloned());
        if tstr == "/" {
            excludes.push("/run".to_string());
        }
        // Exclude any other target root that sits strictly inside `target`.
        for other in &all_target_strs {
            if other != &tstr && (tstr == "/" || other.starts_with(&format!("{tstr}/"))) {
                excludes.push(other.clone());
            }
        }

        // Tier 1: Try direct Btrfs B-tree reader if on Btrfs and privileged.
        if target.fstype == "btrfs"
            && let Ok(Some(mut btrfs_res)) =
                btrfs::try_scan_btrfs(&target.path, &excludes, progress.as_deref())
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
                let sub_tree = match btrfs::try_scan_btrfs(&sub_pb, &excludes, progress.as_deref())
                {
                    Ok(Some(res)) => {
                        for nested in res.subvol_mounts_to_recurse {
                            sub_queue.push_back(nested);
                        }
                        for sp in res.skipped_paths {
                            if btrfs_res.skipped_paths.len() < 4_096 {
                                btrfs_res.skipped_paths.push(sp);
                            }
                        }
                        Some(res.root)
                    }
                    _ => walk_parallel_getdents(&sub_pb, &excludes, progress.as_deref())
                        .ok()
                        .map(|(tree, sp)| {
                            for p in sp {
                                if btrfs_res.skipped_paths.len() < 4_096 {
                                    btrfs_res.skipped_paths.push(p);
                                }
                            }
                            tree
                        }),
                };
                if let Some(mut st) = sub_tree {
                    let rel = sub_path_str
                        .strip_prefix(&tstr)
                        .unwrap_or(&sub_path_str)
                        .trim_start_matches('/');
                    attach_nested_subtree(&mut btrfs_res.root, rel, &mut st);
                }
            }
            out.push(ScannedRoot {
                meta: RootMeta {
                    path: tstr,
                    fstype: target.fstype.clone(),
                    dev_id: target.dev_id,
                    entry_id: 0,
                    btrfs_subvol_id: 0,
                    btrfs_transid: btrfs_res.max_transid,
                    scan_backend: "btrfs-btree".into(),
                    skipped_paths: btrfs_res.skipped_paths,
                },
                tree: btrfs_res.root,
                started_unix_sec,
            });
            continue;
        }

        // Tier 2: High-speed multi-core raw `openat` + `getdents64` + `statx` walker.
        let (tree, skipped_paths) =
            walk_parallel_getdents(&target.path, &excludes, progress.as_deref())?;
        out.push(ScannedRoot {
            meta: RootMeta {
                path: tstr,
                fstype: target.fstype.clone(),
                dev_id: target.dev_id,
                entry_id: 0,
                btrfs_subvol_id: 0,
                btrfs_transid: 0,
                scan_backend: "getdents64-parallel".into(),
                skipped_paths,
            },
            tree,
            started_unix_sec,
        });
    }

    Ok(out)
}

fn attach_nested_subtree(root: &mut RawDirNode, rel_path: &str, subtree: &mut RawDirNode) {
    let parts: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return;
    }
    let mut cur = root;
    for &seg in &parts[..parts.len() - 1] {
        let pos = cur.subdirs.iter().position(|d| d.name == seg.as_bytes());
        let idx = match pos {
            Some(i) => i,
            None => {
                cur.subdirs.push(RawDirNode {
                    name: seg.as_bytes().to_vec(),
                    mtime_sec: 0,
                    names: Vec::new(),
                    files: Vec::new(),
                    subdirs: Vec::new(),
                });
                cur.subdirs.len() - 1
            }
        };
        cur = &mut cur.subdirs[idx];
    }
    let leaf_name = parts[parts.len() - 1].as_bytes().to_vec();
    let mut node = std::mem::replace(
        subtree,
        RawDirNode {
            name: Vec::new(),
            mtime_sec: 0,
            names: Vec::new(),
            files: Vec::new(),
            subdirs: Vec::new(),
        },
    );
    node.name = leaf_name;
    cur.subdirs.push(node);
}

#[repr(C)]
struct LinuxDirent64Header {
    d_ino: u64,
    d_off: i64,
    d_reclen: u16,
    d_type: u8,
}

/// Zero-allocation `SYS_getdents64` directory reader yielding `(entry_name_bytes, d_type, d_ino)`
/// for every entry except `.` and `..`.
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

/// Resolve `DT_UNKNOWN` via `fstatat(dir_fd, name, AT_SYMLINK_NOFOLLOW)` only when needed.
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
    cstr_buf.clear();
    cstr_buf.extend_from_slice(name);
    cstr_buf.push(0);
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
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

struct WalkJob {
    slot_id: usize,
    dev: u64,
    mtime_sec: i64,
    full_path: PathBuf,
}

fn walk_parallel_getdents(
    root_path: &Path,
    excludes: &[String],
    progress: Option<&ScanProgress>,
) -> io::Result<(RawDirNode, Vec<String>)> {
    let root_c = CString::new(root_path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
    let mut root_stx: libc::statx = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::statx(
            libc::AT_FDCWD,
            root_c.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW | libc::AT_STATX_DONT_SYNC,
            libc::STATX_TYPE | libc::STATX_MTIME | libc::STATX_INO,
            &mut root_stx,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let root_dev = ((root_stx.stx_dev_major as u64) << 32) | (root_stx.stx_dev_minor as u64);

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

    // 64 striped shards eliminate global lock contention across 16 scan workers.
    let visited_dirs: VisitedDirShards =
        Arc::new((0..64).map(|_| Mutex::new(FxHashSet::default())).collect());
    {
        let shard = (((root_dev ^ root_stx.stx_ino) >> 4) as usize) & 63;
        visited_dirs[shard]
            .lock()
            .unwrap()
            .insert((root_dev, root_stx.stx_ino));
    }

    let (tx, rx) = channel::unbounded::<Option<WalkJob>>();
    let inflight = Arc::new(AtomicUsize::new(1));
    tx.send(Some(WalkJob {
        slot_id: 0,
        dev: root_dev,
        mtime_sec: root_stx.stx_mtime.tv_sec,
        full_path: root_path.to_path_buf(),
    }))
    .unwrap();

    let num_workers = std::env::var("ZENFIND_BUILD_THREADS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .map(|n| n.clamp(1, 16))
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get().clamp(2, 16))
                .unwrap_or(8)
        });

    let mut worker_slots: Vec<Vec<(usize, DirSlot)>> =
        (0..num_workers).map(|_| Vec::new()).collect();
    let skipped_paths: Mutex<Vec<String>> = Mutex::new(Vec::new());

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
            scope.spawn(move || {
                // Reusable per-worker scratch buffers (eliminates allocator slack across millions of dirs).
                let mut dent_buf = vec![0u8; 64 * 1024];
                let mut path_buf = Vec::<u8>::with_capacity(512);
                let mut name_cstr = Vec::<u8>::with_capacity(260);
                let mut scratch_files = Vec::<RawEntry>::with_capacity(64);
                let mut scratch_names = Vec::<u8>::with_capacity(2048);

                while let Ok(Some(mut cur)) = rx.recv() {
                    while let Some(next_local) = scan_single_dir(
                        cur,
                        exclude_set,
                        exclude_parents,
                        &visited_dirs,
                        &next_slot,
                        local_out,
                        skipped_ref,
                        &tx,
                        &inflight,
                        progress,
                        &mut dent_buf,
                        &mut path_buf,
                        &mut name_cstr,
                        &mut scratch_files,
                        &mut scratch_names,
                    ) {
                        cur = next_local;
                    }
                    if inflight.fetch_sub(1, Ordering::AcqRel) == 1 {
                        for _ in 0..num_workers {
                            let _ = tx.send(None);
                        }
                    }
                }
            });
        }
        drop(tx);
    });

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
        opt_slots[0] = Some(DirSlot {
            name: root_path.as_os_str().as_bytes().to_vec(),
            mtime_sec: root_stx.stx_mtime.tv_sec,
            names: Vec::new(),
            files: Vec::new(),
            child_slot_ids: Vec::new(),
        });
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
fn scan_single_dir(
    job: WalkJob,
    exclude_set: &FxHashSet<Vec<u8>>,
    exclude_parents: &FxHashSet<Vec<u8>>,
    visited_dirs: &VisitedDirShards,
    next_slot: &AtomicUsize,
    local_out: &mut Vec<(usize, DirSlot)>,
    skipped_paths: &Mutex<Vec<String>>,
    tx: &channel::Sender<Option<WalkJob>>,
    inflight: &Arc<AtomicUsize>,
    progress: Option<&ScanProgress>,
    dent_buf: &mut [u8],
    path_buf: &mut Vec<u8>,
    name_cstr: &mut Vec<u8>,
    scratch_files: &mut Vec<RawEntry>,
    scratch_names: &mut Vec<u8>,
) -> Option<WalkJob> {
    let parent_dev = job.dev;
    let dir_bytes = job.full_path.as_os_str().as_bytes();
    let check_excludes = exclude_parents.contains(dir_bytes);
    name_cstr.clear();
    name_cstr.extend_from_slice(dir_bytes);
    name_cstr.push(0);

    let slot_name = if job.slot_id == 0 {
        dir_bytes.to_vec()
    } else {
        job.full_path
            .file_name()
            .map(|s| s.as_bytes().to_vec())
            .unwrap_or_default()
    };

    let dir_fd = unsafe {
        libc::open(
            name_cstr.as_ptr() as *const libc::c_char,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if dir_fd < 0 {
        if let Some(p) = progress {
            p.errors.fetch_add(1, Ordering::Relaxed);
        }
        local_out.push((
            job.slot_id,
            DirSlot {
                name: slot_name,
                mtime_sec: job.mtime_sec,
                names: Vec::new(),
                files: Vec::new(),
                child_slot_ids: Vec::new(),
            },
        ));
        return None;
    }

    scratch_files.clear();
    scratch_names.clear();
    let mut local_subdirs: Vec<(i64, u64, u64, PathBuf)> = Vec::new();
    let mut local_file_cnt = 0u64;
    let mut local_dir_cnt = 0u64;

    let dent_res = read_dirents64(dir_fd, dent_buf, |name, d_type, d_ino| {
        // Skip read-only Snapper / Timeshift Btrfs snapshot trees and ZenFind's own atomic temp files,
        // recording their paths so `zf-shim` delegates when a subtree contains an unindexed entry.
        if name == b".snapshots" || name == b"timeshift-btrfs" || is_zenfind_temp_name(name) {
            path_buf.clear();
            path_buf.extend_from_slice(dir_bytes);
            if dir_bytes != b"/" {
                path_buf.push(b'/');
            }
            path_buf.extend_from_slice(name);
            let skipped_str = String::from_utf8_lossy(path_buf).into_owned();
            if let Ok(mut guard) = skipped_paths.lock() {
                if guard.len() < 4_096 {
                    guard.push(skipped_str);
                } else {
                    let parent_str = String::from_utf8_lossy(dir_bytes).into_owned();
                    if !guard.iter().any(|p| p == &parent_str) {
                        guard.push(parent_str);
                    }
                }
            }
            return;
        }

        // Skip full-path exclusion checks on the 99.9%+ of directories with no excluded child.
        if check_excludes {
            path_buf.clear();
            path_buf.extend_from_slice(dir_bytes);
            if dir_bytes != b"/" {
                path_buf.push(b'/');
            }
            path_buf.extend_from_slice(name);
            if exclude_set.contains(path_buf.as_slice()) {
                return;
            }
        }

        // Single-hop `statx` relative to `dir_fd` — zero full-path VFS walk!
        name_cstr.clear();
        name_cstr.extend_from_slice(name);
        name_cstr.push(0);
        let mut stx: libc::statx = unsafe { std::mem::zeroed() };
        let stx_rc = unsafe {
            libc::statx(
                dir_fd,
                name_cstr.as_ptr() as *const libc::c_char,
                libc::AT_SYMLINK_NOFOLLOW | libc::AT_STATX_DONT_SYNC,
                libc::STATX_TYPE | libc::STATX_SIZE | libc::STATX_MTIME | libc::STATX_INO,
                &mut stx,
            )
        };

        let (is_dir, is_symlink, size, mtime_sec, ino, dev) = if stx_rc == 0 {
            let ftype = (stx.stx_mode as u32) & libc::S_IFMT;
            let dev = ((stx.stx_dev_major as u64) << 32) | (stx.stx_dev_minor as u64);
            (
                ftype == libc::S_IFDIR,
                ftype == libc::S_IFLNK,
                stx.stx_size,
                stx.stx_mtime.tv_sec,
                stx.stx_ino,
                dev,
            )
        } else {
            // Fallback to dirent d_type if statx is denied on a restricted entry.
            (
                d_type == libc::DT_DIR,
                d_type == libc::DT_LNK,
                0,
                0,
                d_ino,
                parent_dev,
            )
        };

        if is_dir {
            local_dir_cnt += 1;
        } else {
            local_file_cnt += 1;
        }

        if is_dir && !is_symlink {
            if !check_excludes {
                path_buf.clear();
                path_buf.extend_from_slice(dir_bytes);
                if dir_bytes != b"/" {
                    path_buf.push(b'/');
                }
                path_buf.extend_from_slice(name);
            }
            // Stay on the current filesystem device, EXCEPT allow descending into inline Btrfs
            // subvolumes (`ino == 256` on BTRFS_SUPER_MAGIC) that are not separately mounted roots!
            if dev != parent_dev {
                let allow_inline_btrfs =
                    ino == 256 && !exclude_set.contains(path_buf.as_slice()) && {
                        let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
                        let cpath = CString::new(path_buf.as_slice()).ok();
                        cpath.is_some_and(|cp| {
                            let ok = unsafe { libc::statfs(cp.as_ptr(), &mut sfs) == 0 };
                            #[allow(clippy::unnecessary_cast)]
                            let is_btrfs = (sfs.f_type as u64) == (libc::BTRFS_SUPER_MAGIC as u64);
                            ok && is_btrfs
                        })
                    };
                if !allow_inline_btrfs {
                    return;
                }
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

    unsafe { libc::close(dir_fd) };
    if let Some(p) = progress {
        if dent_res.is_err() {
            p.errors.fetch_add(1, Ordering::Relaxed);
        }
        if local_file_cnt > 0 {
            p.files.fetch_add(local_file_cnt, Ordering::Relaxed);
        }
        if local_dir_cnt > 0 {
            p.dirs.fetch_add(local_dir_cnt, Ordering::Relaxed);
        }
    }
    // Copy exact-sized slices so retained DirSlots carry zero excess Vec capacity slack.
    let exact_files = scratch_files.as_slice().to_vec();
    let exact_names = scratch_names.as_slice().to_vec();

    if !local_subdirs.is_empty() {
        local_subdirs.retain(|(_, dev, ino, _)| {
            let shard = (((*dev ^ *ino) >> 4) as usize) & 63;
            visited_dirs[shard].lock().unwrap().insert((*dev, *ino))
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
