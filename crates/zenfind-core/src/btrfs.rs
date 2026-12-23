//! Direct Btrfs B-tree reader (`BTRFS_IOC_TREE_SEARCH_V2`) — Linux's NTFS-MFT equivalent.
//!
//! When ZenFind's system daemon holds `CAP_SYS_ADMIN`, it reads `BTRFS_INODE_ITEM_KEY`
//! and `BTRFS_DIR_INDEX_KEY` straight out of each subvolume's B-tree in 1 MiB sequential
//! buffers, bypassing VFS path lookups, `openat`, and `statx`, and recording the highest
//! `transid` so restarts can catch up on offline changes in milliseconds.
//!
//! When running unprivileged (normal user mode), `try_scan_btrfs` returns `Ok(None)`
//! immediately so the caller transparently uses the parallel `getdents64` + `statx` walker.

use std::ffi::CString;
use std::io;
use std::os::fd::AsRawFd;
use std::path::Path;

use rustc_hash::FxHashMap;

use crate::scanner::{RawDirNode, RawEntry, ScanProgress};

const BTRFS_SUPER_MAGIC: u64 = 0x9123_683E;
const BTRFS_IOC_TREE_SEARCH_V2: libc::c_ulong = 0xC070_9411;
const BTRFS_INODE_ITEM_KEY: u32 = 1;
const BTRFS_DIR_INDEX_KEY: u32 = 96;
const BTRFS_ROOT_ITEM_KEY: u8 = 132;
const BTRFS_FIRST_FREE_OBJECTID: u64 = 256;
const BTRFS_FT_DIR: u8 = 2;
const BTRFS_FT_SYMLINK: u8 = 7;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct BtrfsSearchKey {
    tree_id: u64,
    min_objectid: u64,
    max_objectid: u64,
    min_offset: u64,
    max_offset: u64,
    min_transid: u64,
    max_transid: u64,
    min_type: u32,
    max_type: u32,
    nr_items: u32,
    unused: u32,
    unused1: u64,
    unused2: u64,
    unused3: u64,
    unused4: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct BtrfsSearchHeader {
    transid: u64,
    objectid: u64,
    offset: u64,
    item_type: u32,
    len: u32,
}

const _: () = assert!(std::mem::size_of::<BtrfsSearchKey>() == 104);
const _: () = assert!(std::mem::size_of::<BtrfsSearchHeader>() == 32);

pub fn is_btrfs_path(path: &Path) -> bool {
    let Ok(cpath) = CString::new(path.as_os_str().as_encoded_bytes()) else {
        return false;
    };
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(cpath.as_ptr(), &mut st) };
    rc == 0 && (st.f_type as u64) == BTRFS_SUPER_MAGIC
}

#[derive(Clone, Copy, Default)]
struct InodeMeta {
    size: u64,
    mtime_sec: i64,
}

struct ChildLink {
    child_ino: u64,
    is_dir: bool,
    is_symlink: bool,
    is_subvol_ref: bool,
    name: Vec<u8>,
}

pub struct BtrfsScanOutput {
    pub root: RawDirNode,
    pub max_transid: u64,
    pub subvol_mounts_to_recurse: Vec<String>,
    pub skipped_paths: Vec<String>,
}

/// Attempt a direct B-tree scan of a Btrfs mount point.
///
/// Returns `Ok(None)` if not Btrfs or lacking `CAP_SYS_ADMIN` (`EPERM` / `EACCES`).
pub fn try_scan_btrfs(
    mount_path: &Path,
    excluded_prefixes: &[String],
    progress: Option<&ScanProgress>,
) -> io::Result<Option<BtrfsScanOutput>> {
    if !is_btrfs_path(mount_path) {
        return Ok(None);
    }
    let dir_file = std::fs::File::open(mount_path)?;
    let fd = dir_file.as_raw_fd();

    // Critical safety check: BTRFS_IOC_TREE_SEARCH_V2 with tree_id=0 always walks the ENTIRE
    // containing subvolume from inode 256. Only use it when `mount_path` IS a subvolume root!
    let mut fstat_buf: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut fstat_buf) } != 0
        || fstat_buf.st_ino != BTRFS_FIRST_FREE_OBJECTID
    {
        return Ok(None);
    }

    // 1 MiB ioctl payload buffer (header 112 bytes + 1 MiB items), 8-byte aligned.
    const PAYLOAD_BYTES: usize = 1024 * 1024;
    const ARGS_HDR_BYTES: usize = 112;
    let mut raw_u64 = vec![0u64; (ARGS_HDR_BYTES + PAYLOAD_BYTES) / 8];
    let raw_buf: &mut [u8] = unsafe {
        std::slice::from_raw_parts_mut(raw_u64.as_mut_ptr() as *mut u8, raw_u64.len() * 8)
    };

    let mut inodes: FxHashMap<u64, InodeMeta> = FxHashMap::default();
    let mut children: FxHashMap<u64, Vec<ChildLink>> = FxHashMap::default();
    let mut max_transid: u64 = 0;

    let mut key = BtrfsSearchKey {
        tree_id: 0, // 0 = subvolume tree of `fd`
        min_objectid: BTRFS_FIRST_FREE_OBJECTID,
        max_objectid: u64::MAX,
        min_offset: 0,
        max_offset: u64::MAX,
        min_transid: 0,
        max_transid: u64::MAX,
        min_type: BTRFS_INODE_ITEM_KEY,
        max_type: BTRFS_DIR_INDEX_KEY,
        nr_items: u32::MAX,
        ..Default::default()
    };

    let mut first_call = true;
    loop {
        key.nr_items = u32::MAX;
        unsafe {
            std::ptr::write_unaligned(raw_buf.as_mut_ptr() as *mut BtrfsSearchKey, key);
            std::ptr::write_unaligned(
                raw_buf.as_mut_ptr().add(104) as *mut u64,
                PAYLOAD_BYTES as u64,
            );
        }

        #[allow(clippy::cast_possible_wrap, clippy::unnecessary_cast)]
        let rc = unsafe {
            libc::ioctl(
                fd,
                BTRFS_IOC_TREE_SEARCH_V2 as libc::Ioctl,
                raw_buf.as_mut_ptr(),
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if first_call
                && matches!(
                    err.raw_os_error(),
                    Some(libc::EPERM) | Some(libc::EACCES) | Some(libc::ENOTTY)
                )
            {
                return Ok(None);
            }
            return Err(err);
        }
        first_call = false;

        let out_key =
            unsafe { std::ptr::read_unaligned(raw_buf.as_ptr() as *const BtrfsSearchKey) };
        let nr_items = out_key.nr_items;
        if nr_items == 0 {
            // If we were draining the remainder of a single `objectid`, resume scanning subsequent objectids!
            if key.max_objectid < u64::MAX {
                key.min_objectid = key.max_objectid + 1;
                key.max_objectid = u64::MAX;
                key.min_type = BTRFS_INODE_ITEM_KEY;
                key.min_offset = 0;
                continue;
            }
            break;
        }

        let mut cursor = ARGS_HDR_BYTES;
        let mut last_obj = key.min_objectid;
        let mut last_type = key.min_type;
        let mut last_off = key.min_offset;

        for _ in 0..nr_items {
            if cursor + 32 > raw_buf.len() {
                break;
            }
            let hdr = unsafe {
                std::ptr::read_unaligned(raw_buf.as_ptr().add(cursor) as *const BtrfsSearchHeader)
            };
            cursor += 32;
            let item_len = hdr.len as usize;
            if cursor + item_len > raw_buf.len() {
                break;
            }
            let item = &raw_buf[cursor..cursor + item_len];
            cursor += item_len;

            if hdr.transid > max_transid {
                max_transid = hdr.transid;
            }
            last_obj = hdr.objectid;
            last_type = hdr.item_type;
            last_off = hdr.offset;

            if hdr.item_type == BTRFS_INODE_ITEM_KEY && item.len() >= 148 {
                let size = u64::from_le_bytes(item[16..24].try_into().unwrap());
                let mode = u32::from_le_bytes(item[52..56].try_into().unwrap());
                let mtime_sec = i64::from_le_bytes(item[136..144].try_into().unwrap());
                inodes.insert(hdr.objectid, InodeMeta { size, mtime_sec });
                if let Some(p) = progress {
                    p.record_entry((mode & libc::S_IFMT) == libc::S_IFDIR);
                }
            } else if hdr.item_type == BTRFS_DIR_INDEX_KEY && item.len() >= 30 {
                let child_obj = u64::from_le_bytes(item[0..8].try_into().unwrap());
                let child_key_type = item[8];
                let name_len = u16::from_le_bytes(item[27..29].try_into().unwrap()) as usize;
                // Mask off `BTRFS_FT_ENCRYPTED` (0x80) so fscrypt dirs/symlinks keep their real type.
                let ftype = item[29] & !0x80;
                if 30 + name_len <= item.len() && name_len > 0 {
                    let name = item[30..30 + name_len].to_vec();
                    let is_subvol_ref = child_key_type == BTRFS_ROOT_ITEM_KEY;
                    let is_dir = ftype == BTRFS_FT_DIR || is_subvol_ref;
                    let is_symlink = ftype == BTRFS_FT_SYMLINK;
                    children.entry(hdr.objectid).or_default().push(ChildLink {
                        child_ino: child_obj,
                        is_dir,
                        is_symlink,
                        is_subvol_ref,
                        name,
                    });
                }
            }
        }

        // Kernel `BTRFS_IOC_TREE_SEARCH_V2` applies `min_type`/`min_offset` as rectangular filters
        // across EVERY objectid in `[min_objectid, max_objectid]`. We only consume `INODE_ITEM` (1)
        // and `DIR_INDEX` (96): if the buffer filled on an intermediate key like `DIR_ITEM` (84, CRC32c
        // offset), jump straight to `(min_type = 96, min_offset = 0)` on `last_obj` so low-offset
        // `DIR_INDEX` entries (`2, 3, ...`) are NEVER filtered out by `min_offset = last_off + 1`!
        if last_type < BTRFS_DIR_INDEX_KEY {
            key.min_objectid = last_obj;
            key.max_objectid = last_obj;
            key.min_type = BTRFS_DIR_INDEX_KEY;
            key.min_offset = 0;
        } else if last_type == BTRFS_DIR_INDEX_KEY && last_off < u64::MAX {
            key.min_objectid = last_obj;
            key.max_objectid = last_obj;
            key.min_type = BTRFS_DIR_INDEX_KEY;
            key.min_offset = last_off + 1;
        } else if last_obj < u64::MAX {
            key.min_objectid = last_obj + 1;
            key.max_objectid = u64::MAX;
            key.min_type = BTRFS_INODE_ITEM_KEY;
            key.min_offset = 0;
        } else {
            break;
        }
    }

    let root_path_str = mount_path.to_string_lossy().to_string();
    let mut subvol_mounts_to_recurse = Vec::new();
    let mut skipped_paths = Vec::new();
    let excluded_with_slash: Vec<String> = excluded_prefixes
        .iter()
        .map(|ex| format!("{}/", ex.trim_end_matches('/')))
        .collect();
    let root_meta = inodes
        .get(&BTRFS_FIRST_FREE_OBJECTID)
        .copied()
        .unwrap_or_default();
    let root = build_dir_tree(
        BTRFS_FIRST_FREE_OBJECTID,
        root_path_str.as_bytes().to_vec(),
        &root_path_str,
        root_meta,
        &inodes,
        &mut children,
        excluded_prefixes,
        &excluded_with_slash,
        &mut subvol_mounts_to_recurse,
        &mut skipped_paths,
        0,
    );

    Ok(Some(BtrfsScanOutput {
        root,
        max_transid,
        subvol_mounts_to_recurse,
        skipped_paths,
    }))
}

const MAX_DIR_DEPTH: usize = 4_096;

#[allow(clippy::too_many_arguments)]
fn build_dir_tree(
    dir_ino: u64,
    dir_name: Vec<u8>,
    full_path: &str,
    meta: InodeMeta,
    inodes: &FxHashMap<u64, InodeMeta>,
    children: &mut FxHashMap<u64, Vec<ChildLink>>,
    excluded_prefixes: &[String],
    excluded_with_slash: &[String],
    subvol_mounts: &mut Vec<String>,
    skipped_paths: &mut Vec<String>,
    depth: usize,
) -> RawDirNode {
    let mut files = Vec::new();
    let mut names = Vec::new();
    let mut subdirs = Vec::new();

    if depth < MAX_DIR_DEPTH
        && let Some(links) = children.remove(&dir_ino)
    {
        for link in links {
            if link.name == b".snapshots"
                || link.name == b"timeshift-btrfs"
                || crate::scanner::is_zenfind_temp_name(&link.name)
            {
                let child_name_str = String::from_utf8_lossy(&link.name);
                let skipped_full = if full_path == "/" {
                    format!("/{child_name_str}")
                } else {
                    format!("{full_path}/{child_name_str}")
                };
                if skipped_paths.len() < 4_096 {
                    skipped_paths.push(skipped_full);
                } else if !skipped_paths.iter().any(|p| p == full_path) {
                    skipped_paths.push(full_path.to_string());
                }
                continue;
            }
            if !link.is_dir && !link.is_subvol_ref && excluded_prefixes.is_empty() {
                if let Ok(off) = u32::try_from(names.len()) {
                    let cmeta = inodes.get(&link.child_ino).copied().unwrap_or_default();
                    let nlen = link.name.len().min(u16::MAX as usize);
                    files.push(RawEntry {
                        size: cmeta.size,
                        mtime_u32: cmeta.mtime_sec.clamp(0, u32::MAX as i64) as u32,
                        name_off: off,
                        name_len: nlen as u16,
                        is_symlink: link.is_symlink,
                    });
                    names.extend_from_slice(&link.name[..nlen]);
                }
                continue;
            }
            let child_name_str = String::from_utf8_lossy(&link.name);
            let child_full = if full_path == "/" {
                format!("/{child_name_str}")
            } else {
                format!("{full_path}/{child_name_str}")
            };
            if excluded_prefixes.contains(&child_full)
                || excluded_with_slash
                    .iter()
                    .any(|ex| child_full.starts_with(ex))
            {
                continue;
            }
            if link.is_subvol_ref {
                subvol_mounts.push(child_full);
                continue;
            }
            let cmeta = inodes.get(&link.child_ino).copied().unwrap_or_default();
            if link.is_dir && !link.is_symlink {
                subdirs.push(build_dir_tree(
                    link.child_ino,
                    link.name,
                    &child_full,
                    cmeta,
                    inodes,
                    children,
                    excluded_prefixes,
                    excluded_with_slash,
                    subvol_mounts,
                    skipped_paths,
                    depth + 1,
                ));
            } else if let Ok(off) = u32::try_from(names.len()) {
                let nlen = link.name.len().min(u16::MAX as usize);
                files.push(RawEntry {
                    size: cmeta.size,
                    mtime_u32: cmeta.mtime_sec.clamp(0, u32::MAX as i64) as u32,
                    name_off: off,
                    name_len: nlen as u16,
                    is_symlink: link.is_symlink,
                });
                names.extend_from_slice(&link.name[..nlen]);
            }
        }
    }

    RawDirNode {
        name: dir_name,
        mtime_sec: meta.mtime_sec,
        names,
        files,
        subdirs,
    }
}
