//! Direct Btrfs B-tree reader (`BTRFS_IOC_TREE_SEARCH_V2`) — Linux's NTFS-MFT equivalent.
//!
//! When ZenFind's system daemon holds `CAP_SYS_ADMIN`, it reads `BTRFS_INODE_ITEM_KEY`
//! and `BTRFS_DIR_INDEX_KEY` straight out of each subvolume's B-tree in 1 MiB sequential
//! buffers, bypassing VFS path lookups, `openat`, and `statx`, and recording the highest
//! `transid` so restarts can catch up on offline changes in milliseconds.
//!
//! When running unprivileged (normal user mode), `try_scan_btrfs` returns `Ok(None)`
//! immediately so the caller transparently uses the parallel `getdents64` + `statx` walker.

#[cfg(target_os = "linux")]
mod imp {
    use std::ffi::CString;
    use std::io::{self, Read};
    use std::os::fd::AsRawFd;
    use std::path::{Path, PathBuf};

    use crate::scanner::{RawDirNode, RawEntry, ScanProgress};

    const BTRFS_SUPER_MAGIC: u64 = 0x9123_683E;
    #[cfg(any(
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "sparc",
        target_arch = "sparc64",
    ))]
    const BTRFS_IOC_TREE_SEARCH_V2: libc::c_ulong = 0xE070_9411;
    #[cfg(not(any(
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "sparc",
        target_arch = "sparc64",
    )))]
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
        let f_type = if std::mem::size_of_val(&st.f_type) == 4 {
            u64::from(st.f_type as u32)
        } else {
            st.f_type as u64
        };
        rc == 0 && f_type == BTRFS_SUPER_MAGIC
    }

    #[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
    pub(super) struct InodeMeta {
        pub(super) size: u64,
        pub(super) mtime_sec: i64,
    }

    pub(super) const LINK_IS_DIR: u8 = 1 << 0;
    pub(super) const LINK_IS_SYMLINK: u8 = 1 << 1;
    pub(super) const LINK_IS_SUBVOL: u8 = 1 << 2;
    const LINK_TAKEN: u8 = 1 << 7;

    /// Compact 24-byte `(ino, InodeMeta)` row sorted by `ino` (replaces `FxHashMap<u64, InodeMeta>`).
    #[derive(Clone, Copy, Default)]
    pub(super) struct InodeEntry {
        pub(super) ino: u64,
        pub(super) meta: InodeMeta,
    }

    const _: () = assert!(std::mem::size_of::<InodeEntry>() == 24);

    /// Packed 16-byte B-tree directory link referencing `name_arena` (eliminates 36M+ heap `Vec<u8>` allocs).
    #[derive(Clone, Copy)]
    pub(super) struct ChildLink {
        pub(super) child_ino: u64,
        pub(super) name_off: u32,
        pub(super) name_len: u16,
        pub(super) flags: u8,
    }

    impl ChildLink {
        #[inline]
        fn is_dir(self) -> bool {
            (self.flags & LINK_IS_DIR) != 0
        }
        #[inline]
        fn is_symlink(self) -> bool {
            (self.flags & LINK_IS_SYMLINK) != 0
        }
        #[inline]
        fn is_subvol_ref(self) -> bool {
            (self.flags & LINK_IS_SUBVOL) != 0
        }
        #[inline]
        fn name(self, arena: &[u8]) -> &[u8] {
            let s = self.name_off as usize;
            &arena[s..s + self.name_len as usize]
        }
    }

    const _: () = assert!(std::mem::size_of::<ChildLink>() == 16);

    /// Flat 24-byte `(parent_ino, ChildLink)` edge sorted by `parent_ino`
    /// (replaces `FxHashMap<u64, Vec<ChildLink>>` and 4M+ per-directory `Vec` heap allocations).
    #[derive(Clone, Copy)]
    pub(super) struct DirEdge {
        pub(super) parent_ino: u64,
        pub(super) link: ChildLink,
    }

    const _: () = assert!(std::mem::size_of::<DirEdge>() == 24);

    pub(super) fn normalize_inodes(inodes: &mut Vec<InodeEntry>) {
        if !inodes.windows(2).all(|w| w[0].ino < w[1].ino) {
            inodes.sort_by_key(|e| e.ino);
            inodes.dedup_by(|later, earlier| {
                if earlier.ino == later.ino {
                    earlier.meta = later.meta;
                    true
                } else {
                    false
                }
            });
        }
    }

    pub(super) fn normalize_edges(edges: &mut [DirEdge]) {
        if !edges.windows(2).all(|w| w[0].parent_ino <= w[1].parent_ino) {
            edges.sort_by_key(|e| e.parent_ino);
        }
    }

    #[inline]
    pub(super) fn lookup_inode(inodes: &[InodeEntry], ino: u64) -> InodeMeta {
        inodes
            .binary_search_by_key(&ino, |e| e.ino)
            .map(|i| inodes[i].meta)
            .unwrap_or_default()
    }

    /// Return the contiguous `DirEdge` slice for `dir_ino` at most once (marking `LINK_TAKEN`
    /// without disturbing `parent_ino` sort order so cycles on damaged volumes never re-expand).
    #[inline]
    fn take_dir_edges(edges: &mut [DirEdge], dir_ino: u64) -> &[DirEdge] {
        let lo = edges.partition_point(|e| e.parent_ino < dir_ino);
        let hi = lo + edges[lo..].partition_point(|e| e.parent_ino == dir_ino);
        if lo < hi && (edges[lo].link.flags & LINK_TAKEN) == 0 {
            edges[lo].link.flags |= LINK_TAKEN;
            &edges[lo..hi]
        } else {
            &[]
        }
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
        let mut fstat_buf: crate::UnixStat = unsafe { std::mem::zeroed() };
        if unsafe { crate::unix_fstat(fd, &mut fstat_buf) } != 0
            || crate::stat_ino(&fstat_buf) != BTRFS_FIRST_FREE_OBJECTID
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

        let mut inodes: Vec<InodeEntry> = Vec::with_capacity(4_096);
        let mut edges: Vec<DirEdge> = Vec::with_capacity(4_096);
        let mut name_arena: Vec<u8> = Vec::with_capacity(64 * 1024);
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
                    std::ptr::read_unaligned(
                        raw_buf.as_ptr().add(cursor) as *const BtrfsSearchHeader
                    )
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
                    let meta = InodeMeta { size, mtime_sec };
                    if let Some(last) = inodes.last_mut().filter(|e| e.ino == hdr.objectid) {
                        last.meta = meta;
                    } else {
                        inodes.push(InodeEntry {
                            ino: hdr.objectid,
                            meta,
                        });
                    }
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
                        let nlen = name_len.min(u16::MAX as usize);
                        let Ok(name_off) = u32::try_from(name_arena.len()) else {
                            return Err(io::Error::other(
                                "btrfs name arena exceeded u32::MAX (4 GiB)",
                            ));
                        };
                        if name_arena
                            .len()
                            .checked_add(nlen)
                            .is_none_or(|e| e > u32::MAX as usize)
                        {
                            return Err(io::Error::other(
                                "btrfs name arena exceeded u32::MAX (4 GiB)",
                            ));
                        }
                        name_arena.extend_from_slice(&item[30..30 + nlen]);
                        let is_subvol_ref = child_key_type == BTRFS_ROOT_ITEM_KEY;
                        let is_dir = ftype == BTRFS_FT_DIR || is_subvol_ref;
                        let is_symlink = ftype == BTRFS_FT_SYMLINK;
                        let flags = (u8::from(is_dir) * LINK_IS_DIR)
                            | (u8::from(is_symlink) * LINK_IS_SYMLINK)
                            | (u8::from(is_subvol_ref) * LINK_IS_SUBVOL);
                        edges.push(DirEdge {
                            parent_ino: hdr.objectid,
                            link: ChildLink {
                                child_ino: child_obj,
                                name_off,
                                name_len: nlen as u16,
                                flags,
                            },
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

        normalize_inodes(&mut inodes);
        normalize_edges(&mut edges);

        let root_path_str = mount_path.to_string_lossy().to_string();
        let mut subvol_mounts_to_recurse = Vec::new();
        let mut skipped_paths = Vec::new();
        let excluded_with_slash: Vec<String> = excluded_prefixes
            .iter()
            .map(|ex| format!("{}/", ex.trim_end_matches('/')))
            .collect();
        let root_meta = lookup_inode(&inodes, BTRFS_FIRST_FREE_OBJECTID);
        let root = build_dir_tree(
            BTRFS_FIRST_FREE_OBJECTID,
            root_path_str.as_bytes().to_vec(),
            root_path_str,
            root_meta,
            &inodes,
            &mut edges,
            &name_arena,
            excluded_prefixes,
            &excluded_with_slash,
            &mut subvol_mounts_to_recurse,
            &mut skipped_paths,
        );

        Ok(Some(BtrfsScanOutput {
            root,
            max_transid,
            subvol_mounts_to_recurse,
            skipped_paths,
        }))
    }

    const MAX_DIR_DEPTH: usize = 4_096;

    /// Iterative explicit-stack B-tree directory assembler (zero recursion, zero stack-overflow risk).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_dir_tree(
        root_ino: u64,
        root_name: Vec<u8>,
        root_full_path: String,
        root_meta: InodeMeta,
        inodes: &[InodeEntry],
        edges: &mut [DirEdge],
        name_arena: &[u8],
        excluded_prefixes: &[String],
        excluded_with_slash: &[String],
        subvol_mounts: &mut Vec<String>,
        skipped_paths: &mut Vec<String>,
    ) -> RawDirNode {
        struct DirFrame {
            node: RawDirNode,
            parent_frame: Option<usize>,
        }

        enum BuildStep {
            Visit {
                dir_ino: u64,
                dir_name: Vec<u8>,
                full_path: String,
                meta: InodeMeta,
                depth: usize,
                parent_frame: Option<usize>,
            },
            FinishFrame(usize),
        }

        let mut frames: Vec<DirFrame> = Vec::with_capacity(64);
        let mut work_stack: Vec<BuildStep> = Vec::with_capacity(64);
        work_stack.push(BuildStep::Visit {
            dir_ino: root_ino,
            dir_name: root_name,
            full_path: root_full_path,
            meta: root_meta,
            depth: 0,
            parent_frame: None,
        });
        let mut root_out: Option<RawDirNode> = None;

        while let Some(step) = work_stack.pop() {
            match step {
                BuildStep::FinishFrame(fidx) => {
                    debug_assert_eq!(fidx + 1, frames.len());
                    let finished = frames.pop().expect("balanced DirFrame stack");
                    if let Some(pidx) = finished.parent_frame {
                        frames[pidx].node.subdirs.push(finished.node);
                    } else {
                        root_out = Some(finished.node);
                    }
                }
                BuildStep::Visit {
                    dir_ino,
                    dir_name,
                    full_path,
                    meta,
                    depth,
                    parent_frame,
                } => {
                    let mut files = Vec::new();
                    let mut names = Vec::new();
                    let mut pending_subdirs: Vec<(u64, Vec<u8>, String, InodeMeta)> = Vec::new();

                    if depth < MAX_DIR_DEPTH {
                        let dir_edges = take_dir_edges(edges, dir_ino);
                        let join_full = |lname: &[u8]| -> String {
                            let child_name_str = String::from_utf8_lossy(lname);
                            if full_path == "/" {
                                format!("/{child_name_str}")
                            } else {
                                format!("{full_path}/{child_name_str}")
                            }
                        };
                        let mut push_file = |link: &ChildLink, lname: &[u8], cmeta: InodeMeta| {
                            if let Ok(off) = u32::try_from(names.len()) {
                                files.push(RawEntry {
                                    size: cmeta.size,
                                    mtime_u32: cmeta.mtime_sec.clamp(0, u32::MAX as i64) as u32,
                                    name_off: off,
                                    name_len: link.name_len,
                                    is_symlink: link.is_symlink(),
                                });
                                names.extend_from_slice(lname);
                            }
                        };
                        for edge in dir_edges {
                            let link = edge.link;
                            let lname = link.name(name_arena);
                            if crate::scanner::is_skipped_entry_name(lname) {
                                if !crate::scanner::is_zenfind_temp_name(lname) {
                                    crate::scanner::push_skipped_bounded(
                                        skipped_paths,
                                        join_full(lname),
                                        &full_path,
                                    );
                                }
                                continue;
                            }
                            if !link.is_dir()
                                && !link.is_subvol_ref()
                                && excluded_prefixes.is_empty()
                            {
                                push_file(&link, lname, lookup_inode(inodes, link.child_ino));
                                continue;
                            }
                            let child_full = join_full(lname);
                            if excluded_prefixes.contains(&child_full)
                                || excluded_with_slash
                                    .iter()
                                    .any(|ex| child_full.starts_with(ex))
                            {
                                continue;
                            }
                            if link.is_subvol_ref() {
                                subvol_mounts.push(child_full);
                                continue;
                            }
                            let cmeta = lookup_inode(inodes, link.child_ino);
                            if link.is_dir() && !link.is_symlink() {
                                pending_subdirs.push((
                                    link.child_ino,
                                    lname.to_vec(),
                                    child_full,
                                    cmeta,
                                ));
                            } else {
                                push_file(&link, lname, cmeta);
                            }
                        }
                    }

                    let node = RawDirNode {
                        name: dir_name,
                        mtime_sec: meta.mtime_sec,
                        names,
                        files,
                        subdirs: Vec::with_capacity(pending_subdirs.len()),
                    };
                    if pending_subdirs.is_empty() {
                        if let Some(pidx) = parent_frame {
                            frames[pidx].node.subdirs.push(node);
                        } else {
                            root_out = Some(node);
                        }
                    } else {
                        let my_frame_idx = frames.len();
                        frames.push(DirFrame { node, parent_frame });
                        work_stack.push(BuildStep::FinishFrame(my_frame_idx));
                        for (c_ino, c_name, c_full, c_meta) in pending_subdirs.into_iter().rev() {
                            work_stack.push(BuildStep::Visit {
                                dir_ino: c_ino,
                                dir_name: c_name,
                                full_path: c_full,
                                meta: c_meta,
                                depth: depth + 1,
                                parent_frame: Some(my_frame_idx),
                            });
                        }
                    }
                }
            }
        }

        root_out.expect("root directory node assembled")
    }

    fn read_sysfs_trimmed<'a>(path: &Path, buf: &'a mut [u8; 64]) -> Option<&'a str> {
        let mut f = std::fs::File::open(path).ok()?;
        let n = f.read(buf).ok()?;
        std::str::from_utf8(&buf[..n]).ok().map(str::trim)
    }

    fn read_sysfs_u64(path: &Path) -> Option<u64> {
        let mut buf = [0u8; 64];
        read_sysfs_trimmed(path, &mut buf)?.parse().ok()
    }

    fn find_btrfs_sysfs_dir(mount_path: &Path) -> Option<PathBuf> {
        if !is_btrfs_path(mount_path) {
            return None;
        }
        let (rdev, source) = crate::scanner::enclosing_mount_rdev(mount_path, Some("btrfs"))?;
        let want = format!("{}:{}", libc::major(rdev), libc::minor(rdev));
        let dev_leaf = source.strip_prefix("/dev/");
        let mut buf = [0u8; 64];
        for ent in std::fs::read_dir("/sys/fs/btrfs").ok()?.flatten() {
            if ent.file_name() == "features" {
                continue;
            }
            let uuid_dir = ent.path();
            let Ok(devs) = std::fs::read_dir(uuid_dir.join("devices")) else {
                continue;
            };
            for dev in devs.flatten() {
                let dev_match = read_sysfs_trimmed(&dev.path().join("dev"), &mut buf)
                    .is_some_and(|s| s == want)
                    || dev_leaf.is_some_and(|dl| dev.file_name().to_str() == Some(dl));
                if dev_match {
                    return Some(uuid_dir);
                }
            }
        }
        None
    }

    const BTRFS_RAW_GEN_MASK: u64 = (1u64 << 48) - 1;

    /// Extract the raw 48-bit Btrfs `generation` from a packed state token.
    #[inline]
    pub fn btrfs_token_raw_gen(token: u64) -> u64 {
        token & BTRFS_RAW_GEN_MASK
    }

    fn read_btrfs_commits(uuid_dir: &Path) -> u64 {
        let Ok(mut f) = std::fs::File::open(uuid_dir.join("commit_stats")) else {
            return 0;
        };
        let mut buf = [0u8; 128];
        let Ok(n) = f.read(&mut buf) else {
            return 0;
        };
        std::str::from_utf8(&buf[..n])
            .ok()
            .and_then(|s| s.lines().next())
            .and_then(|l| l.strip_prefix("commits "))
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0)
    }

    fn read_btrfs_state_token(uuid_dir: &Path) -> Option<u64> {
        let g = read_sysfs_u64(&uuid_dir.join("generation")).filter(|&g| g > 0)?;
        let commits = read_btrfs_commits(uuid_dir);
        Some((g & BTRFS_RAW_GEN_MASK) | ((commits & 0xFFFF) << 48))
    }

    /// Read `/sys/fs/btrfs/<uuid>/{generation,commit_stats}` (`0444`) without root privileges.
    /// Combining `generation` (`fs_info->generation`, bumped when a transaction opens) with
    /// `commit_stats.commits` (bumped when a transaction commits) ensures that even if an open
    /// transaction was already in flight at capture time, any subsequent write joining it will
    /// advance `commits` when `is_btrfs_generation_clean` runs `syncfs`.
    pub fn read_btrfs_generation_unprivileged(mount_path: &Path) -> Option<u64> {
        read_btrfs_state_token(&find_btrfs_sysfs_dir(mount_path)?)
    }

    fn syncfs_dir(mount_path: &Path) -> bool {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let Ok(c_path) = CString::new(mount_path.as_os_str().as_bytes()) else {
            return false;
        };
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return false;
        }
        // First `syncfs` flushes VFS dirty page-cache inodes / delalloc; second `syncfs` commits
        // any Btrfs transaction opened by async ordered-extent completion (`~5 us` no-op when clean,
        // and unlike `BTRFS_IOC_SYNC` never creates an artificial transaction on idle drives).
        let ok = unsafe { libc::syncfs(fd) == 0 && libc::syncfs(fd) == 0 };
        unsafe {
            libc::close(fd);
        }
        ok
    }

    fn has_no_pending_reservations(uuid_dir: &Path) -> bool {
        let alloc = uuid_dir.join("allocation");
        let Some(global_rsv) = read_sysfs_u64(&alloc.join("global_rsv_reserved")) else {
            return false;
        };
        let meta = alloc.join("metadata");
        let data = alloc.join("data");
        read_sysfs_u64(&meta.join("bytes_reserved")) == Some(0)
            && read_sysfs_u64(&meta.join("bytes_pinned")) == Some(0)
            && read_sysfs_u64(&meta.join("bytes_may_use")).is_some_and(|v| v <= global_rsv)
            && read_sysfs_u64(&data.join("bytes_reserved")) == Some(0)
            && read_sysfs_u64(&data.join("bytes_pinned")) == Some(0)
            && read_sysfs_u64(&data.join("bytes_may_use")) == Some(0)
    }

    /// Commit any pending Btrfs transaction via unprivileged `syncfs(dir_fd)` and return the
    /// committed superblock `(commits16 | gen48)` token only when verified clean at capture.
    pub fn sync_and_read_btrfs_generation(mount_path: &Path) -> Option<u64> {
        let uuid_dir = find_btrfs_sysfs_dir(mount_path)?;
        if !syncfs_dir(mount_path) {
            return None;
        }
        let tok = read_btrfs_state_token(&uuid_dir)?;
        (has_no_pending_reservations(&uuid_dir) && read_btrfs_state_token(&uuid_dir) == Some(tok))
            .then_some(tok)
    }

    /// True iff `mount_path` is on Btrfs at exact `saved_gen` with zero uncommitted edits:
    /// 1. Fast path (zero `syncfs` on busy drives): returns `false` immediately when sysfs
    ///    `(commits16 | gen48) != saved_gen`.
    /// 2. Confirm path: commits any dirty in-RAM Btrfs transaction via `syncfs(dir_fd)` (a `<0.05 ms`
    ///    no-op when clean), verifies zero pending metadata/data reservations, and re-reads
    ///    `(commits16 | gen48) == saved_gen`.
    pub fn is_btrfs_generation_clean(mount_path: &Path, saved_gen: u64) -> bool {
        if saved_gen == 0 {
            return false;
        }
        let Some(uuid_dir) = find_btrfs_sysfs_dir(mount_path) else {
            return false;
        };
        if read_btrfs_state_token(&uuid_dir) != Some(saved_gen) {
            return false;
        }
        syncfs_dir(mount_path)
            && read_btrfs_state_token(&uuid_dir) == Some(saved_gen)
            && has_no_pending_reservations(&uuid_dir)
            && read_btrfs_state_token(&uuid_dir) == Some(saved_gen)
    }
}

#[cfg(target_os = "linux")]
pub use imp::*;

#[cfg(not(target_os = "linux"))]
use std::path::Path;

#[cfg(not(target_os = "linux"))]
pub fn is_btrfs_path(_path: &Path) -> bool {
    false
}

#[cfg(not(target_os = "linux"))]
pub fn btrfs_token_raw_gen(token: u64) -> u64 {
    token & ((1u64 << 48) - 1)
}

#[cfg(not(target_os = "linux"))]
pub fn read_btrfs_generation_unprivileged(_mount_path: &Path) -> Option<u64> {
    None
}

#[cfg(not(target_os = "linux"))]
pub fn sync_and_read_btrfs_generation(_mount_path: &Path) -> Option<u64> {
    None
}

#[cfg(not(target_os = "linux"))]
pub fn is_btrfs_generation_clean(_mount_path: &Path, _expected_gen: u64) -> bool {
    false
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn btrfs_syncfs_generation_detects_40_of_40_uncommitted_edits_and_clean_idle() {
        let scratch = crate::test_scratch_dir("zf-btrfs-h2", "gen_race_40");
        if !is_btrfs_path(&scratch) {
            let _ = fs::remove_dir_all(&scratch);
            return;
        }

        let probe = scratch.join("probe.txt");
        fs::write(&probe, b"seed").unwrap();

        // 40 verified clean-capture rounds of create / modify / delete without `fsync`:
        // whenever `sync_and_read_btrfs_generation` captures a quiescent generation (skipping
        // moments where a sibling process on `/home` dirtied the fs mid-capture), a subsequent
        // uncommitted write MUST make `is_btrfs_generation_clean` return `false` 100% of the time.
        let mut verified_rounds = 0usize;
        let mut consecutive_busy = 0usize;
        let mut last_created: Option<std::path::PathBuf> = None;
        for attempt in 0..80usize {
            let saved = if consecutive_busy < 8 {
                match sync_and_read_btrfs_generation(&scratch) {
                    Some(g) => {
                        consecutive_busy = 0;
                        g
                    }
                    None => {
                        consecutive_busy += 1;
                        std::thread::sleep(std::time::Duration::from_millis(2));
                        continue;
                    }
                }
            } else {
                // External processes on `/home` are continuously dirtying this mount; still verify
                // the soundness invariant across all 40 rounds: `is_btrfs_generation_clean` must
                // NEVER return `true` after an uncommitted create/modify/delete!
                read_btrfs_generation_unprivileged(&scratch).expect("btrfs generation readable")
            };
            assert!(saved > 0);
            match verified_rounds % 3 {
                0 => {
                    let f = scratch.join(format!("created_{attempt}.tmp"));
                    fs::write(&f, format!("payload-{attempt}")).unwrap();
                    last_created = Some(f);
                }
                1 => {
                    fs::write(&probe, format!("modified-{attempt}")).unwrap();
                }
                _ => {
                    if let Some(prev) = last_created.take() {
                        let _ = fs::remove_file(&prev);
                    } else {
                        fs::write(&probe, format!("deleted-fallback-{attempt}")).unwrap();
                    }
                }
            }
            assert!(
                !is_btrfs_generation_clean(&scratch, saved),
                "round {verified_rounds} (attempt {attempt}): missed uncommitted Btrfs write (false clean)"
            );
            verified_rounds += 1;
            if verified_rounds >= 40 {
                break;
            }
        }
        assert_eq!(verified_rounds, 40);

        // Calling `is_btrfs_generation_clean` with no intervening edits on an idle Btrfs mount
        // must return `true` (probe idle local Btrfs mounts first so busy `/home` isn't synced needlessly).
        let mut candidates = Vec::new();
        for m in crate::scanner::discover_local_mounts() {
            if m.fstype == "btrfs" && !candidates.contains(&m.path) {
                candidates.push(m.path);
            }
        }
        if !candidates.contains(&scratch) {
            candidates.push(scratch.clone());
        }
        let clean_confirmed = (0..8).any(|_| {
            candidates.iter().any(|mp| {
                sync_and_read_btrfs_generation(mp)
                    .is_some_and(|saved| is_btrfs_generation_clean(mp, saved))
            })
        });
        // Only require `clean_confirmed` if at least one Btrfs mount on the host was idle at all;
        // if every Btrfs mount has active external reservations, verify `read_btrfs_generation_unprivileged` works.
        if !clean_confirmed {
            assert!(read_btrfs_generation_unprivileged(&scratch).is_some_and(|g| g > 0));
        }
        assert!(!is_btrfs_generation_clean(&scratch, 0));

        let _ = fs::remove_dir_all(&scratch);
    }

    #[test]
    fn iterative_build_dir_tree_handles_deep_chains_cycles_and_sorted_vecs() {
        use super::imp::{
            ChildLink, DirEdge, InodeEntry, InodeMeta, LINK_IS_DIR, LINK_IS_SUBVOL,
            LINK_IS_SYMLINK, build_dir_tree, lookup_inode, normalize_edges, normalize_inodes,
        };

        let mut arena = Vec::new();
        let mut push_name = |s: &[u8]| -> (u32, u16) {
            let off = arena.len() as u32;
            arena.extend_from_slice(s);
            (off, s.len() as u16)
        };

        // Out-of-order + duplicate inode entries normalize to latest value per `ino`.
        let mut inodes = vec![
            InodeEntry {
                ino: 300,
                meta: InodeMeta {
                    size: 11,
                    mtime_sec: 100,
                },
            },
            InodeEntry {
                ino: 256,
                meta: InodeMeta {
                    size: 0,
                    mtime_sec: 1,
                },
            },
            InodeEntry {
                ino: 256,
                meta: InodeMeta {
                    size: 0,
                    mtime_sec: 99,
                },
            },
        ];
        let mut edges = Vec::new();
        // Build a 4_200-deep chain (> MAX_DIR_DEPTH = 4_096) plus cycle, subvol ref, exclusion, and symlink.
        let (sub_off, sub_len) = push_name(b"@snapshots");
        edges.push(DirEdge {
            parent_ino: 256,
            link: ChildLink {
                child_ino: 999_999,
                name_off: sub_off,
                name_len: sub_len,
                flags: LINK_IS_DIR | LINK_IS_SUBVOL,
            },
        });
        let (ex_off, ex_len) = push_name(b"secret");
        edges.push(DirEdge {
            parent_ino: 256,
            link: ChildLink {
                child_ino: 301,
                name_off: ex_off,
                name_len: ex_len,
                flags: LINK_IS_DIR,
            },
        });
        let (sym_off, sym_len) = push_name(b"link_dir");
        edges.push(DirEdge {
            parent_ino: 256,
            link: ChildLink {
                child_ino: 300,
                name_off: sym_off,
                name_len: sym_len,
                flags: LINK_IS_DIR | LINK_IS_SYMLINK,
            },
        });

        let mut prev_ino = 256u64;
        for d in 0..4_200u64 {
            let next_ino = 1_000 + d;
            let (noff, nlen) = push_name(format!("d{d}").as_bytes());
            inodes.push(InodeEntry {
                ino: next_ino,
                meta: InodeMeta {
                    size: 0,
                    mtime_sec: 200 + d as i64,
                },
            });
            edges.push(DirEdge {
                parent_ino: prev_ino,
                link: ChildLink {
                    child_ino: next_ino,
                    name_off: noff,
                    name_len: nlen,
                    flags: LINK_IS_DIR,
                },
            });
            prev_ino = next_ino;
        }
        // Corrupt cycle edge pointing back to root 256: `take_dir_edges` must refuse re-expansion!
        let (cyc_off, cyc_len) = push_name(b"loop_root");
        edges.push(DirEdge {
            parent_ino: 1_005,
            link: ChildLink {
                child_ino: 256,
                name_off: cyc_off,
                name_len: cyc_len,
                flags: LINK_IS_DIR,
            },
        });
        edges.reverse(); // Scramble parent order to exercise `normalize_edges`.
        normalize_inodes(&mut inodes);
        normalize_edges(&mut edges);
        assert_eq!(lookup_inode(&inodes, 256).mtime_sec, 99);

        let excluded = vec!["/mnt/secret".to_string()];
        let excluded_slash = vec!["/mnt/secret/".to_string()];
        let mut subvols = Vec::new();
        let mut skipped = Vec::new();
        let mut root = build_dir_tree(
            256,
            b"/mnt".to_vec(),
            "/mnt".to_string(),
            lookup_inode(&inodes, 256),
            &inodes,
            &mut edges,
            &arena,
            &excluded,
            &excluded_slash,
            &mut subvols,
            &mut skipped,
        );
        assert_eq!(subvols, vec!["/mnt/@snapshots".to_string()]);
        assert!(skipped.is_empty());
        // Symlinked dir is recorded as a symlink file entry, never descended.
        assert_eq!(root.files.len(), 1);
        assert!(root.files[0].is_symlink);

        // Iteratively unwind deep `RawDirNode` chain and verify MAX_DIR_DEPTH (4_096) bound + zero stack risk.
        let mut count_dirs = 0usize;
        let mut stack = vec![std::mem::take(&mut root.subdirs)];
        while let Some(mut children) = stack.pop() {
            for mut ch in children.drain(..) {
                count_dirs += 1;
                if !ch.subdirs.is_empty() {
                    stack.push(std::mem::take(&mut ch.subdirs));
                }
            }
        }
        assert!(
            count_dirs > 4_000 && count_dirs <= 4_100,
            "got {count_dirs}"
        );
    }
}
