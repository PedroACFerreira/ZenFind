//! Zero-copy memory-mapped index (`MmapIndex`), parallel sharded builder, and live delta overlay.

use std::cell::UnsafeCell;
use std::collections::{BTreeMap, Bound, btree_map};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::hash::Hasher;
use std::io::{self, BufWriter, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHasher};

use crate::format::{
    COL_BLOCK_SHIFT, COL_BLOCK_SIZE, ColBlock, DirRec, ENTRY_EXT_MAX, EntryRec, ExtSlot,
    HEADER_SIZE, INDEX_MAGIC, INDEX_VERSION, IndexHeader, LargeSizeRec, NAME_BLOCK_SHIFT,
    NAME_BLOCK_SIZE, NAME_META_MULTI_BIT, RootMeta, SectionSpan, TRIGRAM_EMPTY,
    TRIGRAM_FLAG_ELIDED, TRIGRAM_KEY_MASK, TrigramSlot, align8, decode_postings_range,
    encode_packed_u32_column, encode_postings, fx_checksum, hash_trigram, packed_col_get,
    read_varint, unpack_col_block, write_varint,
};
use crate::paths::ensure_private_dir;
use crate::scanner::{RawDirNode, ScannedRoot};
use crate::simd::pack_trigram;

/// Maximum entry count allowed so bit 31 stays reserved for `LIVE_BIT` / `NAME_META_MULTI_BIT`.
pub const MAX_INDEX_ENTRIES: u32 = (1 << 31) - 1;

struct RawMmap {
    ptr: *const u8,
    len: usize,
}

unsafe impl Send for RawMmap {}
unsafe impl Sync for RawMmap {}

impl Drop for RawMmap {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            unsafe {
                libc::munmap(self.ptr as *mut libc::c_void, self.len);
            }
        }
    }
}

impl RawMmap {
    fn open(path: &Path) -> io::Result<Self> {
        let cpath = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in index path"))?;
        let fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "index path is not a regular file",
            ));
        }
        let my_uid = unsafe { libc::geteuid() };
        let owner_uid = meta.uid();
        if owner_uid != my_uid && owner_uid != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to open index owned by another user",
            ));
        }

        let len = usize::try_from(meta.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "index exceeds address space")
        })?;
        if len < HEADER_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "index file truncated",
            ));
        }
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        // Keep the multi-GB index out of core dumps.
        unsafe {
            let _ = libc::madvise(ptr, len, libc::MADV_DONTDUMP);
        }
        Ok(Self {
            ptr: ptr as *const u8,
            len,
        })
    }

    #[inline(always)]
    fn bytes(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    fn advise_range(&self, sec: SectionSpan, advice: libc::c_int) {
        if sec.len == 0 {
            return;
        }
        let start = (sec.offset as usize) & !4095usize;
        let end = (sec.offset as usize)
            .saturating_add(sec.len as usize)
            .min(self.len);
        if end > start {
            unsafe {
                let _ = libc::madvise(
                    self.ptr.add(start) as *mut libc::c_void,
                    end - start,
                    advice,
                );
            }
        }
    }
}

/// Zero-copy read-only `MAP_PRIVATE` view of an immutable `.zfn` (`ZFNIDX03`) index file.
///
/// Safety invariant: `.zfn` files MUST always be replaced via atomic `rename` (never truncated
/// in place), so an open mapping never receives `SIGBUS`.
pub struct MmapIndex {
    mmap: RawMmap,
    pub path: PathBuf,
    pub header: IndexHeader,
    pub roots: Vec<RootMeta>,
    pub ext_names: Vec<String>,
    ext_lookup: FxHashMap<String, u16>,
}

fn validate_col_blocks(blocks: &[ColBlock], data: &[u8], entry_count: usize) -> io::Result<()> {
    if blocks.len() != entry_count.div_ceil(COL_BLOCK_SIZE) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupt packed column block count",
        ));
    }
    if entry_count > 0 && data.len() < 8 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupt packed column missing safety padding",
        ));
    }
    // Check first & last block in O(1) without faulting 7 MiB of block tables;
    // `packed_col_get` and `unpack_col_block` guard individual block bounds on read.
    for &bi in &[0usize, blocks.len().saturating_sub(1)] {
        if let Some(b) = blocks.get(bi) {
            if b.max_val < b.min_val {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "corrupt packed column block min > max",
                ));
            }
            let span = b.max_val - b.min_val;
            if span > 0 {
                let bw = (32 - span.leading_zeros()) as usize;
                let count = (entry_count - bi * COL_BLOCK_SIZE).min(COL_BLOCK_SIZE);
                let end = (b.data_off as usize)
                    .checked_add((count * bw).div_ceil(8))
                    .and_then(|e| e.checked_add(8));
                if end.is_none_or(|e| e > data.len()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "corrupt packed column data offset out of bounds",
                    ));
                }
            }
        }
    }
    Ok(())
}

impl MmapIndex {
    pub fn open(path: &Path) -> io::Result<Self> {
        let mmap = RawMmap::open(path)?;
        let bytes = mmap.bytes();
        let header = unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const IndexHeader) };
        if header.magic != INDEX_MAGIC || header.version != INDEX_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid or outdated ZenFind index header (run `zf --reindex`)",
            ));
        }

        let mut hdr_copy = header;
        hdr_copy.checksum = 0;
        let hdr_bytes = unsafe {
            std::slice::from_raw_parts((&hdr_copy as *const IndexHeader) as *const u8, HEADER_SIZE)
        };
        if fx_checksum(hdr_bytes) != header.checksum {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ZenFind index header checksum mismatch",
            ));
        }

        if header.entry_count > MAX_INDEX_ENTRIES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "index entry_count exceeds maximum supported entries",
            ));
        }

        for (sec, align) in [
            (header.roots_sec, 1u64),
            (header.entries_sec, 4),
            (header.dirs_sec, 4),
            (header.dir_bits_sec, 8),
            (header.dir_rank_super_sec, 4),
            (header.name_arena_sec, 1),
            (header.name_offs_sec, 4),
            (header.name_entry_meta_sec, 4),
            (header.name_postings_sec, 1),
            (header.ext_table_sec, 1),
            (header.size_blocks_sec, 4),
            (header.size_data_sec, 1),
            (header.large_sizes_sec, 8),
            (header.mtime_blocks_sec, 4),
            (header.mtime_data_sec, 1),
            (header.ext_index_sec, 8),
            (header.ext_postings_sec, 1),
            (header.trigram_table_sec, 8),
            (header.trigram_postings_sec, 1),
        ] {
            let end = sec
                .offset
                .checked_add(sec.len)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "section overflow"))?;
            if end as usize > bytes.len() || (sec.offset % align) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "corrupt index section bounds or alignment",
                ));
            }
        }

        let ec = header.entry_count as u64;
        let dc = header.dir_count as u64;
        let unc = header.unique_name_count as u64;
        let bc = header.trigram_bucket_count as u64;
        let dir_words = ec.div_ceil(64);
        let dir_supers = ec.div_ceil(512) + 1;
        let col_blocks = ec.div_ceil(COL_BLOCK_SIZE as u64);
        if header.entries_sec.len != ec * (std::mem::size_of::<EntryRec>() as u64)
            || header.dirs_sec.len != dc * (std::mem::size_of::<DirRec>() as u64)
            || header.dir_bits_sec.len != dir_words * 8
            || header.dir_rank_super_sec.len != dir_supers * 4
            || header.name_offs_sec.len != (unc + 1) * 4
            || header.name_entry_meta_sec.len != unc * 4
            || header.size_blocks_sec.len != col_blocks * (std::mem::size_of::<ColBlock>() as u64)
            || header.mtime_blocks_sec.len != col_blocks * (std::mem::size_of::<ColBlock>() as u64)
            || header.trigram_table_sec.len != bc * (std::mem::size_of::<TrigramSlot>() as u64)
            || (bc > 0 && !bc.is_power_of_two())
            || (header.large_sizes_sec.len % (std::mem::size_of::<LargeSizeRec>() as u64)) != 0
            || (header.ext_index_sec.len % (std::mem::size_of::<ExtSlot>() as u64)) != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt index header counts",
            ));
        }

        let roots: Vec<RootMeta> = serde_json::from_slice(section_slice(bytes, header.roots_sec))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        for r in &roots {
            if r.entry_id >= header.entry_count {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "corrupt index root entry_id out of bounds",
                ));
            }
        }

        let ext_names: Vec<String> =
            serde_json::from_slice(section_slice(bytes, header.ext_table_sec))
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let ext_slots_count = (header.ext_index_sec.len as usize) / std::mem::size_of::<ExtSlot>();
        if ext_names.len() != ext_slots_count || ext_names.len() > ENTRY_EXT_MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt extension table length mismatch",
            ));
        }
        let mut ext_lookup = FxHashMap::default();
        for (idx, name) in ext_names.iter().enumerate() {
            ext_lookup.insert(name.clone(), (idx + 1) as u16);
        }

        // Advise kernel that trigram & name-posting tables are random-access (avoids cold readahead waste).
        mmap.advise_range(header.trigram_table_sec, libc::MADV_RANDOM);
        mmap.advise_range(header.trigram_postings_sec, libc::MADV_RANDOM);
        mmap.advise_range(header.name_postings_sec, libc::MADV_RANDOM);

        let idx = Self {
            mmap,
            path: path.to_path_buf(),
            header,
            roots,
            ext_names,
            ext_lookup,
        };

        // Strict integrity checks so corrupt files can NEVER panic or OOB on reads!
        validate_col_blocks(idx.size_blocks(), idx.size_data(), idx.entry_count())?;
        validate_col_blocks(idx.mtime_blocks(), idx.mtime_data(), idx.entry_count())?;
        let noffs = idx.name_offs();
        if noffs.first().copied() != Some(0)
            || noffs.last().copied().unwrap_or(0) as usize > idx.name_arena().len()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt name_offs section",
            ));
        }
        if idx.entry_count() > 0
            && (idx.dirs().is_empty()
                || idx.dirs()[0].entry_id != 0
                || (idx.dir_bits()[0] & 1) == 0
                || idx.dir_rank_inclusive(header.entry_count - 1) != idx.dirs().len())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt directory rank/bitmap invariants",
            ));
        }

        Ok(idx)
    }

    /// Release clean file-backed page-cache mappings when the daemon is idle (`MADV_DONTNEED`).
    pub fn release_pages(&self) {
        if !self.mmap.ptr.is_null() && self.mmap.len > 0 {
            unsafe {
                libc::madvise(
                    self.mmap.ptr as *mut libc::c_void,
                    self.mmap.len,
                    libc::MADV_DONTNEED,
                );
            }
        }
    }

    #[inline(always)]
    pub fn file_size_bytes(&self) -> u64 {
        self.mmap.len as u64
    }

    #[inline(always)]
    pub fn entry_count(&self) -> usize {
        self.header.entry_count as usize
    }

    #[inline(always)]
    pub fn unique_name_count(&self) -> u32 {
        self.header.unique_name_count
    }

    #[inline(always)]
    fn typed_sec<T>(&self, sec: SectionSpan, len: usize) -> &[T] {
        let s = section_slice(self.mmap.bytes(), sec);
        unsafe { std::slice::from_raw_parts(s.as_ptr() as *const T, len) }
    }

    #[inline(always)]
    fn typed_sec_all<T>(&self, sec: SectionSpan) -> &[T] {
        let s = section_slice(self.mmap.bytes(), sec);
        unsafe {
            std::slice::from_raw_parts(s.as_ptr() as *const T, s.len() / std::mem::size_of::<T>())
        }
    }

    #[inline(always)]
    pub fn entries(&self) -> &[EntryRec] {
        self.typed_sec(self.header.entries_sec, self.entry_count())
    }

    #[inline(always)]
    pub fn dirs(&self) -> &[DirRec] {
        self.typed_sec(self.header.dirs_sec, self.header.dir_count as usize)
    }

    #[inline(always)]
    fn dir_bits(&self) -> &[u64] {
        self.typed_sec_all(self.header.dir_bits_sec)
    }

    #[inline(always)]
    fn dir_rank_super(&self) -> &[u32] {
        self.typed_sec_all(self.header.dir_rank_super_sec)
    }

    /// Count of directory entries in `0..=id` (O(1) via 512-entry superblocks + <=8 popcnts).
    #[inline(always)]
    pub fn dir_rank_inclusive(&self, id: u32) -> usize {
        let super_idx = (id as usize) >> 9;
        let mut r = self.dir_rank_super()[super_idx] as usize;
        let word_start = super_idx << 3;
        let word_idx = (id as usize) >> 6;
        let bits = self.dir_bits();
        for &w in &bits[word_start..word_idx] {
            r += w.count_ones() as usize;
        }
        let mask = u64::MAX >> (63 - (id & 63));
        r + (bits[word_idx] & mask).count_ones() as usize
    }

    /// Index into `self.dirs()` for a directory entry `dir_id` (requires `entries[dir_id].is_dir()`).
    #[inline(always)]
    pub fn dir_index_of(&self, dir_id: u32) -> usize {
        self.dir_rank_inclusive(dir_id) - 1
    }

    /// O(1) parent `EntryId` (`u32::MAX` for mount roots).
    /// Files inherit their parent from the nearest preceding directory in DFS preorder.
    #[inline(always)]
    pub fn parent_id_of(&self, id: u32) -> u32 {
        let rec = &self.entries()[id as usize];
        let rank = self.dir_rank_inclusive(id);
        let d = &self.dirs()[rank - 1];
        if rec.is_dir() {
            d.parent_id
        } else {
            d.entry_id
        }
    }

    /// O(1) exclusive DFS subtree end (`id + 1` for files, `dirs[dir_idx].subtree_end` for dirs).
    #[inline(always)]
    pub fn subtree_end_of(&self, id: u32) -> u32 {
        let rec = &self.entries()[id as usize];
        if !rec.is_dir() {
            id + 1
        } else {
            self.dirs()[self.dir_rank_inclusive(id) - 1].subtree_end
        }
    }

    #[inline(always)]
    pub fn name_arena(&self) -> &[u8] {
        section_slice(self.mmap.bytes(), self.header.name_arena_sec)
    }

    #[inline(always)]
    pub fn name_offs(&self) -> &[u32] {
        self.typed_sec(
            self.header.name_offs_sec,
            self.header.unique_name_count as usize + 1,
        )
    }

    #[inline(always)]
    pub fn name_entry_meta(&self) -> &[u32] {
        self.typed_sec(
            self.header.name_entry_meta_sec,
            self.header.unique_name_count as usize,
        )
    }

    #[inline(always)]
    pub fn name_postings(&self) -> &[u8] {
        section_slice(self.mmap.bytes(), self.header.name_postings_sec)
    }

    /// Expand all `EntryId`s having unique `name_id` within `[range_start, range_end)` into `out`.
    #[inline]
    pub fn expand_name_id_range(
        &self,
        name_id: u32,
        range_start: u32,
        range_end: u32,
        out: &mut Vec<u32>,
    ) {
        let Some(&meta) = self.name_entry_meta().get(name_id as usize) else {
            return;
        };
        if meta == u32::MAX {
            return;
        }
        if (meta & NAME_META_MULTI_BIT) == 0 {
            if meta >= range_start && meta < range_end {
                out.push(meta);
            }
            return;
        }
        let postings = self.name_postings();
        let mut pos = (meta & !NAME_META_MULTI_BIT) as usize;
        let Some(byte_len) = read_varint(postings, &mut pos) else {
            return;
        };
        let slice = Self::slice_postings(postings, pos as u32, byte_len);
        decode_postings_range(slice, range_start, range_end, out);
    }

    #[inline(always)]
    pub fn size_blocks(&self) -> &[ColBlock] {
        self.typed_sec_all(self.header.size_blocks_sec)
    }

    #[inline(always)]
    pub fn size_data(&self) -> &[u8] {
        section_slice(self.mmap.bytes(), self.header.size_data_sec)
    }

    #[inline(always)]
    pub fn large_sizes(&self) -> &[LargeSizeRec] {
        self.typed_sec_all(self.header.large_sizes_sec)
    }

    #[inline(always)]
    pub fn mtime_blocks(&self) -> &[ColBlock] {
        self.typed_sec_all(self.header.mtime_blocks_sec)
    }

    #[inline(always)]
    pub fn mtime_data(&self) -> &[u8] {
        section_slice(self.mmap.bytes(), self.header.mtime_data_sec)
    }

    /// Bounds-checked slice helper for trigram & extension posting blobs (never panics on corrupt `.zfn`).
    #[inline(always)]
    pub fn slice_postings(buf: &[u8], off: u32, len: u32) -> &[u8] {
        let start = off as usize;
        start
            .checked_add(len as usize)
            .and_then(|end| buf.get(start..end))
            .unwrap_or(&[])
    }

    #[inline(always)]
    pub fn size_u32_of(&self, id: u32) -> u32 {
        packed_col_get(self.size_blocks(), self.size_data(), id)
    }

    #[inline(always)]
    pub fn mtime_u32_of(&self, id: u32) -> u32 {
        packed_col_get(self.mtime_blocks(), self.mtime_data(), id)
    }

    #[inline(always)]
    pub fn unpack_size_block(&self, bi: usize, out: &mut [u32; COL_BLOCK_SIZE]) {
        let count = self
            .entry_count()
            .saturating_sub(bi << COL_BLOCK_SHIFT)
            .min(COL_BLOCK_SIZE);
        unpack_col_block(self.size_blocks(), self.size_data(), bi, count, out);
    }

    #[inline(always)]
    pub fn unpack_mtime_block(&self, bi: usize, out: &mut [u32; COL_BLOCK_SIZE]) {
        let count = self
            .entry_count()
            .saturating_sub(bi << COL_BLOCK_SHIFT)
            .min(COL_BLOCK_SIZE);
        unpack_col_block(self.mtime_blocks(), self.mtime_data(), bi, count, out);
    }

    #[inline(always)]
    pub fn size_of(&self, id: u32) -> u64 {
        let s = self.size_u32_of(id);
        if s != u32::MAX {
            s as u64
        } else {
            let ls = self.large_sizes();
            ls.binary_search_by_key(&id, |r| r.entry_id)
                .map(|idx| ls[idx].size)
                .unwrap_or(u32::MAX as u64)
        }
    }

    #[inline(always)]
    pub fn mtime_of(&self, id: u32) -> i64 {
        self.mtime_u32_of(id) as i64
    }

    #[inline(always)]
    pub fn ext_index(&self) -> &[ExtSlot] {
        self.typed_sec_all(self.header.ext_index_sec)
    }

    #[inline(always)]
    pub fn ext_postings(&self) -> &[u8] {
        section_slice(self.mmap.bytes(), self.header.ext_postings_sec)
    }

    #[inline(always)]
    pub fn lookup_ext_slot(&self, ext_id: u16) -> Option<ExtSlot> {
        ext_id
            .checked_sub(1)
            .and_then(|i| self.ext_index().get(i as usize).copied())
    }

    #[inline(always)]
    pub fn trigram_table(&self) -> &[TrigramSlot] {
        self.typed_sec(
            self.header.trigram_table_sec,
            self.header.trigram_bucket_count as usize,
        )
    }

    #[inline(always)]
    pub fn trigram_postings(&self) -> &[u8] {
        section_slice(self.mmap.bytes(), self.header.trigram_postings_sec)
    }

    #[inline(always)]
    pub fn name_bytes_by_id(&self, nid: u32) -> &[u8] {
        let offs = self.name_offs();
        let i = nid as usize;
        if i + 1 >= offs.len() {
            return &[];
        }
        let start = offs[i] as usize;
        let end = offs[i + 1] as usize;
        self.name_arena().get(start..end).unwrap_or(&[])
    }

    #[inline(always)]
    pub fn name_bytes(&self, id: u32) -> &[u8] {
        let Some(rec) = self.entries().get(id as usize) else {
            return &[];
        };
        self.name_bytes_by_id(rec.name_id)
    }

    #[inline(always)]
    pub fn name_len_of(&self, id: u32) -> usize {
        self.name_bytes(id).len()
    }

    #[inline]
    pub fn lookup_ext_id(&self, ext_lower: &str) -> Option<u16> {
        self.ext_lookup.get(ext_lower).copied()
    }

    #[inline(always)]
    pub fn ext_name(&self, ext_id: u16) -> Option<&str> {
        if ext_id == 0 {
            return None;
        }
        self.ext_names
            .get((ext_id - 1) as usize)
            .map(String::as_str)
    }

    /// Reconstruct an exact `ScannedRoot` from an existing indexed root `root_idx` without touching
    /// the filesystem. Used during background rescans to preserve entries on temporarily unplugged
    /// or unmounted drives while online drives catch up cleanly.
    pub fn extract_scanned_root(&self, root_idx: usize) -> Option<ScannedRoot> {
        let meta = self.roots.get(root_idx)?.clone();
        let root_id = meta.entry_id;
        let entries = self.entries();
        if (root_id as usize) >= entries.len() || !entries[root_id as usize].is_dir() {
            return None;
        }
        let root_end = self.subtree_end_of(root_id).min(entries.len() as u32);
        let dirs = self.dirs();
        let d_start = self.dir_index_of(root_id);
        let d_end = if root_end == 0 {
            0
        } else {
            self.dir_rank_inclusive(root_end - 1)
        };
        if d_end <= d_start || d_end > dirs.len() {
            return None;
        }
        let d_count = d_end - d_start;
        let mut nodes: Vec<Option<RawDirNode>> = (0..d_count).map(|_| None).collect();

        // Reverse DFS order visits every child directory strictly before its parent directory.
        for rel in (0..d_count).rev() {
            let d = &dirs[d_start + rel];
            let id = d.entry_id;
            let end = d.subtree_end.min(root_end);
            let mut names = Vec::new();
            let mut files = Vec::new();
            let mut subdirs = Vec::new();
            let mut cur = id + 1;
            while cur < end && !entries[cur as usize].is_dir() {
                let nm = self.name_bytes(cur);
                if let Ok(off) = u32::try_from(names.len()) {
                    let nlen = nm.len().min(u16::MAX as usize);
                    names.extend_from_slice(&nm[..nlen]);
                    files.push(crate::scanner::RawEntry {
                        size: self.size_of(cur),
                        mtime_u32: self.mtime_u32_of(cur),
                        name_off: off,
                        name_len: nlen as u16,
                        is_symlink: entries[cur as usize].is_symlink(),
                    });
                }
                cur += 1;
            }
            while cur < end {
                let sub_idx = self.dir_index_of(cur);
                let sub_rel = sub_idx.checked_sub(d_start)?;
                let sub_end = dirs.get(sub_idx)?.subtree_end.min(root_end).max(cur + 1);
                if let Some(child_node) = nodes.get_mut(sub_rel).and_then(Option::take) {
                    subdirs.push(child_node);
                }
                cur = sub_end;
            }
            nodes[rel] = Some(RawDirNode {
                name: self.name_bytes(id).to_vec(),
                mtime_sec: self.mtime_of(id),
                names,
                files,
                subdirs,
            });
        }

        Some(ScannedRoot {
            meta,
            tree: nodes.into_iter().next().flatten()?,
            started_unix_sec: 0,
        })
    }

    #[inline]
    pub fn lookup_trigram(&self, tri: u32) -> Option<TrigramSlot> {
        let table = self.trigram_table();
        if table.is_empty() {
            return None;
        }
        let mask = table.len() - 1;
        let mut idx = hash_trigram(tri) & mask;
        // Bounded probe loop guarantees termination even on a corrupt all-zero table.
        for _ in 0..table.len() {
            let slot = table[idx];
            if slot.key_and_flags == TRIGRAM_EMPTY {
                return None;
            }
            if (slot.key_and_flags & TRIGRAM_KEY_MASK) == tri {
                return Some(slot);
            }
            idx = (idx + 1) & mask;
        }
        None
    }

    #[inline]
    fn collect_ancestor_chain(
        &self,
        entry_id: u32,
        chain: &mut [u32; 64],
        overflow: &mut Vec<u32>,
    ) -> usize {
        let n = self.entries().len() as u32;
        let mut depth = 0usize;
        let mut cur = entry_id;
        while cur != u32::MAX && cur < n {
            if depth < chain.len() {
                chain[depth] = cur;
                depth += 1;
            } else if overflow.len() < 4096 {
                overflow.push(cur);
            } else {
                break;
            }
            let parent = self.parent_id_of(cur);
            if parent != u32::MAX && parent >= cur {
                break;
            }
            cur = parent;
        }
        depth
    }

    #[inline]
    fn walk_ancestor_names(&self, entry_id: u32, mut on_seg: impl FnMut(&[u8])) {
        let mut chain: [u32; 64] = [0; 64];
        let mut overflow: Vec<u32> = Vec::new();
        let depth = self.collect_ancestor_chain(entry_id, &mut chain, &mut overflow);
        for &id in overflow.iter().rev().chain(chain[..depth].iter().rev()) {
            on_seg(self.name_bytes(id));
        }
    }

    /// Reconstruct full UTF-8 path for `entry_id` into reusable `out` (cycle-safe & bounds-safe).
    pub fn reconstruct_path(&self, entry_id: u32, out: &mut String) {
        out.clear();
        self.walk_ancestor_names(entry_id, |s| {
            if !out.is_empty() && !out.ends_with('/') {
                out.push('/');
            }
            match std::str::from_utf8(s) {
                Ok(utf8) => out.push_str(utf8),
                Err(_) => out.push_str(&String::from_utf8_lossy(s)),
            }
        });
    }

    /// Reconstruct raw OS bytes of `entry_id` into reusable `out` (lossless for non-UTF-8 names).
    pub fn reconstruct_path_bytes(&self, entry_id: u32, out: &mut Vec<u8>) {
        out.clear();
        self.walk_ancestor_names(entry_id, |s| {
            if !out.is_empty() && !out.ends_with(b"/") {
                out.push(b'/');
            }
            out.extend_from_slice(s);
        });
    }

    fn clean_abs_bytes(raw_path: &[u8]) -> Option<std::borrow::Cow<'_, [u8]>> {
        if !raw_path.starts_with(b"/")
            || (raw_path.len() > 1 && raw_path.iter().all(|&b| b == b'/'))
        {
            return None;
        }
        let clean = raw_path == b"/"
            || (!raw_path.ends_with(b"/")
                && !raw_path
                    .split(|&b| b == b'/')
                    .skip(1)
                    .any(|s| s.is_empty() || s == b"." || s == b".."));
        if clean {
            return Some(std::borrow::Cow::Borrowed(raw_path));
        }
        let mut segs: Vec<&[u8]> = Vec::new();
        for part in raw_path.split(|&b| b == b'/') {
            match part {
                b"" | b"." => {}
                b".." => {
                    segs.pop();
                }
                s => segs.push(s),
            }
        }
        let mut buf = Vec::with_capacity(raw_path.len().max(1));
        if segs.is_empty() {
            buf.push(b'/');
        } else {
            for s in segs {
                buf.push(b'/');
                buf.extend_from_slice(s);
            }
        }
        Some(std::borrow::Cow::Owned(buf))
    }

    /// Normalize a directory path string (`~`, duplicate slashes, `.` / `..`, trailing slash).
    pub fn normalize_dir_path(raw_path: &str) -> Option<String> {
        let expanded = expand_tilde(raw_path);
        let cleaned = Self::clean_abs_bytes(expanded.as_bytes())?;
        Some(String::from_utf8(cleaned.into_owned()).expect("valid utf8"))
    }

    /// Resolve a raw-byte directory path (including non-UTF-8 Linux paths) to its base `EntryId`.
    pub fn resolve_dir_id_bytes(&self, raw_path: &[u8]) -> Option<u32> {
        let norm_cow = Self::clean_abs_bytes(raw_path)?;
        let norm: &[u8] = &norm_cow;

        let best_root = self
            .roots
            .iter()
            .filter(|r| crate::paths::bytes_is_under_root(norm, r.path.as_bytes()))
            .max_by_key(|r| r.path.len())?;

        let mut cur_id = best_root.entry_id;
        if norm == best_root.path.as_bytes() {
            return Some(cur_id);
        }
        let rel = if best_root.path == "/" {
            norm.strip_prefix(b"/").unwrap_or(&[])
        } else {
            norm.strip_prefix(best_root.path.as_bytes())
                .and_then(|s| s.strip_prefix(b"/"))
                .unwrap_or(&[])
        };
        let entries = self.entries();
        let n = entries.len() as u32;
        for component in rel.split(|&b| b == b'/').filter(|c| !c.is_empty()) {
            if (cur_id as usize) >= entries.len() {
                return None;
            }
            let end = self.subtree_end_of(cur_id).min(n);
            let child = self.first_subdir_child(cur_id, end);
            cur_id = self.find_subdir(cur_id, child, end, component)?;
        }
        Some(cur_id)
    }

    /// Resolve a directory path to its primary `EntryId` in O(depth * log(direct_subdirs)).
    #[inline]
    pub fn resolve_dir_id(&self, raw_path: &str) -> Option<u32> {
        let expanded = expand_tilde(raw_path);
        self.resolve_dir_id_bytes(expanded.as_bytes())
    }

    /// Resolve a scope directory into ALL `(scope_dir_id, range_start, range_end)` DFS intervals
    /// covering it, including separately mounted roots beneath it (e.g. `in:/` includes `/home` & drives!).
    pub fn resolve_scope_ranges(&self, raw_path: &str) -> Vec<(u32, u32, u32)> {
        let Some(norm) = Self::normalize_dir_path(raw_path) else {
            return Vec::new();
        };
        let entries = self.entries();
        let n = entries.len() as u32;
        let mut ranges: Vec<(u32, u32, u32)> = Vec::new();

        if let Some(dir_id) = self.resolve_dir_id(&norm) {
            let end = self.subtree_end_of(dir_id).min(n);
            if dir_id + 1 < end {
                ranges.push((dir_id, dir_id + 1, end));
            }
        }

        // Include any separate indexed root mounted strictly beneath `norm` (e.g. `/` -> `/home`, `/run/media/...`).
        for r in &self.roots {
            let is_under = if norm == "/" {
                r.path != "/"
            } else {
                r.path
                    .strip_prefix(&norm)
                    .is_some_and(|rest| rest.starts_with('/'))
            };
            if is_under && (r.entry_id as usize) < entries.len() {
                let end = self.subtree_end_of(r.entry_id).min(n);
                if r.entry_id < end {
                    ranges.push((r.entry_id, r.entry_id, end));
                }
            }
        }

        ranges.sort_unstable_by_key(|&(_, lo, _)| lo);
        ranges
    }

    /// O(1) first direct child subdirectory of `dir_id` via the DFS `dirs` table (zero binary search!).
    #[inline(always)]
    pub(crate) fn first_subdir_child(&self, dir_id: u32, end: u32) -> u32 {
        let dir_idx = self.dir_index_of(dir_id);
        let dirs = self.dirs();
        if dir_idx + 1 < dirs.len() {
            dirs[dir_idx + 1].entry_id.min(end)
        } else {
            end
        }
    }

    /// Look up a direct child (file or directory) of `dir_id` by exact byte name.
    /// Uses binary search over the case-insensitively sorted file run + subdir jump scan.
    pub fn find_direct_child(&self, dir_id: u32, name: &[u8]) -> Option<u32> {
        let entries = self.entries();
        let n = entries.len() as u32;
        if (dir_id as usize) >= entries.len() {
            return None;
        }
        let end = self.subtree_end_of(dir_id).min(n);
        let first_dir = self.first_subdir_child(dir_id, end);

        // 1. Binary search the sorted file run `[dir_id + 1, first_dir)` by `cmp_ascii_ci`.
        let mut lo = dir_id + 1;
        let mut hi = first_dir;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let nb = self.name_bytes(mid);
            match cmp_ascii_ci(nb, name) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => {
                    // Check exact byte match around equal case-folded neighbors.
                    if nb == name {
                        return Some(mid);
                    }
                    let mut k = mid;
                    while k > dir_id + 1
                        && cmp_ascii_ci(self.name_bytes(k - 1), name) == std::cmp::Ordering::Equal
                    {
                        k -= 1;
                        if self.name_bytes(k) == name {
                            return Some(k);
                        }
                    }
                    let mut r = mid + 1;
                    while r < first_dir
                        && cmp_ascii_ci(self.name_bytes(r), name) == std::cmp::Ordering::Equal
                    {
                        if self.name_bytes(r) == name {
                            return Some(r);
                        }
                        r += 1;
                    }
                    break;
                }
            }
        }

        self.find_subdir(dir_id, first_dir, end, name)
    }

    /// Binary search sorted direct subdirectory siblings in `[lo, end)`: probe any entry and climb
    /// to its direct child under `dir_id`, compare with `cmp_ascii_ci`, then scan case-only ties.
    fn find_subdir(&self, dir_id: u32, mut lo: u32, end: u32, name: &[u8]) -> Option<u32> {
        let mut hi = end;
        while lo < hi {
            let mut c = lo + (hi - lo) / 2;
            loop {
                let p = self.parent_id_of(c);
                if p == dir_id || p >= c {
                    break;
                }
                c = p;
            }
            if cmp_ascii_ci(self.name_bytes(c), name) == std::cmp::Ordering::Less {
                lo = self.subtree_end_of(c).max(c + 1);
            } else {
                hi = c;
            }
        }
        while lo < end {
            let nb = self.name_bytes(lo);
            if nb == name {
                return Some(lo);
            }
            if cmp_ascii_ci(nb, name) != std::cmp::Ordering::Equal {
                return None;
            }
            lo = self.subtree_end_of(lo).max(lo + 1);
        }
        None
    }

    /// Count direct children of directory `dir_id` via O(direct_subdirs) `subtree_end` jumps.
    #[inline]
    pub fn direct_child_count(&self, dir_id: u32) -> u32 {
        let (f, d) = self.direct_child_counts(dir_id);
        f + d
    }

    /// Return `(direct_file_count, direct_folder_count)` for directory `dir_id`.
    #[inline]
    pub fn direct_child_counts(&self, dir_id: u32) -> (u32, u32) {
        let entries = self.entries();
        let n = entries.len() as u32;
        if (dir_id as usize) >= entries.len() {
            return (0, 0);
        }
        let end = self.subtree_end_of(dir_id).min(n);
        let first_dir = self.first_subdir_child(dir_id, end);
        let files = first_dir.saturating_sub(dir_id + 1);
        let mut dirs = 0u32;
        let mut child = first_dir;
        while child < end {
            if entries[child as usize].is_dir() {
                dirs += 1;
            }
            let next = self.subtree_end_of(child).min(n);
            if next <= child {
                break;
            }
            child = next;
        }
        (files, dirs)
    }
}

pub fn expand_tilde(path: &str) -> String {
    if path == "~" {
        return std::env::var("HOME").unwrap_or_else(|_| "/".into());
    }
    if let Some(rest) = path.strip_prefix("~/")
        && let Ok(home) = std::env::var("HOME")
    {
        return format!("{}/{}", home.trim_end_matches('/'), rest);
    }
    path.to_string()
}

#[inline(always)]
fn section_slice(bytes: &[u8], sec: SectionSpan) -> &[u8] {
    let start = sec.offset as usize;
    let end = start.saturating_add(sec.len as usize);
    bytes.get(start..end).unwrap_or(&[])
}

/// Zero-allocation stack buffer for lowercase ASCII extensions (<= 16 bytes).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct ExtBuf {
    buf: [u8; 16],
    len: u8,
}

impl ExtBuf {
    #[inline(always)]
    fn as_str(&self) -> &str {
        // Guaranteed ASCII alphanumeric bytes.
        unsafe { std::str::from_utf8_unchecked(&self.buf[..self.len as usize]) }
    }
}

#[inline]
fn extract_ext_lower_buf(name: &[u8]) -> Option<ExtBuf> {
    let dot = memchr::memrchr(b'.', name)?;
    if dot == 0 || dot + 1 >= name.len() {
        return None;
    }
    let ext = &name[dot + 1..];
    if ext.len() > 16 || !ext.iter().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let mut buf = [0u8; 16];
    for (i, &b) in ext.iter().enumerate() {
        buf[i] = b.to_ascii_lowercase();
    }
    Some(ExtBuf {
        buf,
        len: ext.len() as u8,
    })
}

#[inline]
pub fn extract_ext_lower(name: &[u8]) -> Option<String> {
    extract_ext_lower_buf(name).map(|e| e.as_str().to_owned())
}

/// Truncate a filename slice to at most 255 bytes without splitting a UTF-8 codepoint.
#[inline]
fn clamp_name_255(name: &[u8]) -> &[u8] {
    if name.len() <= u8::MAX as usize {
        return name;
    }
    if let Ok(s) = std::str::from_utf8(name) {
        let mut cut = u8::MAX as usize;
        while cut > 0 && !s.is_char_boundary(cut) {
            cut -= 1;
        }
        &name[..cut]
    } else {
        &name[..u8::MAX as usize]
    }
}

/// RAII temp-file guard that unlinks `.zfn.tmp.<pid>` on early error returns.
struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }
    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = fs::remove_file(p);
        }
    }
}

/// Remove orphaned `<dest>.tmp.<dead_pid>.*` files left behind by a prior SIGKILL or power loss.
pub fn sweep_stale_temp_files(dest_path: &Path) {
    let Some(parent) = dest_path.parent() else {
        return;
    };
    let Some(base_name) = dest_path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let prefix = format!("{base_name}.tmp.");
    let Ok(rd) = fs::read_dir(parent) else {
        return;
    };
    for ent in rd.flatten() {
        let name = ent.file_name();
        let Some(ns) = name.to_str() else {
            continue;
        };
        let Some(rest) = ns.strip_prefix(&prefix) else {
            continue;
        };
        let pid_str = rest.split('.').next().unwrap_or("");
        if let Ok(pid) = pid_str.parse::<u32>()
            && pid > 0
            && !Path::new(&format!("/proc/{pid}")).exists()
        {
            let _ = fs::remove_file(ent.path());
        }
    }
}

static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

/// Build a DFS-preorder columnar `ZFNIDX02` index with parallel flatten, 4-KiB sharded interning,
/// and 4x128 counting-scatter trigram compression, then publish atomically (`0600`) to `dest_path`.
pub fn build_and_write_index(
    mut scanned: Vec<ScannedRoot>,
    dest_path: &Path,
) -> io::Result<MmapIndex> {
    if let Some(parent) = dest_path.parent() {
        ensure_private_dir(parent)?;
    }
    sweep_stale_temp_files(dest_path);
    let started_unix_sec = scanned
        .iter()
        .map(|s| s.started_unix_sec)
        .filter(|&t| t > 0)
        .min();

    // Pass 1: Linearize directories only (serial, ~0.3s on 4M dirs), assigning exact DFS ID ranges.
    let mut tasks: Vec<DirTask<'_>> = Vec::new();
    let mut cursor = 0u64;
    let mut total_name_bytes = 0usize;
    let mut root_ids = Vec::with_capacity(scanned.len());
    for sr in &mut scanned {
        root_ids.push(cursor as u32);
        let root_depth: u8 = if sr.meta.path == "/" {
            0
        } else {
            sr.meta.path.trim_matches('/').split('/').count().min(255) as u8
        };
        linearize_dirs(
            &mut sr.tree,
            u32::MAX,
            root_depth,
            &mut cursor,
            &mut total_name_bytes,
            &mut tasks,
        );
    }

    if cursor > MAX_INDEX_ENTRIES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("too many entries ({cursor} exceeds {MAX_INDEX_ENTRIES})"),
        ));
    }
    let total_entries = cursor as usize;
    let dir_count = tasks.len() as u32;

    // Parallel extension frequency count (zero String allocations via stack `ExtBuf`).
    let ext_counts: FxHashMap<ExtBuf, u32> = tasks
        .par_chunks(4_096)
        .fold(FxHashMap::default, |mut m: FxHashMap<ExtBuf, u32>, ts| {
            for t in ts {
                for f in t.files.iter() {
                    if let Some(e) = extract_ext_lower_buf(f.name(t.names)) {
                        *m.entry(e).or_insert(0) += 1;
                    }
                }
            }
            m
        })
        .reduce(FxHashMap::default, |a, b| {
            let (mut big, small) = if a.len() >= b.len() { (a, b) } else { (b, a) };
            for (k, v) in small {
                *big.entry(k).or_insert(0) += v;
            }
            big
        });

    let mut ext_vec: Vec<(ExtBuf, u32)> = ext_counts.into_iter().collect();
    ext_vec.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.as_str().cmp(b.0.as_str())));
    ext_vec.truncate(ENTRY_EXT_MAX as usize);
    let mut ext_map: FxHashMap<ExtBuf, u16> = FxHashMap::default();
    let mut ext_names: Vec<String> = Vec::with_capacity(ext_vec.len());
    let mut ext_freqs: Vec<u32> = Vec::with_capacity(ext_vec.len());
    for (idx, (eb, freq)) in ext_vec.into_iter().enumerate() {
        ext_map.insert(eb, (idx + 1) as u16);
        ext_names.push(eb.as_str().to_owned());
        ext_freqs.push(freq);
    }

    // Open temp `.zfn` upfront so each finished section streams straight to disk and frees RAM immediately!
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut tmp_os = dest_path.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}.{seq}", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);
    let _ = fs::remove_file(&tmp_path);
    let mut tmp_guard = TempFileGuard::new(tmp_path.clone());
    let out_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(&tmp_path)?;
    let mut w = BufWriter::with_capacity(1024 * 1024, out_file);
    w.write_all(&[0u8; HEADER_SIZE])?;
    let mut written = HEADER_SIZE as u64;

    fn write_sec(
        w: &mut BufWriter<File>,
        written: &mut u64,
        data: &[u8],
    ) -> io::Result<SectionSpan> {
        let aligned = align8(*written);
        if aligned > *written {
            w.write_all(&[0u8; 8][..(aligned - *written) as usize])?;
            *written = aligned;
        }
        let span = SectionSpan {
            offset: *written,
            len: data.len() as u64,
        };
        w.write_all(data)?;
        *written += data.len() as u64;
        Ok(span)
    }

    // Pass 2: Parallel flatten into 8-byte EntryRec + packed directory table with 1024-shard ParIntern.
    let dirs: Vec<DirRec> = tasks
        .iter()
        .map(|t| DirRec {
            entry_id: t.id,
            parent_id: t.parent,
            subtree_end: t.end,
        })
        .collect();
    let mut dir_bits = vec![0u64; total_entries.div_ceil(64)];
    for d in &dirs {
        let id = d.entry_id as usize;
        dir_bits[id >> 6] |= 1u64 << (id & 63);
    }
    let num_supers = total_entries.div_ceil(512) + 1;
    let mut dir_rank_super = vec![0u32; num_supers];
    let mut acc_dirs = 0u32;
    for (s, slot) in dir_rank_super.iter_mut().enumerate() {
        *slot = acc_dirs;
        let w_start = (s << 3).min(dir_bits.len());
        let w_end = (w_start + 8).min(dir_bits.len());
        for &wd in &dir_bits[w_start..w_end] {
            acc_dirs += wd.count_ones();
        }
    }
    let dirs_sec = write_sec(&mut w, &mut written, slice_as_bytes(&dirs))?;
    drop(dirs);
    let dir_bits_sec = write_sec(&mut w, &mut written, slice_as_bytes(&dir_bits))?;
    drop(dir_bits);
    let dir_rank_super_sec = write_sec(&mut w, &mut written, slice_as_bytes(&dir_rank_super))?;
    drop(dir_rank_super);

    let zero_entry = EntryRec {
        name_id: 0,
        flags: 0,
        depth: 0,
        _pad: 0,
    };
    let mut entries = vec![zero_entry; total_entries];
    let mut sizes_u32 = vec![0u32; total_entries];
    let mut mtimes_u32 = vec![0u32; total_entries];

    // Account for worst-case per-4KiB-block tail waste (~6.2% of `total_name_bytes` for 255-byte unique names)
    // plus stranded final blocks from each Rayon split group (`total_entries / 65536 + threads * 4 + 64`).
    let est_groups = total_entries.div_ceil(65_536);
    let arena_slack = (total_name_bytes / 12)
        .saturating_add((est_groups + rayon::current_num_threads().max(1) * 4 + 64) * INTERN_BLK);
    let arena_cap = total_name_bytes
        .checked_add(arena_slack)
        .filter(|&c| c <= u32::MAX as usize)
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "name_arena exceeds 4 GiB limit")
        })?;
    // SAFETY: `UnsafeCell<u8>` is `#[repr(transparent)]` with identical layout to `u8`, zero-initialized.
    let arena_box: Box<[UnsafeCell<u8>]> = {
        let raw_zero = vec![0u8; arena_cap].into_boxed_slice();
        let len = raw_zero.len();
        let ptr = Box::into_raw(raw_zero) as *mut u8 as *mut UnsafeCell<u8>;
        unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) }
    };

    let intern = ParIntern::new(&arena_box, total_entries);
    let mut groups = Vec::new();
    {
        let (mut e, mut s, mut m) = (&mut entries[..], &mut sizes_u32[..], &mut mtimes_u32[..]);
        let mut rest = &mut tasks[..];
        while !rest.is_empty() {
            let mut n = 0usize;
            let mut k = 0usize;
            while k < rest.len() && (k == 0 || n < 65_536) {
                n += 1 + rest[k].files.len();
                k += 1;
            }
            let (t, r2) = rest.split_at_mut(k);
            rest = r2;
            let (e1, e2) = e.split_at_mut(n);
            e = e2;
            let (s1, s2) = s.split_at_mut(n);
            s = s2;
            let (m1, m2) = m.split_at_mut(n);
            m = m2;
            groups.push((t, e1, s1, m1));
        }
    }

    let large_parts: io::Result<Vec<Vec<LargeSizeRec>>> = groups
        .into_par_iter()
        .map_init(
            || (0usize, 0usize),
            |blk, (ts, es, ss, ms)| {
                let mut lg = Vec::new();
                let mut i = 0usize;
                for t in ts.iter_mut() {
                    let id = t.id;
                    let nm = clamp_name_255(t.name);
                    let nid = intern.intern(nm, blk)?;
                    es[i] = EntryRec {
                        name_id: nid,
                        flags: EntryRec::pack_flags(
                            true,
                            false,
                            t.parent != u32::MAX && nm.first() == Some(&b'.'),
                            0,
                        ),
                        depth: t.depth,
                        _pad: 0,
                    };
                    ms[i] = t.mtime.clamp(0, u32::MAX as i64) as u32;
                    i += 1;

                    let mut files = std::mem::take(t.files);
                    let names = t.names;
                    files.sort_unstable_by(|a, b| cmp_sibling(a.name(names), b.name(names)));
                    let cd = t.depth.saturating_add(1);
                    for (k, f) in files.iter().enumerate() {
                        let full = f.name(names);
                        let c = clamp_name_255(full);
                        let fid = id + 1 + k as u32;
                        let ext = extract_ext_lower_buf(full)
                            .and_then(|e| ext_map.get(&e).copied())
                            .unwrap_or(0);
                        let fnid = intern.intern(c, blk)?;
                        es[i] = EntryRec {
                            name_id: fnid,
                            flags: EntryRec::pack_flags(
                                false,
                                f.is_symlink,
                                c.first() == Some(&b'.'),
                                ext,
                            ),
                            depth: cd,
                            _pad: 0,
                        };
                        if f.size < u32::MAX as u64 {
                            ss[i] = f.size as u32;
                        } else {
                            ss[i] = u32::MAX;
                            lg.push(LargeSizeRec {
                                entry_id: fid,
                                _pad: 0,
                                size: f.size,
                            });
                        }
                        ms[i] = f.mtime_u32;
                        i += 1;
                    }
                }
                Ok(lg)
            },
        )
        .collect();
    let large_sizes: Vec<LargeSizeRec> = large_parts?.into_iter().flatten().collect();
    let large_sizes_sec = write_sec(&mut w, &mut written, slice_as_bytes(&large_sizes))?;
    drop(large_sizes);

    let (spans, unique_name_count) = intern.into_spans();
    // SAFETY: `intern` is consumed so exclusive ownership of `arena_box` is restored; convert back to `Vec<u8>`.
    let raw_arena: Vec<u8> = {
        let len = arena_box.len();
        let ptr = Box::into_raw(arena_box) as *mut UnsafeCell<u8> as *mut u8;
        unsafe { Vec::from_raw_parts(ptr, len, len) }
    };

    drop(tasks);
    for (sr, rid) in scanned.iter_mut().zip(root_ids) {
        sr.meta.entry_id = rid;
    }
    let entry_count = entries.len() as u32;
    let roots_meta: Vec<RootMeta> = scanned.into_iter().map(|s| s.meta).collect();
    let roots_bytes = serde_json::to_vec(&roots_meta).map_err(io::Error::other)?;
    let roots_sec = write_sec(&mut w, &mut written, &roots_bytes)?;
    drop(roots_bytes);

    // Compact unique names tightly in `name_id` order (`0..unique_name_count`) — zero 4-KiB block waste!
    let exact_arena_bytes: usize = spans.iter().map(|&(_, len)| len as usize).sum();
    let mut name_arena = Vec::with_capacity(exact_arena_bytes);
    let mut name_offs = Vec::with_capacity(unique_name_count as usize + 1);
    for &(off, len) in &spans {
        name_offs.push(name_arena.len() as u32);
        let s = off as usize;
        name_arena.extend_from_slice(&raw_arena[s..s + len as usize]);
    }
    name_offs.push(name_arena.len() as u32);
    drop(spans);
    drop(raw_arena);

    // Bit-pack `sizes` and `mtimes` in parallel, streaming each packed column out before packing the next!
    let (size_blocks, size_data) = encode_packed_u32_column(&sizes_u32);
    drop(sizes_u32);
    let size_blocks_sec = write_sec(&mut w, &mut written, slice_as_bytes(&size_blocks))?;
    drop(size_blocks);
    let size_data_sec = write_sec(&mut w, &mut written, &size_data)?;
    drop(size_data);

    let (mtime_blocks, mtime_data) = encode_packed_u32_column(&mtimes_u32);
    drop(mtimes_u32);
    let mtime_blocks_sec = write_sec(&mut w, &mut written, slice_as_bytes(&mtime_blocks))?;
    drop(mtime_blocks);
    let mtime_data_sec = write_sec(&mut w, &mut written, &mtime_data)?;
    drop(mtime_data);

    #[cfg(target_env = "gnu")]
    unsafe {
        libc::malloc_trim(0);
    }

    // Pass 3A: Build inline-singleton `name_entry_meta` + compressed `name_postings`, stream & free!
    let (name_entry_meta, name_postings) = build_name_to_entries(&entries, unique_name_count)?;
    let name_entry_meta_sec = write_sec(&mut w, &mut written, slice_as_bytes(&name_entry_meta))?;
    drop(name_entry_meta);
    let name_postings_sec = write_sec(&mut w, &mut written, &name_postings)?;
    drop(name_postings);

    // Pass 3B: Build pre-sized compressed extension inverted index, then stream & free `entries` (296 MiB)!
    let mut ext_buckets: Vec<Vec<u32>> = ext_freqs
        .into_iter()
        .map(|f| Vec::with_capacity(f as usize))
        .collect();
    for (idx, rec) in entries.iter().enumerate() {
        let eid = rec.ext_id();
        if eid > 0 && !rec.is_dir() {
            ext_buckets[(eid - 1) as usize].push(idx as u32);
        }
    }
    let entries_sec = write_sec(&mut w, &mut written, slice_as_bytes(&entries))?;
    drop(entries);

    let encoded_exts: Vec<(u32, Vec<u8>)> = ext_buckets
        .into_par_iter()
        .map(|ids| {
            let df = ids.len() as u32;
            let mut blob = Vec::new();
            encode_postings(&ids, &mut blob);
            (df, blob)
        })
        .collect();

    let mut ext_index = Vec::with_capacity(encoded_exts.len());
    let mut ext_postings = Vec::with_capacity(encoded_exts.iter().map(|(_, b)| b.len()).sum());
    for (df, blob) in encoded_exts {
        let off = ext_postings.len();
        if off
            .checked_add(blob.len())
            .is_none_or(|end| end > u32::MAX as usize)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "extension postings exceed 4 GiB section limit",
            ));
        }
        ext_postings.extend_from_slice(&blob);
        ext_index.push(ExtSlot {
            posting_off: off as u32,
            posting_len: blob.len() as u32,
            doc_freq: df,
            _pad: 0,
        });
    }
    let ext_bytes = serde_json::to_vec(&ext_names).map_err(io::Error::other)?;
    drop(ext_names);
    let ext_table_sec = write_sec(&mut w, &mut written, &ext_bytes)?;
    drop(ext_bytes);
    let ext_index_sec = write_sec(&mut w, &mut written, slice_as_bytes(&ext_index))?;
    drop(ext_index);
    let ext_postings_sec = write_sec(&mut w, &mut written, &ext_postings)?;
    drop(ext_postings);

    #[cfg(target_env = "gnu")]
    unsafe {
        libc::malloc_trim(0);
    }

    // Pass 3C: Block-32 unique-name trigram index (runs with >600 MiB of earlier sections already freed!).
    let num_name_blocks = (unique_name_count as usize).div_ceil(NAME_BLOCK_SIZE) as u32;
    let stop_threshold = if num_name_blocks >= 4_096 {
        (num_name_blocks / 12).max(256)
    } else {
        u32::MAX
    };

    let (trigram_table, posting_chunks, total_posting_bytes) = build_unique_name_trigram_index(
        &name_arena,
        &name_offs,
        unique_name_count,
        stop_threshold,
    )?;
    let bucket_count = trigram_table.len();
    let name_arena_sec = write_sec(&mut w, &mut written, &name_arena)?;
    drop(name_arena);
    let name_offs_sec = write_sec(&mut w, &mut written, slice_as_bytes(&name_offs))?;
    drop(name_offs);
    let trigram_table_sec = write_sec(&mut w, &mut written, slice_as_bytes(&trigram_table))?;
    drop(trigram_table);

    let aligned_tri = align8(written);
    if aligned_tri > written {
        w.write_all(&[0u8; 8][..(aligned_tri - written) as usize])?;
    }
    let trigram_postings_sec = SectionSpan {
        offset: aligned_tri,
        len: total_posting_bytes as u64,
    };
    for chunk in &posting_chunks {
        w.write_all(chunk)?;
    }
    drop(posting_chunks);

    // What the index reflects is the disk as of the START of the scan.
    let built_unix_sec = started_unix_sec.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64)
    });

    let mut header = IndexHeader {
        magic: INDEX_MAGIC,
        version: INDEX_VERSION,
        flags: 1,
        entry_count,
        dir_count,
        root_count: roots_meta.len() as u32,
        unique_name_count,
        trigram_bucket_count: bucket_count as u32,
        _pad: 0,
        built_unix_sec,
        checksum: 0,
        roots_sec,
        entries_sec,
        dirs_sec,
        dir_bits_sec,
        dir_rank_super_sec,
        name_arena_sec,
        name_offs_sec,
        name_entry_meta_sec,
        name_postings_sec,
        ext_table_sec,
        size_blocks_sec,
        size_data_sec,
        large_sizes_sec,
        mtime_blocks_sec,
        mtime_data_sec,
        ext_index_sec,
        ext_postings_sec,
        trigram_table_sec,
        trigram_postings_sec,
    };
    let hdr_raw = unsafe {
        std::slice::from_raw_parts((&header as *const IndexHeader) as *const u8, HEADER_SIZE)
    };
    header.checksum = fx_checksum(hdr_raw);

    w.flush()?;
    let mut file = w.into_inner().map_err(|e| e.into_error())?;
    file.seek(SeekFrom::Start(0))?;
    let hdr_final = unsafe {
        std::slice::from_raw_parts((&header as *const IndexHeader) as *const u8, HEADER_SIZE)
    };
    file.write_all(hdr_final)?;
    file.sync_data()?;
    drop(file);

    fs::rename(&tmp_path, dest_path)?;
    tmp_guard.disarm();

    // Fsync parent directory so the atomic rename survives power loss.
    if let Some(parent) = dest_path.parent()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }

    #[cfg(target_env = "gnu")]
    unsafe {
        libc::malloc_trim(0);
    }

    MmapIndex::open(dest_path)
}

/// Build inline-singleton `name_entry_meta` + compressed `name_postings` mapping `name_id -> sorted entry_ids`.
/// Uses a single shared `slot` array (`first_id` for singletons, `multi_offset` for `>= 2` occurrences),
/// cutting peak RAM by 150 MiB on 13M unique names!
fn build_name_to_entries(
    entries: &[EntryRec],
    unique_name_count: u32,
) -> io::Result<(Vec<u32>, Vec<u8>)> {
    let unc = unique_name_count as usize;
    let mut counts = vec![0u32; unc];
    let mut slot = vec![u32::MAX; unc];
    for (id, rec) in entries.iter().enumerate() {
        let nid = rec.name_id as usize;
        if counts[nid] == 0 {
            slot[nid] = id as u32;
        }
        counts[nid] += 1;
    }

    let mut total_multi = 0usize;
    for nid in 0..unc {
        let c = counts[nid];
        if c >= 2 {
            slot[nid] = total_multi as u32;
            total_multi += c as usize;
        }
    }

    let mut multi_ids = vec![0u32; total_multi];
    for (id, rec) in entries.iter().enumerate() {
        let nid = rec.name_id as usize;
        if counts[nid] >= 2 {
            let pos = slot[nid] as usize;
            multi_ids[pos] = id as u32;
            slot[nid] = (pos + 1) as u32;
        }
    }
    for nid in 0..unc {
        let c = counts[nid];
        if c >= 2 {
            slot[nid] -= c;
        }
    }

    // Parallel chunk encoding of multi-occurrence `name_id` ranges!
    const NCH: usize = 65_536;
    type NameChunkOut = (Vec<(u32, u32)>, Vec<u8>);
    let chunk_results: Vec<NameChunkOut> = (0..unc)
        .step_by(NCH)
        .collect::<Vec<_>>()
        .into_par_iter()
        .map(|start| {
            let end = (start + NCH).min(unc);
            let mut local_meta = Vec::new();
            let mut blob = Vec::new();
            let mut tmp = Vec::new();
            for nid in start..end {
                let c = counts[nid] as usize;
                if c >= 2 {
                    let s = slot[nid] as usize;
                    tmp.clear();
                    encode_postings(&multi_ids[s..s + c], &mut tmp);
                    let off = blob.len() as u32;
                    write_varint(tmp.len() as u32, &mut blob);
                    blob.extend_from_slice(&tmp);
                    local_meta.push((nid as u32, off));
                }
            }
            (local_meta, blob)
        })
        .collect();
    drop(counts);
    drop(multi_ids);

    let total_blob_bytes: usize = chunk_results.iter().map(|(_, b)| b.len()).sum();
    if total_blob_bytes > (NAME_META_MULTI_BIT as usize - 1) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "name_postings section exceeds 2 GiB limit",
        ));
    }

    let mut postings = Vec::with_capacity(total_blob_bytes);
    for (local_meta, blob) in chunk_results {
        let base_off = postings.len() as u32;
        for (nid, off) in local_meta {
            slot[nid as usize] = NAME_META_MULTI_BIT | (base_off + off);
        }
        postings.extend_from_slice(&blob);
    }

    Ok((slot, postings))
}

#[inline]
fn for_each_entry_trigram<F: FnMut(u32)>(name: &[u8], mut emit: F) {
    if name.len() < 3 {
        return;
    }
    let mut seen = [0u32; 64];
    let mut seen_len = 0usize;
    let mut run = |bytes: &[u8]| {
        for w in bytes.windows(3) {
            let tri = pack_trigram(w[0], w[1], w[2]);
            if seen_len < seen.len() {
                if seen[..seen_len].contains(&tri) {
                    continue;
                }
                seen[seen_len] = tri;
                seen_len += 1;
            }
            emit(tri);
        }
    };
    run(name);
    if !name.is_ascii() {
        let folded = crate::query::fold_diacritics_ascii(name);
        if folded.len() >= 3 && folded.as_slice() != name {
            run(&folded);
        }
    }
}

/// Build block-32 unique-name trigram hash table and streamed posting chunks.
///
/// Posting IDs are `block_id = name_id >> 5` (32 unique names per block). Because 47M entries
/// compress to ~18M unique names and ~560K blocks, posting bytes shrink ~3x (765 MiB -> ~250 MiB)
/// and trigram build time & peak RAM drop ~4-5x while keeping query latency faster!
fn build_unique_name_trigram_index(
    name_arena: &[u8],
    name_offs: &[u32],
    unique_name_count: u32,
    stop_threshold: u32,
) -> io::Result<(Vec<TrigramSlot>, Vec<Vec<u8>>, usize)> {
    type EncodedShard = (Vec<(u32, u32, u32, u32, bool)>, Vec<u8>);
    let unc = unique_name_count as usize;
    let num_blocks = unc.div_ceil(NAME_BLOCK_SIZE);

    let encoded_shards: Vec<EncodedShard> = if num_blocks >= 4_096 {
        // Pass 1: exact per-trigram block_freq in one flat 64 MiB table (2^24 * 4 B).
        let counts: Vec<AtomicU32> = (0..(1usize << 24)).map(|_| AtomicU32::new(0)).collect();
        let blk_chunk = (num_blocks / 64).clamp(1_024, 32_768);
        (0..num_blocks)
            .into_par_iter()
            .step_by(blk_chunk)
            .for_each(|b_start| {
                let b_end = (b_start + blk_chunk).min(num_blocks);
                let mut block_tris: Vec<u32> = Vec::with_capacity(256);
                for b in b_start..b_end {
                    block_tris.clear();
                    let n_start = b << NAME_BLOCK_SHIFT;
                    let n_end = (n_start + NAME_BLOCK_SIZE).min(unc);
                    for nid in n_start..n_end {
                        let s = name_offs[nid] as usize;
                        let e = name_offs[nid + 1] as usize;
                        for_each_entry_trigram(&name_arena[s..e], |tri| block_tris.push(tri));
                    }
                    block_tris.sort_unstable();
                    block_tris.dedup();
                    for &tri in &block_tris {
                        counts[tri as usize].fetch_add(1, Ordering::Relaxed);
                    }
                }
            });

        let mut elided_meta: Vec<(u32, u32, u32, u32, bool)> = Vec::new();
        for (tri, c) in counts.iter().enumerate() {
            let df = c.load(Ordering::Relaxed);
            if df >= stop_threshold {
                elided_meta.push((tri as u32, 0, 0, df, true));
            }
        }

        // Pass 2: 2 batches x 128 shards; 2^17-block chunks pack `(16-bit rem_key | 16-bit offset)` or
        // 4 batches x 128 shards with 2^17-block chunks `(15-bit rem_key | 17-bit offset)` into 1 u32!
        const BB: usize = 2; // 4 batches
        const SB: usize = 7; // 128 shards/batch
        const CH: usize = 1 << 17; // 131,072 blocks/chunk
        let num_chunks = num_blocks.div_ceil(CH);
        let mut all_shards: Vec<EncodedShard> = Vec::with_capacity((1 << (BB + SB)) + 1);
        if !elided_meta.is_empty() {
            all_shards.push((elided_meta, Vec::new()));
        }

        for batch in 0..(1usize << BB) {
            let chunks: Vec<Vec<Vec<u32>>> = (0..num_chunks)
                .into_par_iter()
                .map(|ci| {
                    let b_start = ci * CH;
                    let b_end = (b_start + CH).min(num_blocks);
                    let mut local: Vec<Vec<u32>> =
                        (0..(1usize << SB)).map(|_| Vec::new()).collect();
                    let mut block_tris: Vec<u32> = Vec::with_capacity(256);
                    for b in b_start..b_end {
                        block_tris.clear();
                        let n_start = b << NAME_BLOCK_SHIFT;
                        let n_end = (n_start + NAME_BLOCK_SIZE).min(unc);
                        for nid in n_start..n_end {
                            let s = name_offs[nid] as usize;
                            let e = name_offs[nid + 1] as usize;
                            for_each_entry_trigram(&name_arena[s..e], |tri| {
                                let t = tri as usize;
                                if (t & ((1 << BB) - 1)) == batch
                                    && counts[t].load(Ordering::Relaxed) < stop_threshold
                                {
                                    block_tris.push(tri);
                                }
                            });
                        }
                        if block_tris.is_empty() {
                            continue;
                        }
                        block_tris.sort_unstable();
                        block_tris.dedup();
                        let off = (b - b_start) as u32;
                        for &tri in &block_tris {
                            let t = tri as usize;
                            let shard = (t >> BB) & ((1 << SB) - 1);
                            let rem_key = (t >> (BB + SB)) as u32;
                            local[shard].push((rem_key << 17) | off);
                        }
                    }
                    local
                })
                .collect();

            let enc: Vec<EncodedShard> = (0..(1usize << SB))
                .into_par_iter()
                .map(|s| {
                    let tri_of = |k: usize| (k << (BB + SB)) | (s << BB) | batch;
                    let mut offsets = vec![0u32; (1 << 15) + 1];
                    let mut total = 0u32;
                    for k in 0..(1usize << 15) {
                        offsets[k] = total;
                        let c = counts[tri_of(k)].load(Ordering::Relaxed);
                        if c < stop_threshold {
                            total += c;
                        }
                    }
                    offsets[1 << 15] = total;

                    let mut ids = vec![0u32; total as usize];
                    let mut cur = offsets.clone();
                    for (ci, chunk_shards) in chunks.iter().enumerate() {
                        let base_id = (ci * CH) as u32;
                        for &packed in &chunk_shards[s] {
                            let k = (packed >> 17) as usize;
                            let pos = cur[k] as usize;
                            ids[pos] = base_id + (packed & 0x1_FFFF);
                            cur[k] = (pos + 1) as u32;
                        }
                    }

                    let mut meta = Vec::new();
                    let mut blob = Vec::with_capacity((total as usize) + (total as usize) / 4);
                    for k in 0..(1usize << 15) {
                        let list = &ids[offsets[k] as usize..offsets[k + 1] as usize];
                        if list.is_empty() {
                            continue;
                        }
                        let off = blob.len() as u32;
                        encode_postings(list, &mut blob);
                        let len = (blob.len() as u32) - off;
                        meta.push((tri_of(k) as u32, off, len, list.len() as u32, false));
                    }
                    (meta, blob)
                })
                .collect();

            drop(chunks);
            all_shards.extend(enc);
            #[cfg(target_env = "gnu")]
            unsafe {
                libc::malloc_trim(0);
            }
        }
        drop(counts);
        all_shards
    } else {
        // Tiny index fast path (< 4k blocks, e.g. unit tests): zero 64 MiB allocation.
        let mut by_tri: FxHashMap<u32, Vec<u32>> = FxHashMap::default();
        for b in 0..num_blocks {
            let n_start = b << NAME_BLOCK_SHIFT;
            let n_end = (n_start + NAME_BLOCK_SIZE).min(unc);
            let bid = b as u32;
            for nid in n_start..n_end {
                let s = name_offs[nid] as usize;
                let e = name_offs[nid + 1] as usize;
                for_each_entry_trigram(&name_arena[s..e], |tri| {
                    let v = by_tri.entry(tri).or_default();
                    if v.last().copied() != Some(bid) {
                        v.push(bid);
                    }
                });
            }
        }
        let mut meta = Vec::with_capacity(by_tri.len());
        let mut blob = Vec::new();
        for (tri, ids) in by_tri {
            let df = ids.len() as u32;
            if df >= stop_threshold {
                meta.push((tri, 0, 0, df, true));
            } else {
                let off = blob.len() as u32;
                encode_postings(&ids, &mut blob);
                let len = (blob.len() as u32) - off;
                meta.push((tri, off, len, df, false));
            }
        }
        vec![(meta, blob)]
    };

    let unique_trigrams: usize = encoded_shards.iter().map(|(m, _)| m.len()).sum();
    let bucket_count = ((unique_trigrams * 10 / 6).max(16)).next_power_of_two();
    let mask = bucket_count - 1;
    let mut trigram_table = vec![TrigramSlot::default(); bucket_count];
    let total_posting_bytes: usize = encoded_shards.iter().map(|(_, b)| b.len()).sum();
    if total_posting_bytes > u32::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("trigram postings ({total_posting_bytes} B) exceed 4 GiB section limit"),
        ));
    }

    let mut posting_chunks: Vec<Vec<u8>> = Vec::with_capacity(encoded_shards.len());
    let mut cur_off: u32 = 0;

    for (meta, blob) in encoded_shards {
        let base_off = cur_off;
        for (tri, off, len, df, elided) in meta {
            let mut slot_idx = hash_trigram(tri) & mask;
            while trigram_table[slot_idx].key_and_flags != TRIGRAM_EMPTY {
                slot_idx = (slot_idx + 1) & mask;
            }
            trigram_table[slot_idx] = if elided {
                TrigramSlot {
                    key_and_flags: tri | TRIGRAM_FLAG_ELIDED,
                    posting_off: 0,
                    posting_len: 0,
                    doc_freq: df,
                }
            } else {
                TrigramSlot {
                    key_and_flags: tri,
                    posting_off: base_off + off,
                    posting_len: len,
                    doc_freq: df,
                }
            };
        }
        if !blob.is_empty() {
            cur_off += blob.len() as u32;
            posting_chunks.push(blob);
        }
    }

    Ok((trigram_table, posting_chunks, total_posting_bytes))
}

fn slice_as_bytes<T>(s: &[T]) -> &[u8] {
    unsafe { std::slice::from_raw_parts(s.as_ptr() as *const u8, std::mem::size_of_val(s)) }
}

const INTERN_BLK: usize = 4_096;

struct DirTask<'a> {
    name: &'a [u8],
    names: &'a [u8],
    files: &'a mut Vec<crate::scanner::RawEntry>,
    mtime: i64,
    id: u32,
    parent: u32,
    end: u32,
    depth: u8,
}

fn linearize_dirs<'a>(
    node: &'a mut RawDirNode,
    parent: u32,
    depth: u8,
    cursor: &mut u64,
    total_name_bytes: &mut usize,
    out: &mut Vec<DirTask<'a>>,
) {
    let id = *cursor as u32;
    *cursor += 1 + node.files.len() as u64;
    *total_name_bytes += clamp_name_255(&node.name).len() + node.names.len();
    let idx = out.len();
    let RawDirNode {
        name,
        names,
        files,
        subdirs,
        mtime_sec,
    } = node;
    subdirs.sort_unstable_by(|a, b| cmp_sibling(&a.name, &b.name));
    out.push(DirTask {
        name,
        names,
        files,
        mtime: *mtime_sec,
        id,
        parent,
        end: 0,
        depth,
    });
    let cd = depth.saturating_add(1);
    for sub in subdirs.iter_mut() {
        linearize_dirs(sub, id, cd, cursor, total_name_bytes, out);
    }
    out[idx].end = *cursor as u32;
}

#[derive(Clone, Copy)]
struct InternSlot {
    /// Byte offset inside raw `arena`, or `u32::MAX` when empty.
    off: u32,
    /// Assigned unique `name_id` (`1..unique_name_count`, `0` reserved for `""`).
    id: u32,
    /// Packed `((len as u32) << 24) | (24-bit hash tag)`.
    len_tag: u32,
}

impl InternSlot {
    const EMPTY: Self = Self {
        off: u32::MAX,
        id: 0,
        len_tag: 0,
    };
}

struct InternShard {
    slots: Vec<InternSlot>,
    occ: usize,
}

/// 1024-shard parallel exact filename interner assigning dense `name_id`s (`0` = `""`, `1..N`).
///
/// Safety invariant: each thread atomically claims disjoint `[blk.0, blk.1)` slices via `next.fetch_add`,
/// writes bytes ONLY into its own claimed range, and publishes the slot under `shards[s].lock()`
/// (Release -> Acquire) before any other thread can read those immutable bytes.
struct ParIntern<'a> {
    shards: Vec<Mutex<InternShard>>,
    arena: &'a [UnsafeCell<u8>],
    next: AtomicUsize,
    next_id: AtomicU32,
}

// SAFETY: Disjoint block writes + Release/Acquire publication via Mutex guarantee race-free immutable reads.
unsafe impl Sync for ParIntern<'_> {}

impl<'a> ParIntern<'a> {
    fn new(arena: &'a [UnsafeCell<u8>], total_entries: usize) -> Self {
        let init_slots = ((total_entries / 2048).clamp(16, 4_096)).next_power_of_two();
        Self {
            shards: (0..1024)
                .map(|_| {
                    Mutex::new(InternShard {
                        slots: vec![InternSlot::EMPTY; init_slots],
                        occ: 0,
                    })
                })
                .collect(),
            arena,
            next: AtomicUsize::new(0),
            next_id: AtomicU32::new(1), // 0 reserved for empty name ""
        }
    }

    /// Consume interner and return `(spans[name_id] = (raw_off, len), unique_name_count)`.
    fn into_spans(self) -> (Vec<(u32, u8)>, u32) {
        let count = self.next_id.into_inner();
        let mut spans = vec![(0u32, 0u8); count as usize];
        for shard_mu in self.shards {
            let shard = shard_mu.into_inner().unwrap();
            for s in shard.slots {
                if s.off != u32::MAX {
                    spans[s.id as usize] = (s.off, (s.len_tag >> 24) as u8);
                }
            }
        }
        (spans, count)
    }

    #[inline(always)]
    fn hash_bytes(b: &[u8]) -> u64 {
        let mut h = FxHasher::default();
        h.write(b);
        let x = h.finish();
        (x ^ (x >> 32)).wrapping_mul(0x9E37_79B9_7F4A_7C15)
    }

    /// SAFETY: `off..off + len` MUST have been previously written and published under a shard mutex.
    #[inline(always)]
    unsafe fn slice_published(&self, off: usize, len: usize) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.arena.as_ptr().add(off) as *const u8, len) }
    }

    #[inline]
    fn intern(&self, bytes: &[u8], blk: &mut (usize, usize)) -> io::Result<u32> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let h = Self::hash_bytes(bytes);
        let tag = ((h >> 40) & 0xFF_FFFF) as u32;
        let mut guard = self.shards[(h & 1023) as usize].lock().unwrap();
        let shard = &mut *guard;

        if shard.occ * 10 >= shard.slots.len() * 7 {
            let new_cap = shard.slots.len() * 2;
            let mut new_slots = vec![InternSlot::EMPTY; new_cap];
            for &s in &shard.slots {
                if s.off == u32::MAX {
                    continue;
                }
                let off = s.off as usize;
                let len = (s.len_tag >> 24) as usize;
                let hh = Self::hash_bytes(unsafe { self.slice_published(off, len) });
                let mut i = ((hh >> 10) as usize) & (new_cap - 1);
                while new_slots[i].off != u32::MAX {
                    i = (i + 1) & (new_cap - 1);
                }
                new_slots[i] = s;
            }
            shard.slots = new_slots;
        }

        let mask = shard.slots.len() - 1;
        let mut i = ((h >> 10) as usize) & mask;
        let len_tag = ((bytes.len() as u32) << 24) | tag;
        loop {
            let s = shard.slots[i];
            if s.off == u32::MAX {
                let len = bytes.len();
                if blk.0 + len > blk.1 {
                    let claim = INTERN_BLK.max(len);
                    let start = self.next.fetch_add(claim, Ordering::AcqRel);
                    let end = start.saturating_add(claim);
                    if end > self.arena.len() || end > u32::MAX as usize {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "name_arena capacity exceeded",
                        ));
                    }
                    blk.0 = start;
                    blk.1 = end;
                }
                let off = blk.0;
                // SAFETY: `off + len <= blk.1 <= self.arena.len()`, disjoint from all other blocks,
                // and derived from slice-wide `self.arena.as_ptr()` provenance (Stacked/Tree Borrows sound).
                unsafe {
                    let dst = (self.arena.as_ptr() as *mut u8).add(off);
                    std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, len);
                }
                blk.0 += len;
                let id = self.next_id.fetch_add(1, Ordering::Relaxed);
                shard.slots[i] = InternSlot {
                    off: off as u32,
                    id,
                    len_tag,
                };
                shard.occ += 1;
                return Ok(id);
            }
            if s.len_tag == len_tag
                && unsafe { self.slice_published(s.off as usize, bytes.len()) } == bytes
            {
                return Ok(s.id);
            }
            i = (i + 1) & mask;
        }
    }
}

pub(crate) use crate::simd::cmp_ascii_ci;

/// Total order of siblings in the index: `cmp_ascii_ci`, then bytes for names differing only by case.
#[inline]
pub(crate) fn cmp_sibling(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    cmp_ascii_ci(a, b).then_with(|| a.cmp(b))
}

/// Real-time entry added or modified since the last `.zfn` snapshot.
/// Compact 48-byte zero-extra-alloc live entry: stores ONE shared `Arc<str>` for `full_path`
/// (also used as the lookup-map key) and slices `parent_path()`, `name()`, and `ext_lower()`
/// directly out of `full_path` with zero extra heap allocations!
#[derive(Clone, Debug)]
pub struct LiveEntry {
    pub full_path: Arc<str>,
    pub size: u64,
    pub mtime_sec: i64,
    parent_len: u32,
    base_dir_id_raw: u32,
    ext_len: u8,
    ext_has_upper: bool,
    pub depth: u8,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub is_hidden: bool,
    pub alive: bool,
}

const _: () = assert!(std::mem::size_of::<LiveEntry>() == 48);

impl LiveEntry {
    #[inline(always)]
    pub fn parent_path(&self) -> &str {
        if self.parent_len == 0 {
            if self.full_path.starts_with('/') {
                "/"
            } else {
                ""
            }
        } else {
            &self.full_path[..self.parent_len as usize]
        }
    }

    #[inline(always)]
    pub fn name(&self) -> &str {
        let off = if self.parent_len > 0 {
            self.parent_len as usize + 1
        } else if self.full_path.len() > 1 && self.full_path.as_bytes()[0] == b'/' {
            1
        } else {
            0
        };
        &self.full_path[off..]
    }

    #[inline(always)]
    pub fn base_dir_id(&self) -> Option<u32> {
        (self.base_dir_id_raw != u32::MAX).then_some(self.base_dir_id_raw)
    }

    #[inline(always)]
    pub fn ext_eq(&self, lower: &str) -> bool {
        let elen = self.ext_len as usize;
        if elen != lower.len() || elen == 0 {
            return false;
        }
        let raw = &self.full_path[self.full_path.len() - elen..];
        if !self.ext_has_upper {
            raw == lower
        } else {
            raw.eq_ignore_ascii_case(lower)
        }
    }

    #[inline]
    pub fn ext_lower(&self) -> std::borrow::Cow<'_, str> {
        let elen = self.ext_len as usize;
        if elen == 0 {
            std::borrow::Cow::Borrowed("")
        } else {
            let raw = &self.full_path[self.full_path.len() - elen..];
            if !self.ext_has_upper {
                std::borrow::Cow::Borrowed(raw)
            } else {
                std::borrow::Cow::Owned(raw.to_ascii_lowercase())
            }
        }
    }
}

/// Promote sparse sorted `deleted_singles` to a dense 1-bit-per-entry bitmap only above this threshold
/// so normal live churn uses ~60 KiB instead of eagerly allocating a 5.6 MiB bitmap on the first delete!
const DELETE_BITMAP_THRESHOLD: usize = 65_536;

#[derive(Clone, Default)]
pub struct DeltaOverlay {
    /// Sorted, merged, non-overlapping deleted base directory subtrees `[start, end)`.
    pub deleted_ranges: Vec<(u32, u32)>,
    /// Sorted single-entry deletions while sparse (<= `DELETE_BITMAP_THRESHOLD`).
    deleted_singles: Vec<u32>,
    /// Dense 1-bit-per-base-entry bitmap promoted ONLY under heavy (>65K) single-entry deletion churn.
    deleted_bits: Vec<u64>,
    /// Exact deduplicated count of deleted base entries.
    deleted_exact: u64,
    /// Number of single-entry base deletions (for compaction dirty heuristic).
    single_deletes: usize,
    pub added: Vec<LiveEntry>,
    free_slots: Vec<usize>,
    /// O(1) running count of live entries (`le.alive == true`).
    pub alive_count: u64,
    /// Ordered live path -> `added` index map: supports both point lookups and zero-rebuild
    /// `O(log L + K)` subtree range scans without invalidating/resorting under heavy file churn.
    pub path_to_added: BTreeMap<Arc<str>, u32>,
    /// Live directories only (`alive && is_dir`), keeping `vouch_for` `O(log D_live)` instead of `O(L)`.
    pub live_dirs: BTreeMap<Arc<str>, u32>,
    pub live_events_total: u64,
    /// Some live name is not valid UTF-8, so its stored path is only an approximation.
    pub has_lossy_paths: bool,
    kids: std::sync::OnceLock<Arc<FxHashMap<Box<str>, Vec<u32>>>>,
    nonempty: std::sync::OnceLock<Arc<rustc_hash::FxHashSet<u32>>>,
}

pub struct SubtreeIter<'a>(Option<btree_map::Range<'a, Arc<str>, u32>>);

impl Iterator for SubtreeIter<'_> {
    type Item = u32;
    #[inline]
    fn next(&mut self) -> Option<u32> {
        self.0.as_mut()?.next().map(|(_, &idx)| idx)
    }
}

#[inline]
fn btree_subtree_range<'a>(
    map: &'a BTreeMap<Arc<str>, u32>,
    dir: &str,
) -> Option<btree_map::Range<'a, Arc<str>, u32>> {
    if dir.is_empty() || map.is_empty() {
        return None;
    }
    if dir == "/" {
        return Some(map.range::<str, _>((Bound::Excluded("/"), Bound::Unbounded)));
    }
    let t = dir.trim_end_matches('/');
    // `b'/' + 1 == b'0'`, so `[t/, t0)` is the exact half-open byte range of strict descendants!
    if t.len() < 510 {
        let mut lo_buf = [0u8; 512];
        let mut hi_buf = [0u8; 512];
        lo_buf[..t.len()].copy_from_slice(t.as_bytes());
        lo_buf[t.len()] = b'/';
        hi_buf[..t.len()].copy_from_slice(t.as_bytes());
        hi_buf[t.len()] = b'0';
        let lo = unsafe { std::str::from_utf8_unchecked(&lo_buf[..t.len() + 1]) };
        let hi = unsafe { std::str::from_utf8_unchecked(&hi_buf[..t.len() + 1]) };
        Some(map.range::<str, _>((Bound::Included(lo), Bound::Excluded(hi))))
    } else {
        let lo = format!("{t}/");
        let hi = format!("{t}0");
        Some(map.range::<str, _>((Bound::Included(lo.as_str()), Bound::Excluded(hi.as_str()))))
    }
}

impl DeltaOverlay {
    pub fn live_children_indices(&self, dir: &str) -> &[u32] {
        self.kids
            .get_or_init(|| {
                let mut m: FxHashMap<Box<str>, Vec<u32>> = FxHashMap::default();
                for (i, le) in self.added.iter().enumerate() {
                    if le.alive {
                        m.entry(le.parent_path().into()).or_default().push(i as u32);
                    }
                }
                Arc::new(m)
            })
            .get(dir)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn live_children(&self, dir: &str) -> impl Iterator<Item = &LiveEntry> {
        self.live_children_indices(dir)
            .iter()
            .map(|&i| &self.added[i as usize])
    }

    /// Zero-rebuild `O(log L + K)` iterator of `alive` indices strictly under `dir`.
    #[inline]
    pub fn live_in_subtree(&self, dir: &str) -> SubtreeIter<'_> {
        SubtreeIter(btree_subtree_range(&self.path_to_added, dir))
    }

    /// Zero-rebuild `O(log D_live + K)` iterator of live directory indices strictly under `dir`.
    #[inline]
    pub fn live_dirs_in_subtree(&self, dir: &str) -> SubtreeIter<'_> {
        SubtreeIter(btree_subtree_range(&self.live_dirs, dir))
    }

    pub fn live_nonempty(&self, base: &MmapIndex) -> &rustc_hash::FxHashSet<u32> {
        self.nonempty.get_or_init(|| {
            let mut last = String::new();
            let mut last_id = None;
            Arc::new(
                self.added
                    .iter()
                    .filter(|e| e.alive)
                    .filter_map(|e| {
                        if e.parent_path() != last {
                            last.clear();
                            last.push_str(e.parent_path());
                            last_id = base.resolve_dir_id(&last);
                        }
                        last_id
                    })
                    .collect(),
            )
        })
    }

    #[inline]
    fn invalidate_caches(&mut self) {
        self.kids.take();
        self.nonempty.take();
    }
    #[inline(always)]
    pub fn has_deletions(&self) -> bool {
        self.deleted_exact > 0
    }

    #[inline(always)]
    pub fn is_base_deleted(&self, id: u32) -> bool {
        if self.deleted_exact == 0 {
            return false;
        }
        if !self.deleted_bits.is_empty() {
            let word = (id as usize) >> 6;
            if let Some(&w) = self.deleted_bits.get(word) {
                return ((w >> (id & 63)) & 1) != 0;
            }
            return false;
        }
        if !self.deleted_ranges.is_empty() {
            let idx = self.deleted_ranges.partition_point(|&(lo, _)| lo <= id);
            if idx > 0 && id < self.deleted_ranges[idx - 1].1 {
                return true;
            }
        }
        !self.deleted_singles.is_empty() && self.deleted_singles.binary_search(&id).is_ok()
    }

    /// True ONLY if the entire subtree rooted at `dir_id` was actually removed (not merely touched).
    #[inline]
    pub fn is_subtree_deleted(&self, dir_id: u32) -> bool {
        if self.deleted_ranges.is_empty() {
            return false;
        }
        let idx = self.deleted_ranges.partition_point(|&(lo, _)| lo <= dir_id);
        idx > 0 && dir_id < self.deleted_ranges[idx - 1].1
    }

    /// True if ANY base entry in `[lo, hi)` is marked deleted (O(log D) while sparse, fast word scan if dense).
    #[inline]
    pub fn has_deletions_in_range(&self, lo: u32, hi: u32) -> bool {
        if self.deleted_exact == 0 || lo >= hi {
            return false;
        }
        if !self.deleted_ranges.is_empty() {
            let idx = self.deleted_ranges.partition_point(|&(_, end)| end <= lo);
            if idx < self.deleted_ranges.len() && self.deleted_ranges[idx].0 < hi {
                return true;
            }
        }
        if !self.deleted_bits.is_empty() {
            let end = hi.min((self.deleted_bits.len() * 64) as u32);
            if lo >= end {
                return false;
            }
            let w0 = (lo as usize) >> 6;
            let w1 = ((end - 1) as usize) >> 6;
            if w0 == w1 {
                let b0 = lo & 63;
                let b1 = (end - 1) & 63;
                let mask = (u64::MAX << b0) & (u64::MAX >> (63 - b1));
                return (self.deleted_bits[w0] & mask) != 0;
            }
            if (self.deleted_bits[w0] & (u64::MAX << (lo & 63))) != 0 {
                return true;
            }
            if self.deleted_bits[w0 + 1..w1].iter().any(|&w| w != 0) {
                return true;
            }
            let b1 = (end - 1) & 63;
            return (self.deleted_bits[w1] & (u64::MAX >> (63 - b1))) != 0;
        }
        let idx = self.deleted_singles.partition_point(|&id| id < lo);
        idx < self.deleted_singles.len() && self.deleted_singles[idx] < hi
    }

    #[inline(always)]
    pub fn deleted_approx_count(&self) -> u64 {
        self.deleted_exact
    }

    fn promote_to_bitmap(&mut self, entry_count: usize) {
        let words = entry_count.div_ceil(64);
        if self.deleted_bits.len() < words {
            self.deleted_bits.resize(words, 0);
        }
        self.deleted_exact = 0;
        let ranges = self.deleted_ranges.clone();
        for (lo, hi) in ranges {
            self.set_bits_range(lo, hi, entry_count);
        }
        for id in std::mem::take(&mut self.deleted_singles) {
            if (id as usize) < entry_count {
                let w = (id as usize) >> 6;
                let bit = 1u64 << (id & 63);
                if (self.deleted_bits[w] & bit) == 0 {
                    self.deleted_bits[w] |= bit;
                    self.deleted_exact += 1;
                }
            }
        }
    }

    fn set_bits_range(&mut self, lo: u32, hi: u32, entry_count: usize) {
        let hi = hi.min(entry_count as u32);
        let mut cur = lo as usize;
        let end = hi as usize;
        while cur < end && (cur & 63) != 0 {
            let w = cur >> 6;
            let bit = 1u64 << (cur & 63);
            if (self.deleted_bits[w] & bit) == 0 {
                self.deleted_bits[w] |= bit;
                self.deleted_exact += 1;
            }
            cur += 1;
        }
        while cur + 64 <= end {
            let w = cur >> 6;
            let prev = self.deleted_bits[w];
            if prev != u64::MAX {
                self.deleted_exact += (64 - prev.count_ones()) as u64;
                self.deleted_bits[w] = u64::MAX;
            }
            cur += 64;
        }
        while cur < end {
            let w = cur >> 6;
            let bit = 1u64 << (cur & 63);
            if (self.deleted_bits[w] & bit) == 0 {
                self.deleted_bits[w] |= bit;
                self.deleted_exact += 1;
            }
            cur += 1;
        }
    }

    fn mark_id_deleted(&mut self, id: u32, entry_count: usize) {
        if (id as usize) >= entry_count {
            return;
        }
        if !self.deleted_bits.is_empty() {
            let word = (id as usize) >> 6;
            let bit = 1u64 << (id & 63);
            if (self.deleted_bits[word] & bit) == 0 {
                self.deleted_bits[word] |= bit;
                self.deleted_exact += 1;
                self.single_deletes += 1;
            }
            return;
        }
        if self.is_subtree_deleted(id) {
            return;
        }
        match self.deleted_singles.binary_search(&id) {
            Ok(_) => {}
            Err(pos) => {
                self.deleted_singles.insert(pos, id);
                self.deleted_exact += 1;
                self.single_deletes += 1;
                if self.deleted_singles.len() > DELETE_BITMAP_THRESHOLD {
                    self.promote_to_bitmap(entry_count);
                }
            }
        }
    }

    fn mark_range_deleted(&mut self, lo: u32, hi: u32, entry_count: usize) {
        let hi = hi.min(entry_count as u32);
        if lo >= hi {
            return;
        }
        // Splice only the existing ranges that touch `[lo, hi)`.
        let i = self.deleted_ranges.partition_point(|&(_, b)| b < lo);
        let j = i + self.deleted_ranges[i..].partition_point(|&(a, _)| a <= hi);
        let (mut a, mut b, mut old) = (lo, hi, 0u64);
        for &(x, y) in &self.deleted_ranges[i..j] {
            a = a.min(x);
            b = b.max(y);
            old += (y - x) as u64;
        }
        self.deleted_ranges.splice(i..j, [(a, b)]);
        let grown = (b - a) as u64 - old;

        if !self.deleted_bits.is_empty() {
            self.set_bits_range(lo, hi, entry_count);
        } else {
            // Drop any single deletes now subsumed by `[lo, hi)` and recompute exact count cleanly.
            let lo_pos = self.deleted_singles.partition_point(|&x| x < lo);
            let hi_pos = self.deleted_singles.partition_point(|&x| x < hi);
            if lo_pos < hi_pos {
                self.deleted_singles.drain(lo_pos..hi_pos);
            }
            self.deleted_exact = self.deleted_exact + grown - (hi_pos - lo_pos) as u64;
        }
    }

    pub fn clear(&mut self) {
        self.invalidate_caches();
        self.deleted_ranges.clear();
        self.deleted_singles.clear();
        self.deleted_singles.shrink_to_fit();
        self.deleted_bits.clear();
        self.deleted_bits.shrink_to_fit();
        self.deleted_exact = 0;
        self.single_deletes = 0;
        self.added.clear();
        self.free_slots.clear();
        self.alive_count = 0;
        self.path_to_added.clear();
        self.live_dirs.clear();
    }

    #[inline]
    fn retire_live_slot(&mut self, idx: usize) {
        if self.added[idx].alive {
            self.invalidate_caches();
            self.added[idx].alive = false;
            self.alive_count = self.alive_count.saturating_sub(1);
            let p = self.added[idx].full_path.as_ref();
            self.path_to_added.remove(p);
            if self.added[idx].is_dir {
                self.live_dirs.remove(p);
            }
            self.free_slots.push(idx);
        }
    }

    /// Retire all live entries strictly beneath `dir` in `O(log L + K)` via `BTreeMap` range lookup.
    fn retire_live_subtree(&mut self, dir: &str) {
        if self.alive_count == 0 {
            return;
        }
        let victims: Vec<u32> = self.live_in_subtree(dir).collect();
        for idx in victims {
            self.retire_live_slot(idx as usize);
        }
    }

    /// Reclaim dead (`!alive`) temp-file churn if disk compaction failed.
    pub fn compact_dead_added(&mut self) {
        self.invalidate_caches();
        if self.added.len() as u64 == self.alive_count {
            return;
        }
        let old = std::mem::take(&mut self.added);
        self.free_slots.clear();
        self.path_to_added.clear();
        self.live_dirs.clear();
        self.alive_count = 0;
        for le in old {
            if le.alive {
                let idx = self.added.len() as u32;
                self.path_to_added.insert(Arc::clone(&le.full_path), idx);
                if le.is_dir {
                    self.live_dirs.insert(Arc::clone(&le.full_path), idx);
                }
                self.added.push(le);
                self.alive_count += 1;
            }
        }
    }
}

/// Atomic pairing of `MmapIndex` base and its matching `DeltaOverlay` (zero torn snapshots!).
pub struct LiveState {
    pub base: Arc<MmapIndex>,
    pub delta: Arc<DeltaOverlay>,
}

/// Thread-safe live index combining zero-copy mmap base + real-time delta overlay
/// plus an atomic rebuild journal so concurrent file events during compaction are never lost.
///
/// Lock ordering invariant: ALWAYS acquire `rebuild_journal` BEFORE `state.write()`!
/// Readers call `snapshot_state()` to clone two `Arc`s in ~10 ns and immediately drop the read lock,
/// so a slow query can NEVER stall live watcher writes or starve other readers.
pub struct LiveIndex {
    state: RwLock<LiveState>,
    rebuild_journal: Mutex<Option<Vec<(PathBuf, bool)>>>,
}

impl LiveIndex {
    pub fn new(base: MmapIndex) -> Self {
        Self {
            state: RwLock::new(LiveState {
                base: Arc::new(base),
                delta: Arc::new(DeltaOverlay::default()),
            }),
            rebuild_journal: Mutex::new(None),
        }
    }

    pub fn snapshot_base(&self) -> Arc<MmapIndex> {
        Arc::clone(&self.state.read().unwrap().base)
    }

    /// O(1) lock-free-duration snapshot of `(base, delta)` so queries never hold `RwLockReadGuard` while running.
    pub fn snapshot_state(&self) -> (Arc<MmapIndex>, Arc<DeltaOverlay>) {
        let st = self.state.read().unwrap();
        (Arc::clone(&st.base), Arc::clone(&st.delta))
    }

    pub fn read_state(&self) -> RwLockReadGuard<'_, LiveState> {
        self.state.read().unwrap()
    }

    /// Begin recording live file events into the rebuild journal before `scan_roots` starts.
    pub fn begin_rebuild(&self) {
        let mut j = self.rebuild_journal.lock().unwrap();
        *j = Some(Vec::new());
    }

    /// Atomically install `new_base` with ALL events recorded during scan AND replay.
    ///
    /// Keeps the rebuild journal armed while staging `new_delta` and statting paths OUTSIDE locks,
    /// draining in a loop until empty before doing a single atomic `(base, delta)` swap under both locks
    /// — eliminating both the empty-delta visibility window AND causal delete/upsert reordering!
    pub fn finish_rebuild(&self, new_base: MmapIndex) {
        let new_base = Arc::new(new_base);
        let mut staged_delta = DeltaOverlay::default();
        // Events journaled under the previous roots must not leak into an index of other roots.
        let indexed = |p: &Path| new_base.roots.iter().any(|r| p.starts_with(&r.path));

        // Drain journaled batches outside `state.write()` while keeping `*j = Some(...)` armed!
        for _ in 0..8 {
            let batch = {
                let mut j = self.rebuild_journal.lock().unwrap();
                match j.as_mut() {
                    Some(v) if !v.is_empty() => std::mem::take(v),
                    _ => break,
                }
            };
            let prepared: Vec<(PathBuf, Option<fs::Metadata>)> = batch
                .into_iter()
                .filter(|(p, _)| indexed(p))
                .map(|(p, is_upsert)| {
                    let meta = if is_upsert {
                        fs::symlink_metadata(&p).ok()
                    } else {
                        None
                    };
                    (p, meta)
                })
                .collect();
            for (path, meta) in prepared {
                if let Some(m) = meta {
                    Self::apply_upsert_parts(&new_base, &mut staged_delta, &path, &m);
                } else {
                    Self::apply_remove_parts(&new_base, &mut staged_delta, &path);
                }
            }
        }

        // Release cold `.zfn` pages on `new_base` BEFORE acquiring locks, swap pointers
        // in microseconds, and release `old_base` pages AFTER dropping both locks!
        new_base.release_pages();

        // Final atomic swap under `rebuild_journal -> state.write()`: drain any last tail events cleanly!
        let mut j = self.rebuild_journal.lock().unwrap();
        let tail = j.take().unwrap_or_default();
        for (path, is_upsert) in tail.into_iter().filter(|(p, _)| indexed(p)) {
            if is_upsert && let Ok(m) = fs::symlink_metadata(&path) {
                Self::apply_upsert_parts(&new_base, &mut staged_delta, &path, &m);
            } else {
                Self::apply_remove_parts(&new_base, &mut staged_delta, &path);
            }
        }
        let old_base = {
            let mut st = self.state.write().unwrap();
            let prev = std::mem::replace(&mut st.base, Arc::clone(&new_base));
            st.delta = Arc::new(staged_delta);
            prev
        };
        drop(j);
        if !Arc::ptr_eq(&old_base, &new_base) {
            old_base.release_pages();
        }
    }

    /// Cancel an active rebuild journal (e.g. if `scan_roots` errored out) and compact dead entries.
    pub fn abort_rebuild(&self) {
        let mut j = self.rebuild_journal.lock().unwrap();
        let mut st = self.state.write().unwrap();
        *j = None;
        Arc::make_mut(&mut st.delta).compact_dead_added();
    }

    pub fn upsert_path(&self, full_path: &Path) {
        // Stat BEFORE taking any lock so slow filesystems never stall concurrent searches.
        let meta = fs::symlink_metadata(full_path).ok();
        let mut j = self.rebuild_journal.lock().unwrap();
        if let Some(ref mut log) = *j {
            log.push((full_path.to_path_buf(), meta.is_some()));
        }
        let mut st = self.state.write().unwrap();
        let base = Arc::clone(&st.base);
        let delta = Arc::make_mut(&mut st.delta);
        if let Some(ref m) = meta {
            Self::apply_upsert_parts(&base, delta, full_path, m);
        } else {
            Self::apply_remove_parts(&base, delta, full_path);
        }
    }

    pub fn remove_path(&self, full_path: &Path) {
        let mut j = self.rebuild_journal.lock().unwrap();
        if let Some(ref mut log) = *j {
            log.push((full_path.to_path_buf(), false));
        }
        let mut st = self.state.write().unwrap();
        let base = Arc::clone(&st.base);
        let delta = Arc::make_mut(&mut st.delta);
        Self::apply_remove_parts(&base, delta, full_path);
    }

    /// Apply a batch of `(path, is_upsert)` live watcher events in a SINGLE lock acquisition
    /// (statting all paths outside locks first to prevent per-event `Arc::make_mut` copy stalls!).
    pub fn apply_event_batch(&self, events: &[(PathBuf, bool)]) {
        if events.is_empty() {
            return;
        }
        let hinted: Vec<(PathBuf, bool, Option<u32>)> =
            events.iter().map(|(p, u)| (p.clone(), *u, None)).collect();
        self.apply_event_batch_hinted(None, &hinted);
    }

    /// Apply a batch of `(path, is_upsert, parent_base_dir_id)` live watcher events in one lock,
    /// using `parent_base_dir_id` (only when `Arc::ptr_eq` matches the active base) to skip
    /// root-to-parent path walks on 99.9% of events.
    pub fn apply_event_batch_hinted(
        &self,
        hint_base: Option<&Arc<MmapIndex>>,
        events: &[(PathBuf, bool, Option<u32>)],
    ) {
        if events.is_empty() {
            return;
        }
        let prepared: Vec<(&Path, bool, Option<u32>, Option<fs::Metadata>)> = events
            .iter()
            .map(|(p, is_upsert, parent_id)| {
                let meta = if *is_upsert {
                    fs::symlink_metadata(p).ok()
                } else {
                    None
                };
                (p.as_path(), *is_upsert, *parent_id, meta)
            })
            .collect();

        let mut j = self.rebuild_journal.lock().unwrap();
        if let Some(ref mut log) = *j {
            for &(p, is_upsert, _, ref meta) in &prepared {
                log.push((p.to_path_buf(), is_upsert && meta.is_some()));
            }
        } else {
            // Fast read-lock precheck: skip `state.write()` + `Arc::make_mut` completely when an entire
            // burst of streaming file writes (e.g. `.jsonl` appends within the same second) is unchanged!
            let all_unchanged = {
                let st = self.state.read().unwrap();
                prepared.iter().all(|&(p, is_upsert, _, ref meta)| {
                    let (true, Some(m), Some(s)) = (is_upsert, meta, p.to_str()) else {
                        return false;
                    };
                    let is_dir = m.is_dir();
                    let is_symlink = m.file_type().is_symlink();
                    let size = if is_dir { 0 } else { m.len() };
                    let mtime_sec = m.mtime();
                    st.delta.path_to_added.get(s).is_some_and(|&idx| {
                        let le = &st.delta.added[idx as usize];
                        le.alive
                            && le.is_dir == is_dir
                            && le.is_symlink == is_symlink
                            && le.size == size
                            && le.mtime_sec == mtime_sec
                    })
                })
            };
            if all_unchanged {
                return;
            }
        }
        let mut st = self.state.write().unwrap();
        let base = Arc::clone(&st.base);
        let hints_valid = hint_base.is_some_and(|hb| Arc::ptr_eq(&base, hb));
        let delta = Arc::make_mut(&mut st.delta);
        for &(p, is_upsert, parent_id, ref meta) in &prepared {
            let pid = if hints_valid { parent_id } else { None };
            if is_upsert && let Some(m) = meta {
                Self::apply_upsert_parts_hinted(&base, delta, p, m, pid);
            } else {
                Self::apply_remove_parts_hinted(&base, delta, p, pid);
            }
        }
    }

    fn apply_upsert_parts(
        base: &MmapIndex,
        delta: &mut DeltaOverlay,
        full_path: &Path,
        meta: &fs::Metadata,
    ) {
        Self::apply_upsert_parts_hinted(base, delta, full_path, meta, None);
    }

    fn apply_upsert_parts_hinted(
        base: &MmapIndex,
        delta: &mut DeltaOverlay,
        full_path: &Path,
        meta: &fs::Metadata,
        parent_dir_hint: Option<u32>,
    ) {
        let is_dir = meta.is_dir();
        let is_symlink = meta.file_type().is_symlink();
        let size = if is_dir { 0 } else { meta.len() };
        let mtime_sec = meta.mtime();
        let full_cow = full_path.to_string_lossy();

        // Zero-alloc fast path: repeated writes to an already-live file update `(size, mtime_sec)`
        // in place without allocating `Arc<str>`, looking up `base`, or invalidating topology caches!
        if let Some(&idx) = delta.path_to_added.get(full_cow.as_ref()) {
            let le = &mut delta.added[idx as usize];
            if le.alive && le.is_dir == is_dir && le.is_symlink == is_symlink {
                delta.live_events_total += 1;
                le.size = size;
                le.mtime_sec = mtime_sec;
                return;
            }
        }

        let full_str: Arc<str> = Arc::from(full_cow.as_ref());
        let (parent_len, name_off) = match full_str.rfind('/') {
            Some(0) => (0u32, if full_str.len() > 1 { 1u32 } else { 0u32 }),
            Some(pos) => (pos as u32, (pos + 1) as u32),
            None => (0u32, 0u32),
        };
        let name = &full_str[name_off as usize..];
        let is_hidden = name.starts_with('.');
        let (ext_len, ext_has_upper) = if is_dir {
            (0u8, false)
        } else {
            name.rsplit_once('.')
                .filter(|(stem, ext)| !stem.is_empty() && !ext.is_empty() && ext.len() <= 32)
                .map(|(_, ext)| (ext.len() as u8, ext.bytes().any(|b| b.is_ascii_uppercase())))
                .unwrap_or((0u8, false))
        };
        let depth = full_str.bytes().filter(|&b| b == b'/').count().min(255) as u8;

        let ec = base.entry_count();
        let base_match = Self::find_base_entry_id_hinted(base, full_path, parent_dir_hint);
        delta.live_events_total += 1;

        let mut base_dir_id_raw = u32::MAX;
        let mut replaced_dir_with_non_dir = false;
        if let Some(bid) = base_match {
            let rec = base.entries()[bid as usize];
            let was_dir = rec.is_dir();
            // The index already says exactly this (typical when replaying a rescan's journal): keeping
            // it out of the overlay is what stops one rescan from triggering the next.
            if was_dir == is_dir
                && rec.is_symlink() == is_symlink
                && base.mtime_of(bid) == mtime_sec
                && (is_dir || base.size_of(bid) == size)
                && !delta.is_base_deleted(bid)
            {
                return;
            }
            if was_dir && !is_dir {
                // Base directory replaced by regular file/symlink: hide its entire old subtree!
                let sub_end = base.subtree_end_of(bid).min(ec as u32).max(bid + 1);
                delta.mark_range_deleted(bid, sub_end, ec);
                replaced_dir_with_non_dir = true;
            } else {
                if is_dir && was_dir && !delta.is_subtree_deleted(bid) {
                    base_dir_id_raw = bid;
                }
                delta.mark_id_deleted(bid, ec);
            }
        }
        if replaced_dir_with_non_dir {
            delta.retire_live_subtree(&full_str);
        }

        delta.invalidate_caches();
        delta.has_lossy_paths |= full_path.to_str().is_none();
        let key = Arc::clone(&full_str);
        let entry = LiveEntry {
            full_path: full_str,
            size,
            mtime_sec,
            parent_len,
            base_dir_id_raw,
            ext_len,
            ext_has_upper,
            depth,
            is_dir,
            is_symlink,
            is_hidden,
            alive: true,
        };
        let slot_idx = if let Some(&idx) = delta.path_to_added.get(key.as_ref()) {
            let u = idx as usize;
            if !delta.added[u].alive {
                delta.alive_count += 1;
            }
            if delta.added[u].is_dir && !is_dir {
                delta.live_dirs.remove(key.as_ref());
            }
            delta.added[u] = entry;
            idx
        } else if let Some(u) = delta.free_slots.pop() {
            delta.added[u] = entry;
            delta.path_to_added.insert(Arc::clone(&key), u as u32);
            delta.alive_count += 1;
            u as u32
        } else {
            let u = delta.added.len();
            delta.added.push(entry);
            delta.path_to_added.insert(Arc::clone(&key), u as u32);
            delta.alive_count += 1;
            u as u32
        };
        if is_dir {
            delta.live_dirs.insert(key, slot_idx);
        }
    }

    fn apply_remove_parts(base: &MmapIndex, delta: &mut DeltaOverlay, full_path: &Path) {
        Self::apply_remove_parts_hinted(base, delta, full_path, None);
    }

    fn apply_remove_parts_hinted(
        base: &MmapIndex,
        delta: &mut DeltaOverlay,
        full_path: &Path,
        parent_dir_hint: Option<u32>,
    ) {
        let full_cow = full_path.to_string_lossy();
        let full_str: &str = full_cow.as_ref();
        let ec = base.entry_count();
        let base_info =
            Self::find_base_entry_id_hinted(base, full_path, parent_dir_hint).map(|bid| {
                let rec = base.entries()[bid as usize];
                (bid, rec.is_dir(), base.subtree_end_of(bid))
            });
        delta.live_events_total += 1;
        let mut removed_was_dir = false;
        if let Some((bid, is_dir, subtree_end)) = base_info {
            if is_dir {
                removed_was_dir = true;
                delta.mark_range_deleted(bid, subtree_end.min(ec as u32).max(bid + 1), ec);
            } else {
                delta.mark_id_deleted(bid, ec);
            }
        }
        if let Some(&idx) = delta.path_to_added.get(full_str) {
            let u = idx as usize;
            if delta.added[u].is_dir {
                removed_was_dir = true;
            }
            delta.retire_live_slot(u);
        }
        if removed_was_dir {
            delta.retire_live_subtree(full_str);
        }
    }

    /// Pending changes that only a rescan can fold into the index (dead temp-file slots are recycled in O(1)).
    pub fn delta_dirty_count(&self) -> usize {
        let st = self.state.read().unwrap();
        st.delta.single_deletes + st.delta.deleted_ranges.len() * 16 + st.delta.alive_count as usize
    }

    fn find_base_entry_id_hinted(
        base: &MmapIndex,
        full_path: &Path,
        parent_dir_hint: Option<u32>,
    ) -> Option<u32> {
        // An indexed root nested in another one (`/home` in `/`) is not a child entry of its parent.
        if let Some(r) = base.roots.iter().find(|r| Path::new(&r.path) == full_path) {
            return Some(r.entry_id);
        }
        let name = full_path.file_name()?.as_bytes();
        let dir_id = match parent_dir_hint {
            Some(pid)
                if (pid as usize) < base.entry_count() && base.entries()[pid as usize].is_dir() =>
            {
                pid
            }
            _ => {
                let parent = full_path.parent()?.as_os_str().as_bytes();
                base.resolve_dir_id_bytes(parent)?
            }
        };
        base.find_direct_child(dir_id, name)
    }
}

#[cfg(test)]
mod r3_index_tests {
    use super::*;
    use crate::query::{ParsedQuery, SortBy};
    use crate::search::{SearchOptions, execute_live_search};

    fn scratch_dir(tag: &str) -> PathBuf {
        let base = std::env::var_os("TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                crate::paths::home_dir()
                    .map(|h| h.join(".cache/scratch"))
                    .unwrap_or_else(std::env::temp_dir)
            });
        let d = base.join(format!("zfr3-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn journal_dedup_temp_compaction_hidden_root_and_case_sibling_sort() {
        let d = scratch_dir("all");
        let root = d.join("root");
        fs::create_dir_all(&root).unwrap();
        let build = |roots: &[PathBuf], name: &str| {
            build_and_write_index(
                crate::scanner::scan_roots(roots, &[], None).unwrap(),
                &d.join(name),
            )
            .unwrap()
        };

        // 1. Journaled writes already captured by new_base leave 0 dirty delta rows.
        let live = LiveIndex::new(build(std::slice::from_ref(&root), "a.zfn"));
        live.begin_rebuild();
        let ev: Vec<(PathBuf, bool)> = (0..500)
            .map(|i| {
                let p = root.join(format!("f{i}.txt"));
                fs::write(&p, b"x").unwrap();
                (p, true)
            })
            .collect();
        live.apply_event_batch(&ev);
        live.finish_rebuild(build(std::slice::from_ref(&root), "b.zfn"));
        assert_eq!(live.delta_dirty_count(), 0);

        // 2. Churning 15,000 ephemeral temp files compacts dead overlay rows well below 60,000.
        for r in 0..15 {
            let ps: Vec<PathBuf> = (0..1_000)
                .map(|i| root.join(format!("t{r}_{i}.tmp")))
                .collect();
            for p in &ps {
                fs::write(p, b"").unwrap();
            }
            live.apply_event_batch(&ps.iter().map(|p| (p.clone(), true)).collect::<Vec<_>>());
            for p in &ps {
                fs::remove_file(p).unwrap();
            }
            live.apply_event_batch(&ps.iter().map(|p| (p.clone(), false)).collect::<Vec<_>>());
        }
        assert!(live.delta_dirty_count() < 1_000);

        // 3. Root inside hidden/ignored ancestors treats base and live entries identically.
        let hroot = d.join(".cache/node_modules/proj");
        fs::create_dir_all(hroot.join("src/.git")).unwrap();
        fs::write(hroot.join("src/old.rs"), b"").unwrap();
        let hlive = LiveIndex::new(build(std::slice::from_ref(&hroot), "h.zfn"));
        for f in ["src/new.rs", "src/.hid.rs", "src/.git/g.rs"] {
            fs::write(hroot.join(f), b"").unwrap();
            hlive.upsert_path(&hroot.join(f));
        }
        let plain = execute_live_search(
            &hlive,
            &ParsedQuery::parse("*.rs"),
            &SearchOptions {
                include_hidden: false,
                skip_ignored: true,
                sort: SortBy::PathAsc,
                ..Default::default()
            },
        );
        let names: Vec<String> = plain.hits.into_iter().map(|h| h.name).collect();
        assert_eq!(names, vec!["new.rs", "old.rs"]);

        // 4. Case-only sibling directories + files sort in total DFS order without panicking.
        let sroot = d.join("sort_root");
        for sub in ["foo", "Foo", "FOO", "aB", "Ab"] {
            fs::create_dir_all(sroot.join(sub)).unwrap();
            fs::write(sroot.join(sub).join("x.rs"), b"").unwrap();
            fs::write(sroot.join(sub).join("X.rs"), b"").unwrap();
        }
        let slive = LiveIndex::new(build(std::slice::from_ref(&sroot), "s1.zfn"));
        fs::create_dir_all(sroot.join("fOo")).unwrap();
        fs::write(sroot.join("fOo/z.rs"), b"").unwrap();
        slive.upsert_path(&sroot.join("fOo"));
        slive.upsert_path(&sroot.join("fOo/z.rs"));

        let asc: Vec<String> = execute_live_search(
            &slive,
            &ParsedQuery::parse(""),
            &SearchOptions {
                include_hidden: true,
                sort: SortBy::PathAsc,
                limit: 1_000,
                ..Default::default()
            },
        )
        .hits
        .into_iter()
        .map(|h| h.path)
        .collect();
        let mut desc: Vec<String> = execute_live_search(
            &slive,
            &ParsedQuery::parse(""),
            &SearchOptions {
                include_hidden: true,
                sort: SortBy::PathDesc,
                limit: 1_000,
                ..Default::default()
            },
        )
        .hits
        .into_iter()
        .map(|h| h.path)
        .collect();
        desc.reverse();
        assert_eq!(asc, desc);

        let fresh = build(std::slice::from_ref(&sroot), "s2.zfn");
        let mut pbuf = String::new();
        let want: Vec<String> = (0..fresh.entry_count() as u32)
            .map(|id| {
                fresh.reconstruct_path(id, &mut pbuf);
                pbuf.clone()
            })
            .collect();
        assert_eq!(asc, want);

        let _ = fs::remove_dir_all(&d);
    }
}
