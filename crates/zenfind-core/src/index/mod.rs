//! Zero-copy memory-mapped index (`MmapIndex`), parallel sharded builder, and live delta overlay.

mod build;
mod delta;
mod live;
#[cfg(test)]
mod tests;

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use rustc_hash::FxHashMap;

use crate::format::{
    COL_BLOCK_SHIFT, COL_BLOCK_SIZE, ColBlock, DirRec, ENTRY_EXT_MAX, EntryRec, ExtSlot,
    HEADER_SIZE, INDEX_MAGIC, INDEX_VERSION, IndexHeader, LargeSizeRec, NAME_BLOCK_SHIFT,
    NAME_BLOCK_SIZE, NAME_META_MULTI_BIT, NameOffBlock, RootMeta, SectionSpan, TRIGRAM_EMPTY,
    TRIGRAM_FLAG_BITSET, TRIGRAM_FLAG_ELIDED, TRIGRAM_KEY_MASK, TrigramSlot, decode_postings_range,
    fx_checksum, hash_trigram, intersect_bitset_postings, intersect_multiple_bitsets,
    intersect_postings, packed_col_get, range_mask_col_block, read_varint, unpack_col_block,
};
pub use crate::name_tables::CaseFoldAliases;
use crate::name_tables::NameTablesCache;
#[cfg(unix)]
use crate::paths::MetadataExt;
pub(crate) use crate::paths::private_file_options;
use crate::paths::{drive_root_len, str_is_under_dir, trim_trailing_slash};
pub(crate) use crate::simd::cmp_ascii_ci;

pub use build::{
    BuildStats, SelectiveBuildReport, build_and_write_index, build_index_selective,
    build_index_selective_with_delta, build_index_selective_with_delta_and_manifest,
    build_index_with_logging, read_preserved_manifest, sweep_stale_temp_files,
    write_preserved_manifest,
};
pub(crate) use build::{TMP_SEQ, TempFileGuard, replace_file};
pub use delta::{
    AtomicNameId, DeletionCursor, DeltaLiveRecord, DeltaOverlay, DeltaSnapshot,
    LIVE_NAME_ABSENT_ALL, LIVE_NAME_CI_ONLY_BIT, LIVE_NAME_UNKNOWN, LiveEntry, SubtreeIter,
    compute_ascii_query_sig, compute_live_name_sig,
};
pub use live::{LiveIndex, LiveState, PreStattedMeta};

/// Maximum entry count allowed so bit 31 stays reserved for `LIVE_BIT` / `NAME_META_MULTI_BIT`.
pub const MAX_INDEX_ENTRIES: u32 = (1 << 31) - 1;

#[inline]
pub(super) fn invalid_data(msg: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

pub(crate) struct RawMmap {
    pub(crate) ptr: *const u8,
    pub(crate) len: usize,
}

unsafe impl Send for RawMmap {}
unsafe impl Sync for RawMmap {}

impl Drop for RawMmap {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            #[cfg(unix)]
            unsafe {
                libc::munmap(self.ptr as *mut libc::c_void, self.len);
            }
            #[cfg(windows)]
            unsafe {
                crate::win::unmap_file(self.ptr);
            }
        }
    }
}

/// What to tell the system about mapped pages. Windows is told nothing.
#[derive(Clone, Copy)]
pub(crate) enum Advice {
    /// Reads will jump around: do not read ahead.
    Random,
    /// Not needed for now: give the memory back.
    Drop,
}

impl RawMmap {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)?
        };
        #[cfg(windows)]
        let file = {
            if fs::symlink_metadata(path)?.is_symlink() {
                return Err(invalid_data("index path is a link"));
            }
            File::open(path)?
        };
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "index path is not a regular file",
            ));
        }
        #[cfg(unix)]
        {
            let my_uid = unsafe { libc::geteuid() };
            let owner_uid = meta.uid();
            if owner_uid != my_uid && owner_uid != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing to open index owned by another user",
                ));
            }
        }

        let len =
            usize::try_from(meta.len()).map_err(|_| invalid_data("index exceeds address space"))?;
        if len < HEADER_SIZE {
            return Err(invalid_data("index file truncated"));
        }
        #[cfg(windows)]
        let ptr = crate::win::map_file(&file, len)?;
        #[cfg(unix)]
        let ptr = unsafe {
            let ptr = libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                std::os::fd::AsRawFd::as_raw_fd(&file),
                0,
            );
            if ptr == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            // Keep the multi-GB index out of core dumps.
            #[cfg(target_os = "linux")]
            let _ = libc::madvise(ptr, len, libc::MADV_DONTDUMP);
            ptr as *const u8
        };
        Ok(Self { ptr, len })
    }

    #[inline(always)]
    pub(crate) fn bytes(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    #[inline]
    pub(crate) fn advise_span(&self, start: usize, end: usize, advice: Advice) {
        #[cfg(windows)]
        let _ = (start, end, advice);
        #[cfg(unix)]
        if !self.ptr.is_null() && end > start {
            let advice = match advice {
                Advice::Random => libc::MADV_RANDOM,
                Advice::Drop => libc::MADV_DONTNEED,
            };
            unsafe {
                let _ = libc::madvise(
                    self.ptr.add(start) as *mut libc::c_void,
                    end - start,
                    advice,
                );
            }
        }
    }

    fn advise_range(&self, sec: SectionSpan, advice: Advice) {
        if sec.len == 0 {
            return;
        }
        let mask = crate::os_page_size() - 1;
        let start = usize::try_from(sec.offset).unwrap_or(self.len) & !mask;
        let end = usize::try_from(sec.offset.saturating_add(sec.len))
            .unwrap_or(self.len)
            .min(self.len);
        self.advise_span(start, end, advice);
    }

    /// Advise only the strictly interior whole OS pages of `sec` so boundary pages shared with
    /// adjacent hot lookup sections (`IndexHeader`, `trigram_table`, `ext_index`, `dir_bits`,
    /// `size_blocks`, `mtime_blocks`) are never evicted by `MADV_DONTNEED`.
    fn advise_interior_pages(&self, sec: SectionSpan, advice: Advice) {
        if sec.len == 0 {
            return;
        }
        let mask = crate::os_page_size() - 1;
        let raw_start = usize::try_from(sec.offset).unwrap_or(self.len);
        let raw_end = usize::try_from(sec.offset.saturating_add(sec.len))
            .unwrap_or(self.len)
            .min(self.len);
        if let Some(v) = raw_start.checked_add(mask) {
            self.advise_span(v & !mask, raw_end & !mask, advice);
        }
    }
}

#[inline]
pub(super) fn header_bytes(hdr: &IndexHeader) -> &[u8] {
    unsafe { std::slice::from_raw_parts((hdr as *const IndexHeader) as *const u8, HEADER_SIZE) }
}

fn parse_and_verify_header(raw: &[u8]) -> io::Result<IndexHeader> {
    if raw.len() < HEADER_SIZE {
        return Err(invalid_data("truncated ZenFind index file"));
    }
    let header = unsafe { std::ptr::read_unaligned(raw.as_ptr() as *const IndexHeader) };
    if header.magic != INDEX_MAGIC || header.version != INDEX_VERSION {
        return Err(invalid_data(
            "invalid or outdated ZenFind index header (run `zf --reindex`)",
        ));
    }
    let mut hdr_copy = header;
    hdr_copy.checksum = 0;
    if fx_checksum(header_bytes(&hdr_copy)) != header.checksum {
        return Err(invalid_data("ZenFind index header checksum mismatch"));
    }
    if header.entry_count > MAX_INDEX_ENTRIES {
        return Err(invalid_data(
            "index entry_count exceeds maximum supported entries",
        ));
    }
    Ok(header)
}

/// Zero-copy read-only `MAP_PRIVATE` view of an immutable `.zfn` (`ZFNIDX04`) index file.
///
/// Safety invariant: `.zfn` files MUST always be replaced via atomic `rename` (never truncated
/// in place), so an open mapping never receives `SIGBUS`.
pub struct MmapIndex {
    pub(crate) mmap: RawMmap,
    pub path: PathBuf,
    header: IndexHeader,
    pub roots: Vec<RootMeta>,
    pub ext_names: Vec<String>,
    ext_lookup: std::sync::OnceLock<FxHashMap<String, u16>>,
    ignored_name_ids: std::sync::OnceLock<Box<[u32]>>,
    nested_roots: std::sync::OnceLock<Box<[(u32, u32)]>>,
    pub(crate) name_tables: NameTablesCache,
    pub(super) exact_name_memo: std::sync::Mutex<FxHashMap<Box<[u8]>, u32>>,
    ci_canon_memo: std::sync::Mutex<FxHashMap<Box<[u8]>, u32>>,
}

fn validate_col_blocks(blocks: &[ColBlock], data: &[u8], entry_count: usize) -> io::Result<()> {
    if blocks.len() != entry_count.div_ceil(COL_BLOCK_SIZE) {
        return Err(invalid_data("corrupt packed column block count"));
    }
    if entry_count > 0 && data.len() < 8 {
        return Err(invalid_data("corrupt packed column missing safety padding"));
    }
    // Check first & last block in O(1) without faulting 7 MiB of block tables;
    // `packed_col_get` and `unpack_col_block` guard individual block bounds on read.
    for &bi in &[0usize, blocks.len().saturating_sub(1)] {
        if let Some(b) = blocks.get(bi) {
            if b.max_val < b.min_val {
                return Err(invalid_data("corrupt packed column block min > max"));
            }
            let span = b.max_val - b.min_val;
            if span > 0 {
                let bw = (32 - span.leading_zeros()) as usize;
                let count = (entry_count - bi * COL_BLOCK_SIZE).min(COL_BLOCK_SIZE);
                let end = (b.data_off as usize)
                    .checked_add((count * bw).div_ceil(8))
                    .and_then(|e| e.checked_add(8));
                if end.is_none_or(|e| e > data.len()) {
                    return Err(invalid_data(
                        "corrupt packed column data offset out of bounds",
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Result of resolving a live-overlay filename against an immutable `.zfn` snapshot's unique-name table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveNameLookup {
    Matched(u32),
    Absent,
    NeedsFallback,
}

impl MmapIndex {
    /// Read and validate only the 360-byte `IndexHeader` and file size without `mmap`ping or
    /// parsing extension/root tables. Ideal for lightweight status probes.
    pub fn read_header_meta(path: &Path) -> io::Result<(IndexHeader, u64)> {
        use std::io::Read as _;
        let mut f = File::open(path)?;
        let len = f.metadata()?.len();
        if len < HEADER_SIZE as u64 {
            return Err(invalid_data("truncated ZenFind index file"));
        }
        let mut raw = [0u8; HEADER_SIZE];
        f.read_exact(&mut raw)?;
        Ok((parse_and_verify_header(&raw)?, len))
    }

    pub fn open(path: &Path) -> io::Result<Self> {
        if !cfg!(test) {
            crate::ensure_query_thread_pool();
        }
        let mmap = RawMmap::open(path)?;
        let bytes = mmap.bytes();
        let header = parse_and_verify_header(bytes)?;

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
                .ok_or_else(|| invalid_data("section overflow"))?;
            if usize::try_from(end).map_or(true, |e| e > bytes.len()) || (sec.offset % align) != 0 {
                return Err(invalid_data("corrupt index section bounds or alignment"));
            }
        }

        let ec = header.entry_count as u64;
        let dc = header.dir_count as u64;
        let unc = header.unique_name_count as u64;
        let bc = header.trigram_bucket_count as u64;
        let dir_words = ec.div_ceil(64);
        let dir_supers = ec.div_ceil(512) + 1;
        let col_blocks = ec.div_ceil(COL_BLOCK_SIZE as u64);
        let name_off_blocks_cnt = unc.div_ceil(NAME_BLOCK_SIZE as u64);
        if header.entries_sec.len != ec * (std::mem::size_of::<EntryRec>() as u64)
            || header.dirs_sec.len != dc * (std::mem::size_of::<DirRec>() as u64)
            || header.dir_bits_sec.len != dir_words * 8
            || header.dir_rank_super_sec.len != dir_supers * 4
            || header.name_offs_sec.len
                != name_off_blocks_cnt * (std::mem::size_of::<NameOffBlock>() as u64)
            || header.name_entry_meta_sec.len != unc * 4
            || header.size_blocks_sec.len != col_blocks * (std::mem::size_of::<ColBlock>() as u64)
            || header.mtime_blocks_sec.len != col_blocks * (std::mem::size_of::<ColBlock>() as u64)
            || header.trigram_table_sec.len != bc * (std::mem::size_of::<TrigramSlot>() as u64)
            || (bc > 0 && !bc.is_power_of_two())
            || (header.large_sizes_sec.len % (std::mem::size_of::<LargeSizeRec>() as u64)) != 0
            || (header.ext_index_sec.len % (std::mem::size_of::<ExtSlot>() as u64)) != 0
        {
            return Err(invalid_data("corrupt index header counts"));
        }

        let roots: Vec<RootMeta> =
            serde_json::from_slice(section_slice(bytes, header.roots_sec)).map_err(invalid_data)?;
        for r in &roots {
            if r.entry_id >= header.entry_count {
                return Err(invalid_data("corrupt index root entry_id out of bounds"));
            }
        }

        let ext_names: Vec<String> =
            serde_json::from_slice(section_slice(bytes, header.ext_table_sec))
                .map_err(invalid_data)?;
        let ext_slots_count = (header.ext_index_sec.len as usize) / std::mem::size_of::<ExtSlot>();
        if ext_names.len() != ext_slots_count || ext_names.len() > ENTRY_EXT_MAX as usize {
            return Err(invalid_data("corrupt extension table length mismatch"));
        }

        // Advise kernel that trigram & name-posting tables are random-access (avoids cold readahead waste).
        mmap.advise_range(header.trigram_table_sec, Advice::Random);
        mmap.advise_range(header.trigram_postings_sec, Advice::Random);
        mmap.advise_range(header.name_postings_sec, Advice::Random);

        let idx = Self {
            mmap,
            path: path.to_path_buf(),
            header,
            roots,
            ext_names,
            ext_lookup: std::sync::OnceLock::new(),
            ignored_name_ids: std::sync::OnceLock::new(),
            nested_roots: std::sync::OnceLock::new(),
            name_tables: NameTablesCache::default(),
            exact_name_memo: std::sync::Mutex::new(FxHashMap::default()),
            ci_canon_memo: std::sync::Mutex::new(FxHashMap::default()),
        };

        // Strict integrity checks so corrupt files can NEVER panic or OOB on reads!
        validate_col_blocks(idx.size_blocks(), idx.size_data(), idx.entry_count())?;
        validate_col_blocks(idx.mtime_blocks(), idx.mtime_data(), idx.entry_count())?;
        let nblocks = idx.name_off_blocks();
        if unc > 0 {
            let first = &nblocks[0];
            let last = &nblocks[nblocks.len() - 1];
            let last_lane = ((unc - 1) as usize) & (NAME_BLOCK_SIZE - 1);
            if first.base_off != 0
                || last
                    .base_off
                    .checked_add(last.rel_end[last_lane] as u32)
                    .is_none_or(|end| end as usize > idx.name_arena().len())
            {
                return Err(invalid_data("corrupt name_offs section"));
            }
        }
        if idx.entry_count() > 0
            && (idx.dirs().is_empty()
                || idx.dirs()[0].entry_id != 0
                || idx.dirs()[0].parent_id != u32::MAX
                || idx.dirs()[idx.dirs().len() - 1].entry_id >= header.entry_count
                || (idx.dir_bits()[0] & 1) == 0
                || idx.dir_rank_super()[0] != 0
                || idx.stored_dir_rank(header.entry_count - 1) != idx.dirs().len())
        {
            return Err(invalid_data("corrupt directory rank/bitmap invariants"));
        }

        idx.probe_embedded_name_tables_on_open();

        Ok(idx)
    }

    /// Release ALL clean file-backed page-cache mappings (`MADV_DONTNEED`), used when retiring an
    /// old index snapshot or entering deep idle on low-RAM hosts.
    pub fn release_pages(&self) {
        self.mmap.advise_span(0, self.mmap.len, Advice::Drop);
        self.release_sidecar();
    }

    /// Release bulky cold columnar arenas (~98.8% of `.zfn` bytes) while keeping compact hot lookup
    /// tables & zone maps (`IndexHeader`, `roots_sec`, `large_sizes_sec`, `dir_bits_sec`,
    /// `dir_rank_super_sec`, `ext_table_sec`, `ext_index_sec`, `size_blocks_sec`,
    /// `mtime_blocks_sec`, and `trigram_table_sec` — ~11.8 MiB on 32M entries, ~1.8 MiB on 5M)
    /// warm in RAM so post-trim queries never stall faulting lookup headers.
    pub fn release_cold_pages(&self) {
        if self.mmap.ptr.is_null() || self.mmap.len == 0 {
            return;
        }
        let h = &self.header;
        for sec in [
            h.entries_sec,
            h.dirs_sec,
            h.name_arena_sec,
            h.name_offs_sec,
            h.name_entry_meta_sec,
            h.name_postings_sec,
            h.size_data_sec,
            h.mtime_data_sec,
            h.ext_postings_sec,
            h.trigram_postings_sec,
        ] {
            self.mmap.advise_interior_pages(sec, Advice::Drop);
        }
        // Name tables at the end of the file.
        let end = h.trigram_postings_sec.offset + h.trigram_postings_sec.len;
        let rest = SectionSpan {
            offset: end,
            len: (self.mmap.len as u64).saturating_sub(end),
        };
        self.mmap.advise_interior_pages(rest, Advice::Drop);
        self.release_sidecar();
    }

    #[inline(always)]
    pub fn header(&self) -> &IndexHeader {
        &self.header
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
        if len == 0 {
            return &[];
        }
        let s = section_slice(self.mmap.bytes(), sec);
        let Some(byte_len) = len.checked_mul(std::mem::size_of::<T>()) else {
            return &[];
        };
        if s.len() < byte_len || !(s.as_ptr() as usize).is_multiple_of(std::mem::align_of::<T>()) {
            return &[];
        }
        // SAFETY: `s` has at least `byte_len` valid bytes inside the immutable `MAP_PRIVATE` mapping
        // and `s.as_ptr()` satisfies `T`'s alignment; all `T` used here (`EntryRec`, `DirRec`,
        // `ColBlock`, `u64`, `u32`, `TrigramBucket`, `ExtBucket`) are plain-old-data integer structs.
        unsafe { std::slice::from_raw_parts(s.as_ptr() as *const T, len) }
    }

    #[inline(always)]
    fn typed_sec_all<T>(&self, sec: SectionSpan) -> &[T] {
        let s = section_slice(self.mmap.bytes(), sec);
        let elem = std::mem::size_of::<T>();
        if elem == 0
            || s.len() < elem
            || !(s.as_ptr() as usize).is_multiple_of(std::mem::align_of::<T>())
        {
            return &[];
        }
        unsafe { std::slice::from_raw_parts(s.as_ptr() as *const T, s.len() / elem) }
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

    /// O(1) directory check from the 3.8 MiB `dir_bits` bitvector without faulting `entries`.
    #[inline(always)]
    pub fn is_dir_bit(&self, id: u32) -> bool {
        let i = id as usize;
        let word = self.dir_bits().get(i >> 6).copied().unwrap_or(0);
        ((word >> (i & 63)) & 1) != 0
    }

    /// 128-bit mask of directory entries in 128-entry column block `bi` (`[bi*128, bi*128 + 128)`).
    #[inline(always)]
    pub fn dir_mask_block128(&self, bi: usize) -> u128 {
        let bits = self.dir_bits();
        let w0 = bi << 1;
        let lo = bits.get(w0).copied().unwrap_or(0) as u128;
        let hi = bits.get(w0 + 1).copied().unwrap_or(0) as u128;
        lo | (hi << 64)
    }

    /// `(parent_dir_id, root_entry_id)` of every root mounted directly inside a folder of another root
    /// (`/home` in `/`). The scanner stops at other devices, so the parent's own subtree lacks them.
    pub(crate) fn nested_roots(&self) -> &[(u32, u32)] {
        self.nested_roots.get_or_init(|| {
            let total = self.entries().len();
            self.roots
                .iter()
                .filter(|r| (r.entry_id as usize) < total)
                .filter_map(|r| {
                    let cut = r.path.rfind('/')?;
                    let leaf = &r.path[cut + 1..];
                    if leaf.is_empty() {
                        return None;
                    }
                    let parent = trim_trailing_slash(&r.path[..=cut]);
                    let pid = self.resolve_dir_id_bytes(parent.as_bytes())?;
                    self.find_direct_child(pid, leaf.as_bytes())
                        .is_none()
                        .then_some((pid, r.entry_id))
                })
                .collect()
        })
    }

    /// True when a root mounted directly inside folder `dir_id` is still there: the folder is not empty,
    /// although its own subtree lacks that root.
    #[inline]
    pub(crate) fn dir_has_live_nested_root(&self, delta: &DeltaOverlay, dir_id: u32) -> bool {
        self.nested_roots()
            .iter()
            .any(|&(p, r)| p == dir_id && !delta.is_base_deleted(r))
    }

    #[inline]
    pub(crate) fn full_root_or_name_bytes(&self, entry_id: u32) -> &[u8] {
        let nb = self.name_bytes(entry_id);
        // `clamp_name_255` backs up to a UTF-8 char boundary when a multibyte char straddles
        // byte 255, producing 252..=255 bytes; consult `RootMeta.path` across that full range.
        if nb.len() >= 252
            && self
                .entries()
                .get(entry_id as usize)
                .is_some_and(|e| e.is_dir())
            && self.dir_parent_of(entry_id) == u32::MAX
        {
            let pos = self.roots.partition_point(|r| r.entry_id <= entry_id);
            if let Some(r) = pos.checked_sub(1).and_then(|i| self.roots.get(i))
                && r.entry_id == entry_id
            {
                return r.path.as_bytes();
            }
        }
        nb
    }

    /// Last path segment of a root entry, whose stored name is its full path.
    pub(crate) fn root_leaf_name(&self, root_entry_id: u32) -> &[u8] {
        let nb = self.full_root_or_name_bytes(root_entry_id);
        &nb[memchr::memrchr(b'/', nb).map_or(0, |p| p + 1)..]
    }

    #[inline(always)]
    fn dir_rank_super(&self) -> &[u32] {
        self.typed_sec_all(self.header.dir_rank_super_sec)
    }

    /// Count of directory entries in `0..=id` (O(1) via 512-entry superblocks + <=8 popcnts), always
    /// within `1..=dirs().len()` even when the index file is damaged.
    #[inline(always)]
    pub fn dir_rank_inclusive(&self, id: u32) -> usize {
        self.stored_dir_rank(id)
            .min(self.header.dir_count as usize)
            .max(1)
    }

    /// The rank exactly as the file has it, which a damaged file can make too large.
    #[inline(always)]
    fn stored_dir_rank(&self, id: u32) -> usize {
        let super_idx = (id as usize) >> 9;
        let mut r = self.dir_rank_super().get(super_idx).copied().unwrap_or(0) as usize;
        let word_start = super_idx << 3;
        let word_idx = (id as usize) >> 6;
        let Some(words) = self.dir_bits().get(word_start..=word_idx) else {
            return r;
        };
        for &w in &words[..word_idx - word_start] {
            r += w.count_ones() as usize;
        }
        let mask = u64::MAX >> (63 - (id & 63));
        r + (words[word_idx - word_start] & mask).count_ones() as usize
    }

    /// Index into `self.dirs()` for a directory entry `dir_id` (requires `entries[dir_id].is_dir()`).
    #[inline(always)]
    pub fn dir_index_of(&self, dir_id: u32) -> usize {
        self.dir_rank_inclusive(dir_id) - 1
    }

    /// O(1) parent `EntryId` (`u32::MAX` for mount roots).
    /// Files inherit their parent from the nearest preceding directory in DFS preorder.
    /// A parent always comes before its children, so climbing ends even in a damaged index.
    #[inline(always)]
    pub fn parent_id_of(&self, id: u32) -> u32 {
        let (Some(rec), Some(d)) = (
            self.entries().get(id as usize),
            self.dirs().get(self.dir_index_of(id)),
        ) else {
            return u32::MAX;
        };
        let parent = if rec.is_dir() {
            d.parent_id
        } else {
            d.entry_id
        };
        if parent < id { parent } else { u32::MAX }
    }

    /// [`Self::parent_id_of`] a folder, read from the small folder table alone.
    #[inline(always)]
    pub fn dir_parent_of(&self, dir_id: u32) -> u32 {
        let parent = (self.dirs().get(self.dir_index_of(dir_id))).map_or(u32::MAX, |d| d.parent_id);
        if parent < dir_id { parent } else { u32::MAX }
    }

    /// O(1) exclusive DFS subtree end (`id + 1` for files, `dirs[dir_idx].subtree_end` for dirs).
    /// Always beyond `id`, and never beyond the last entry, so jumping from sibling to sibling ends.
    #[inline(always)]
    pub fn subtree_end_of(&self, id: u32) -> u32 {
        let next = id.saturating_add(1);
        match self.entries().get(id as usize) {
            Some(rec) if rec.is_dir() => self
                .dirs()
                .get(self.dir_index_of(id))
                .map_or(next, |d| d.subtree_end)
                .min(self.header.entry_count)
                .max(next),
            _ => next,
        }
    }

    #[inline(always)]
    pub fn name_arena(&self) -> &[u8] {
        section_slice(self.mmap.bytes(), self.header.name_arena_sec)
    }

    #[inline(always)]
    pub fn name_off_blocks(&self) -> &[NameOffBlock] {
        self.typed_sec(
            self.header.name_offs_sec,
            (self.header.unique_name_count as usize).div_ceil(NAME_BLOCK_SIZE),
        )
    }

    #[inline(always)]
    pub fn name_start_off(&self, nid: usize) -> usize {
        if nid >= self.header.unique_name_count as usize {
            return self.name_arena().len();
        }
        self.name_off_blocks()[nid >> NAME_BLOCK_SHIFT].start_at(nid & (NAME_BLOCK_SIZE - 1))
    }

    #[inline(always)]
    pub fn name_end_off(&self, nid: usize) -> usize {
        if nid >= self.header.unique_name_count as usize {
            return self.name_arena().len();
        }
        self.name_off_blocks()[nid >> NAME_BLOCK_SHIFT].end_at(nid & (NAME_BLOCK_SIZE - 1))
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

    /// O(1) count of base entries having `name_id` without decoding `name_postings` entry IDs.
    #[inline(always)]
    pub fn name_base_count(&self, name_id: u32) -> u32 {
        let Some(&meta) = self.name_entry_meta().get(name_id as usize) else {
            return 0;
        };
        if meta == u32::MAX {
            return 0;
        }
        if (meta & NAME_META_MULTI_BIT) == 0 {
            return 1;
        }
        let postings = self.name_postings();
        let mut pos = (meta & !NAME_META_MULTI_BIT) as usize;
        read_varint(postings, &mut pos).unwrap_or(0)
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
        let Some(_count) = read_varint(postings, &mut pos) else {
            return;
        };
        let Some(byte_len) = read_varint(postings, &mut pos) else {
            return;
        };
        let slice = Self::slice_postings(postings, pos as u32, byte_len);
        decode_postings_range(slice, range_start, range_end, out);
    }

    /// Expand up to `max_take` non-deleted ascending `EntryId`s having unique `name_id` into `out`,
    /// stopping decoding immediately once `max_take` alive IDs have been emitted.
    #[inline]
    pub fn expand_name_id_first_alive(
        &self,
        name_id: u32,
        delta: &DeltaOverlay,
        max_take: usize,
        out: &mut Vec<u32>,
    ) {
        if max_take == 0 {
            return;
        }
        let Some(&meta) = self.name_entry_meta().get(name_id as usize) else {
            return;
        };
        if meta == u32::MAX {
            return;
        }
        if (meta & NAME_META_MULTI_BIT) == 0 {
            if !delta.is_base_deleted(meta) {
                out.push(meta);
            }
            return;
        }
        let postings = self.name_postings();
        let mut pos = (meta & !NAME_META_MULTI_BIT) as usize;
        let Some(_count) = read_varint(postings, &mut pos) else {
            return;
        };
        let Some(byte_len) = read_varint(postings, &mut pos) else {
            return;
        };
        let slice = Self::slice_postings(postings, pos as u32, byte_len);
        let mut taken = 0usize;
        if delta.deleted_approx_count() == 0 {
            crate::format::decode_postings_until(slice, |id| {
                out.push(id);
                taken += 1;
                taken < max_take
            });
        } else {
            crate::format::decode_postings_until(slice, |id| {
                if !delta.is_base_deleted(id) {
                    out.push(id);
                    taken += 1;
                }
                taken < max_take
            });
        }
    }

    /// Visit ascending `EntryId`s of `name_id` until `f(id)` returns `false`.
    #[inline]
    pub(crate) fn for_each_entry_of_name_until(
        &self,
        name_id: u32,
        mut f: impl FnMut(u32) -> bool,
    ) {
        let Some(&meta) = self.name_entry_meta().get(name_id as usize) else {
            return;
        };
        if meta == u32::MAX {
            return;
        }
        if (meta & NAME_META_MULTI_BIT) == 0 {
            let _ = f(meta);
            return;
        }
        let postings = self.name_postings();
        let mut pos = (meta & !NAME_META_MULTI_BIT) as usize;
        let Some(_count) = read_varint(postings, &mut pos) else {
            return;
        };
        let Some(byte_len) = read_varint(postings, &mut pos) else {
            return;
        };
        let slice = Self::slice_postings(postings, pos as u32, byte_len);
        crate::format::decode_postings_until(slice, f);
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

    /// Resolve a live-overlay filename against this immutable `.zfn` snapshot's unique-name table
    /// into a compact `u32` encoding that permanently answers BOTH case-sensitive and case-insensitive
    /// `dupe:` queries when stored on `LiveEntry::base_name_id_raw`:
    /// - `0..0x8000_0000`: exact `NameId` in `base`
    /// - `0x8000_0000 | canon`: case-insensitive canonical `NameId` only (absent with exact case)
    /// - `LIVE_NAME_ABSENT_ALL` (`0xFFFF_FFFE`): absent in `base` even case-insensitively
    ///
    /// Returns `None` only when `lname.len() < 3` or every trigram is frequency-elided.
    pub fn resolve_live_name_encoding(&self, lname: &[u8]) -> Option<u32> {
        let unc = self.unique_name_count() as usize;
        let num_blocks = unc.div_ceil(crate::format::NAME_BLOCK_SIZE) as u32;
        if num_blocks == 0 {
            return Some(LIVE_NAME_ABSENT_ALL);
        }
        if lname.len() < 3 {
            return None;
        }

        let tris = crate::simd::extract_ranked_trigrams(lname);
        let mut slots = Vec::new();
        for tri in tris {
            match self.lookup_trigram(tri) {
                None => return Some(LIVE_NAME_ABSENT_ALL),
                Some(s) if (s.key_and_flags & crate::format::TRIGRAM_FLAG_ELIDED) == 0 => {
                    slots.push(s);
                }
                Some(_) => {}
            }
        }
        if slots.is_empty() {
            return None;
        }

        slots.sort_unstable_by_key(|s| s.doc_freq);
        let blocks = self.decode_and_intersect_trigrams(&slots, 4, 64, 0);

        let mut ci_match: Option<u32> = None;
        for b in blocks {
            let n_start = (b as usize) << crate::format::NAME_BLOCK_SHIFT;
            let n_end = (n_start + crate::format::NAME_BLOCK_SIZE).min(unc);
            for nid in n_start..n_end {
                let nb = self.name_bytes_by_id(nid as u32);
                if nb == lname && (nid as u32) < LIVE_NAME_CI_ONLY_BIT {
                    return Some(nid as u32);
                }
                if ci_match.is_none() && crate::simd::eq_ascii_casefold(nb, lname) {
                    ci_match = Some(nid as u32);
                }
            }
        }

        if let Some(cn) = ci_match {
            let canon = self.case_fold_aliases().canonical_of(cn);
            if canon < LIVE_NAME_CI_ONLY_BIT {
                return Some(LIVE_NAME_CI_ONLY_BIT | canon);
            }
        }
        Some(LIVE_NAME_ABSENT_ALL)
    }

    /// Resolve a live-overlay filename against this immutable `.zfn` snapshot's unique-name table,
    /// memoizing hits and confirmed misses (`u32::MAX`) so repeated `dupe:` queries or large live
    /// deltas never re-decode trigram postings for the same filename.
    pub fn resolve_live_name_canon(&self, lname: &[u8], match_case: bool) -> LiveNameLookup {
        const MEMO_CAP: usize = 65_536;
        if match_case {
            if let Ok(guard) = self.exact_name_memo.lock()
                && let Some(&cached) = guard.get(lname)
            {
                return if cached == u32::MAX {
                    LiveNameLookup::Absent
                } else {
                    LiveNameLookup::Matched(cached)
                };
            }
        } else {
            let folded: Vec<u8> = lname.iter().map(u8::to_ascii_lowercase).collect();
            if let Ok(guard) = self.ci_canon_memo.lock()
                && let Some(&cached) = guard.get(folded.as_slice())
            {
                return if cached == u32::MAX {
                    LiveNameLookup::Absent
                } else {
                    LiveNameLookup::Matched(cached)
                };
            }
        }

        let Some(enc) = self.resolve_live_name_encoding(lname) else {
            return LiveNameLookup::NeedsFallback;
        };
        let found = if enc == LIVE_NAME_ABSENT_ALL {
            None
        } else if (enc & LIVE_NAME_CI_ONLY_BIT) == 0 {
            Some(if match_case {
                enc
            } else {
                self.case_fold_aliases().canonical_of(enc)
            })
        } else if match_case {
            None
        } else {
            Some(enc & !LIVE_NAME_CI_ONLY_BIT)
        };

        self.store_live_name_memo(lname, match_case, found.unwrap_or(u32::MAX), MEMO_CAP);
        match found {
            Some(v) => LiveNameLookup::Matched(v),
            None => LiveNameLookup::Absent,
        }
    }

    fn store_live_name_memo(&self, lname: &[u8], match_case: bool, val: u32, cap: usize) {
        if match_case {
            if let Ok(mut guard) = self.exact_name_memo.lock()
                && guard.len() < cap
            {
                guard.insert(lname.into(), val);
            }
        } else {
            let folded: Box<[u8]> = lname.iter().map(u8::to_ascii_lowercase).collect();
            if let Ok(mut guard) = self.ci_canon_memo.lock()
                && guard.len() < cap
            {
                guard.insert(folded, val);
            }
        }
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
    fn col_block_count(&self, bi: usize) -> usize {
        self.entry_count()
            .saturating_sub(bi << COL_BLOCK_SHIFT)
            .min(COL_BLOCK_SIZE)
    }

    #[inline(always)]
    pub fn unpack_size_block(&self, bi: usize, out: &mut [u32; COL_BLOCK_SIZE]) {
        unpack_col_block(
            self.size_blocks(),
            self.size_data(),
            bi,
            self.col_block_count(bi),
            out,
        );
    }

    #[inline(always)]
    pub fn size_block_range_mask(&self, bi: usize, count: usize, lo: u32, hi: u32) -> u128 {
        range_mask_col_block(
            self.size_blocks(),
            self.size_data(),
            bi,
            count.min(self.col_block_count(bi)),
            lo,
            hi,
        )
    }

    #[inline(always)]
    pub fn unpack_mtime_block(&self, bi: usize, out: &mut [u32; COL_BLOCK_SIZE]) {
        unpack_col_block(
            self.mtime_blocks(),
            self.mtime_data(),
            bi,
            self.col_block_count(bi),
            out,
        );
    }

    #[inline(always)]
    pub fn mtime_block_range_mask(&self, bi: usize, count: usize, lo: u32, hi: u32) -> u128 {
        range_mask_col_block(
            self.mtime_blocks(),
            self.mtime_data(),
            bi,
            count.min(self.col_block_count(bi)),
            lo,
            hi,
        )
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

    /// Decode and intersect ascending-`doc_freq` trigram `slots` into sorted unique-name block IDs
    /// in `[0, num_blocks)`, supporting both delta-varint and `TRIGRAM_FLAG_BITSET` postings.
    pub fn decode_and_intersect_trigrams(
        &self,
        slots: &[TrigramSlot],
        max_extra: usize,
        stop_below_varint: usize,
        skip_varint_ratio: usize,
    ) -> Vec<u32> {
        let unc = self.unique_name_count() as usize;
        let num_blocks = unc.div_ceil(NAME_BLOCK_SIZE) as u32;
        let Some(&s0) = slots.first() else {
            return Vec::new();
        };
        if num_blocks == 0 {
            return Vec::new();
        }
        let postings = self.trigram_postings();
        let slice_of =
            |s: TrigramSlot| Self::slice_postings(postings, s.posting_off, s.posting_len);

        if (s0.key_and_flags & TRIGRAM_FLAG_BITSET) != 0 {
            let mut bitsets: Vec<&[u8]> = Vec::with_capacity(slots.len().min(max_extra + 1));
            let mut varints: Vec<TrigramSlot> = Vec::new();
            bitsets.push(slice_of(s0));
            for &sl in slots.iter().skip(1).take(max_extra) {
                if (sl.key_and_flags & TRIGRAM_FLAG_BITSET) != 0 {
                    bitsets.push(slice_of(sl));
                } else {
                    varints.push(sl);
                }
            }
            let mut blocks = Vec::new();
            intersect_multiple_bitsets(&bitsets, num_blocks, &mut blocks);
            for sl in varints {
                if blocks.is_empty() || blocks.len() <= stop_below_varint {
                    break;
                }
                intersect_postings(&mut blocks, slice_of(sl));
            }
            return blocks;
        }

        let mut blocks = Vec::with_capacity((s0.doc_freq as usize).min(num_blocks as usize));
        decode_postings_range(slice_of(s0), 0, num_blocks, &mut blocks);
        for &sl in slots.iter().skip(1).take(max_extra) {
            if blocks.is_empty() {
                break;
            }
            if (sl.key_and_flags & TRIGRAM_FLAG_BITSET) != 0 {
                if blocks.len() <= 4 {
                    break;
                }
                intersect_bitset_postings(&mut blocks, slice_of(sl));
            } else {
                if blocks.len() <= stop_below_varint
                    || (skip_varint_ratio > 0
                        && (sl.doc_freq as usize) > blocks.len().saturating_mul(skip_varint_ratio))
                {
                    break;
                }
                intersect_postings(&mut blocks, slice_of(sl));
            }
        }
        blocks
    }

    #[inline(always)]
    pub fn name_bytes_by_id(&self, nid: u32) -> &[u8] {
        let i = nid as usize;
        if i >= self.header.unique_name_count as usize {
            return &[];
        }
        let blk = &self.name_off_blocks()[i >> NAME_BLOCK_SHIFT];
        let (start, end) = blk.span(i & (NAME_BLOCK_SIZE - 1));
        self.name_arena().get(start..end).unwrap_or(&[])
    }

    #[inline(always)]
    pub fn name_len_by_id(&self, nid: u32) -> usize {
        let i = nid as usize;
        if i >= self.header.unique_name_count as usize {
            0
        } else {
            self.name_off_blocks()[i >> NAME_BLOCK_SHIFT].len_at(i & (NAME_BLOCK_SIZE - 1))
        }
    }

    /// Resolve exact byte-matching `name_id` in `O(rare trigram blocks)` when selective ASCII
    /// trigrams exist; returns `None` if absent or if all trigrams are frequency-elided/non-ASCII.
    pub fn lookup_exact_name_id(&self, name: &[u8]) -> Option<u32> {
        let unc = self.unique_name_count() as usize;
        let num_blocks = unc.div_ceil(crate::format::NAME_BLOCK_SIZE) as u32;
        if name.len() < 3 || !name.is_ascii() || num_blocks == 0 {
            return None;
        }
        let tris = crate::simd::extract_ranked_trigrams(name);
        let mut slots = Vec::with_capacity(tris.len());
        for tri in tris {
            match self.lookup_trigram(tri) {
                None => return None,
                Some(s) if (s.key_and_flags & crate::format::TRIGRAM_FLAG_ELIDED) == 0 => {
                    slots.push(s);
                }
                Some(_) => {}
            }
        }
        if slots.is_empty() {
            return None;
        }
        slots.sort_unstable_by_key(|s| s.doc_freq);
        if slots[0].doc_freq > 16_384 && (slots[0].key_and_flags & TRIGRAM_FLAG_BITSET) == 0 {
            return None;
        }
        let blocks = self.decode_and_intersect_trigrams(&slots, 3, 16, 0);
        if blocks.len() > 16_384 {
            return None;
        }
        for b in blocks {
            let n_start = (b as usize) << crate::format::NAME_BLOCK_SHIFT;
            let n_end = (n_start + crate::format::NAME_BLOCK_SIZE).min(unc);
            for nid in n_start..n_end {
                if self.name_bytes_by_id(nid as u32) == name {
                    return Some(nid as u32);
                }
            }
        }
        None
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
        let Some(rec) = self.entries().get(id as usize) else {
            return 0;
        };
        if rec._pad != 0 {
            rec._pad as usize
        } else {
            self.name_bytes_by_id(rec.name_id).len()
        }
    }

    #[inline]
    pub fn lookup_ext_id(&self, ext_lower: &str) -> Option<u16> {
        let map = self.ext_lookup.get_or_init(|| {
            let mut m =
                FxHashMap::with_capacity_and_hasher(self.ext_names.len(), Default::default());
            for (idx, name) in self.ext_names.iter().enumerate() {
                m.insert(name.clone(), (idx + 1) as u16);
            }
            m
        });
        map.get(ext_lower).copied()
    }

    /// Pre-resolved `name_id`s of `crate::search::IGNORED_DIR_NAMES` (34 integers, ~2 L1 cache lines),
    /// eliminating cold `name_offs` + `name_arena` reads across millions of folders on `skip_ignored` scans.
    #[inline]
    pub fn ignored_dir_name_ids(&self) -> &[u32] {
        self.ignored_name_ids.get_or_init(|| {
            let unc = self.unique_name_count() as usize;
            if unc == 0 {
                return Vec::new().into_boxed_slice();
            }
            let mut ids = Vec::with_capacity(crate::search::IGNORED_DIR_NAMES.len());
            let mut unresolved: Vec<&[u8]> = Vec::new();
            for &pat in crate::search::IGNORED_DIR_NAMES {
                let tris = crate::simd::extract_ranked_trigrams(pat);
                let mut slots: Vec<TrigramSlot> = Vec::with_capacity(tris.len());
                let mut dead = false;
                for tri in tris {
                    match self.lookup_trigram(tri) {
                        None => {
                            dead = true;
                            break;
                        }
                        Some(s) if (s.key_and_flags & TRIGRAM_FLAG_ELIDED) == 0 => slots.push(s),
                        Some(_) => {}
                    }
                }
                if dead {
                    continue;
                }
                if slots.is_empty() {
                    unresolved.push(pat);
                    continue;
                }
                slots.sort_unstable_by_key(|s| s.doc_freq);
                let blocks = self.decode_and_intersect_trigrams(&slots, 4, 0, 0);
                'blk: for &b in &blocks {
                    let n_start = (b as usize) << NAME_BLOCK_SHIFT;
                    let n_end = (n_start + NAME_BLOCK_SIZE).min(unc);
                    for nid in n_start..n_end {
                        if self.name_bytes_by_id(nid as u32) == pat {
                            ids.push(nid as u32);
                            break 'blk;
                        }
                    }
                }
            }
            if !unresolved.is_empty() {
                for nid in 0..unc {
                    let nb = self.name_bytes_by_id(nid as u32);
                    if unresolved.contains(&nb) {
                        ids.push(nid as u32);
                    }
                }
            }
            ids.sort_unstable();
            ids.dedup();
            ids.into_boxed_slice()
        })
    }

    #[inline(always)]
    pub fn is_ignored_dir_name_id(&self, nid: u32) -> bool {
        self.ignored_dir_name_ids().binary_search(&nid).is_ok()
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

    /// Whether entry `id` really is folder number `dir_idx`. When it is not the file is damaged, and
    /// copying it into a new index would keep the damage.
    #[inline]
    pub(super) fn is_dir_at(&self, id: u32, dir_idx: usize) -> bool {
        self.is_dir_bit(id) && self.dir_index_of(id) == dir_idx
    }

    /// Return the Unix scan timestamp (seconds) of the root owning `entry_id`,
    /// falling back to `self.header.built_unix_sec` when `scanned_unix_sec == 0`.
    #[inline]
    pub fn root_scanned_unix_sec(&self, entry_id: u32) -> i64 {
        let pos = self.roots.partition_point(|r| r.entry_id <= entry_id);
        if let Some(r) = pos.checked_sub(1).and_then(|i| self.roots.get(i))
            && r.scanned_unix_sec > 0
        {
            return r.scanned_unix_sec;
        }
        self.header.built_unix_sec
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
            // Every step after the first is on a folder, whose parent is known without its entry.
            cur = if cur == entry_id {
                self.parent_id_of(cur)
            } else {
                self.dir_parent_of(cur)
            };
        }
        depth
    }

    #[inline]
    fn walk_ancestor_names(&self, entry_id: u32, mut on_seg: impl FnMut(&[u8])) {
        let mut chain: [u32; 64] = [0; 64];
        let mut overflow: Vec<u32> = Vec::new();
        let depth = self.collect_ancestor_chain(entry_id, &mut chain, &mut overflow);
        for (idx, &id) in overflow
            .iter()
            .rev()
            .chain(chain[..depth].iter().rev())
            .enumerate()
        {
            if idx == 0 {
                on_seg(self.full_root_or_name_bytes(id));
            } else {
                on_seg(self.name_bytes(id));
            }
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
        if let std::borrow::Cow::Owned(p) = crate::paths::to_index_bytes(raw_path) {
            let cleaned = Self::clean_index_bytes(&p)?.into_owned();
            return Some(std::borrow::Cow::Owned(cleaned));
        }
        Self::clean_index_bytes(raw_path)
    }

    fn clean_index_bytes(raw_path: &[u8]) -> Option<std::borrow::Cow<'_, [u8]>> {
        if !crate::paths::is_abs_bytes(raw_path)
            || (raw_path.len() > 1 && raw_path.iter().all(|&b| b == b'/'))
        {
            return None;
        }
        // `C:` or `//server/share` on Windows, nothing elsewhere.
        let root_len = drive_root_len(raw_path);
        let split_idx = if root_len == 3 && raw_path.get(1) == Some(&b':') {
            2
        } else {
            root_len
        };
        let (drive, rest) = raw_path.split_at(split_idx);
        let clean = rest == b"/"
            || (rest.is_empty() && !drive.is_empty())
            || (!rest.ends_with(b"/")
                && !rest
                    .split(|&b| b == b'/')
                    .skip(1)
                    .any(|s| s.is_empty() || s == b"." || s == b".."));
        if clean {
            return Some(std::borrow::Cow::Borrowed(raw_path));
        }
        let mut segs: Vec<&[u8]> = Vec::new();
        for part in rest.split(|&b| b == b'/') {
            match part {
                b"" | b"." => {}
                b".." => {
                    segs.pop();
                }
                s => segs.push(s),
            }
        }
        let mut buf = Vec::with_capacity(raw_path.len().max(1));
        buf.extend_from_slice(drive);
        if segs.is_empty() {
            if drive.is_empty() || drive.ends_with(b":") {
                buf.push(b'/');
            }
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
        let rel = norm
            .strip_prefix(best_root.path.trim_end_matches('/').as_bytes())
            .and_then(|s| s.strip_prefix(b"/"))
            .unwrap_or(&[]);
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

        if let Some(dir_id) = self.resolve_dir_id_bytes(norm.as_bytes()) {
            let end = self.subtree_end_of(dir_id).min(n);
            if dir_id + 1 < end {
                ranges.push((dir_id, dir_id + 1, end));
            }
        }

        // Include any separate indexed root mounted strictly beneath `norm` (e.g. `/` -> `/home`, `/run/media/...`).
        for r in &self.roots {
            if crate::paths::str_is_strictly_under(&r.path, &norm)
                && (r.entry_id as usize) < entries.len()
            {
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
            if cmp_ascii_ci(self.name_bytes(mid), name) == std::cmp::Ordering::Less {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        while lo < first_dir {
            let nb = self.name_bytes(lo);
            if nb == name {
                return Some(lo);
            }
            if cmp_ascii_ci(nb, name) != std::cmp::Ordering::Equal {
                break;
            }
            lo += 1;
        }

        self.find_subdir(dir_id, first_dir, end, name)
    }

    /// Binary search sorted direct subdirectory siblings in `[lo, end)`: probe any entry and climb
    /// to its direct child under `dir_id`, compare with `cmp_ascii_ci`, then scan case-only ties.
    ///
    /// `[lo, hi)` at least halves on every pass, whatever a damaged index holds: `c <= mid` when it
    /// moves down, and `lo` always moves beyond `mid`.
    fn find_subdir(&self, dir_id: u32, mut lo: u32, end: u32, name: &[u8]) -> Option<u32> {
        let mut hi = end;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let mut c = mid;
            loop {
                let p = self.parent_id_of(c);
                if p == dir_id {
                    break;
                }
                // Everything between two siblings is below the first, so this is a damaged index.
                if p >= c || p < lo {
                    return None;
                }
                c = p;
            }
            if cmp_ascii_ci(self.name_bytes(c), name) == std::cmp::Ordering::Less {
                lo = self.subtree_end_of(c).max(mid + 1);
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
            lo = self.subtree_end_of(lo);
        }
        None
    }

    /// Return `(direct_file_count, direct_folder_count)` for directory `dir_id`, counting separately
    /// mounted roots directly inside it as folders.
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
        dirs += self
            .nested_roots()
            .iter()
            .filter(|&&(pid, _)| pid == dir_id)
            .count() as u32;
        (files, dirs)
    }
}

pub fn expand_tilde(path: &str) -> std::borrow::Cow<'_, str> {
    let home = || {
        #[cfg(windows)]
        return crate::paths::home_dir().map(|h| crate::paths::index_string(&h));
        #[cfg(unix)]
        std::env::var("HOME").ok()
    };
    if path == "~" {
        return std::borrow::Cow::Owned(home().unwrap_or_else(|| "/".into()));
    }
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = home()
    {
        return std::borrow::Cow::Owned(format!("{}/{}", home.trim_end_matches('/'), rest));
    }
    std::borrow::Cow::Borrowed(path)
}

#[inline(always)]
fn section_slice(bytes: &[u8], sec: SectionSpan) -> &[u8] {
    let Ok(start) = usize::try_from(sec.offset) else {
        return &[];
    };
    let Ok(len) = usize::try_from(sec.len) else {
        return &[];
    };
    let Some(end) = start.checked_add(len) else {
        return &[];
    };
    bytes.get(start..end).unwrap_or(&[])
}

/// Zero-allocation stack buffer for lowercase ASCII extensions (<= 16 bytes).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct ExtBuf {
    buf: [u8; 16],
    len: u8,
}

impl ExtBuf {
    #[inline(always)]
    pub(super) fn as_str(&self) -> &str {
        // Guaranteed ASCII alphanumeric bytes.
        unsafe { std::str::from_utf8_unchecked(&self.buf[..self.len as usize]) }
    }
}

/// Extensions the index keeps in its table; any other counts as "(no ext)", in base and live rows alike.
#[inline(always)]
pub(crate) fn is_indexable_ext(ext: &[u8]) -> bool {
    !ext.is_empty() && ext.len() <= 16 && ext.iter().all(u8::is_ascii_alphanumeric)
}

/// Length-prefixed lowercase form of an indexable extension, the key of `folded_ascii_exts`.
#[inline]
pub(crate) fn folded_ext_key(ext: &[u8]) -> Option<[u8; 17]> {
    if !is_indexable_ext(ext) {
        return None;
    }
    let mut key = [0u8; 17];
    key[0] = ext.len() as u8;
    for (k, b) in key[1..].iter_mut().zip(ext) {
        *k = b.to_ascii_lowercase();
    }
    Some(key)
}

#[inline]
pub(super) fn extract_ext_lower_buf(name: &[u8]) -> Option<ExtBuf> {
    let dot = memchr::memrchr(b'.', name)?;
    if dot == 0 || dot + 1 >= name.len() {
        return None;
    }
    let ext = &name[dot + 1..];
    if !is_indexable_ext(ext) {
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
pub(super) fn clamp_name_255(name: &[u8]) -> &[u8] {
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

pub(crate) fn slice_as_bytes<T>(s: &[T]) -> &[u8] {
    unsafe { std::slice::from_raw_parts(s.as_ptr() as *const u8, std::mem::size_of_val(s)) }
}

/// Total order of siblings in the index: `cmp_ascii_ci`, then bytes for names differing only by case.
#[inline]
pub(crate) fn cmp_sibling(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    cmp_ascii_ci(a, b).then_with(|| a.cmp(b))
}

#[inline]
pub(super) fn normalize_path_str(p: &Path) -> String {
    if let Ok(canon) = crate::paths::canonicalize(p) {
        return crate::paths::index_string(&canon);
    }
    MmapIndex::normalize_dir_path(&p.to_string_lossy())
        .unwrap_or_else(|| crate::paths::index_string(p))
}

#[inline]
pub(crate) fn deepest_root_idx_for_str(roots: &[RootMeta], path_str: &str) -> Option<usize> {
    let mut best: Option<(usize, usize)> = None;
    for (idx, r) in roots.iter().enumerate() {
        if str_is_under_dir(path_str, &r.path) {
            let rlen = r.path.len();
            if best.is_none_or(|(_, blen)| rlen > blen) {
                best = Some((idx, rlen));
            }
        }
    }
    best.map(|(idx, _)| idx)
}
