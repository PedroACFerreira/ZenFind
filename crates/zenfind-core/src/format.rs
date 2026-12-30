//! Zero-copy columnar binary index format (`ZFNIDX04`) for ZenFind.
//!
//! Layout improvements in v4 (even smaller on disk & faster trigram/dupe search than v3):
//! - Compact 8-byte `EntryRec` (8 entries per 64-byte cache line) storing `name_id: u32`, `flags: u16`,
//!   and `depth: u8`, paired with a 12-byte `DirRec` table (`entry_id`, `parent_id`, `subtree_end`)
//!   and an O(1) 512-entry popcount `dir_rank` bitmap (files inherit their parent from the nearest
//!   preceding directory in DFS preorder).
//! - 68-byte `NameOffBlock` (32 unique names per block = `2.125 B/name` vs `4 B/name`, O(1) lookup).
//! - Block-32 unique-name trigram index (`trigram_table` + `trigram_postings`) with dense `u64`
//!   bitset postings (`TRIGRAM_FLAG_BITSET`) for common trigrams (`df >= num_blocks / 8`) and
//!   inline-singleton `name_entry_meta` + count-prefixed `name_postings` for zero-entry-scan `dupe:`.
//! - Block-128 bit-packed `sizes` and `mtimes` (`ColBlock` min/max headers double as zero-heap
//!   mmap zone maps at 8x finer granularity than v2!).
//! - Compressed extension inverted index (`ext_index` + `ext_postings`).

use crate::simd::{SimdTier, detect_simd_tier};

#[cfg(target_endian = "little")]
pub const INDEX_MAGIC: [u8; 8] = *b"ZFNIDX04";
#[cfg(target_endian = "big")]
pub const INDEX_MAGIC: [u8; 8] = *b"ZFNIDB04";
pub const INDEX_VERSION: u32 = 4;
pub const HEADER_SIZE: usize = 360;

/// Unique names grouped per trigram posting block (`block_id = name_id >> 5`).
pub const NAME_BLOCK_SHIFT: u32 = 5;
pub const NAME_BLOCK_SIZE: usize = 1 << NAME_BLOCK_SHIFT; // 32

/// Entries per bit-packed `sizes` / `mtimes` column block (also doubles as zone-map granularity).
pub const COL_BLOCK_SHIFT: u32 = 7;
pub const COL_BLOCK_SIZE: usize = 1 << COL_BLOCK_SHIFT; // 128

/// High bit in `name_entry_meta[name_id]`: 0 = inline singleton `entry_id`, 1 = offset into `name_postings`.
pub const NAME_META_MULTI_BIT: u32 = 1 << 31;

pub const ENTRY_FLAG_DIR: u16 = 1 << 0;
pub const ENTRY_FLAG_SYMLINK: u16 = 1 << 1;
pub const ENTRY_FLAG_HIDDEN: u16 = 1 << 2;
pub const ENTRY_EXT_SHIFT: u16 = 3;
pub const ENTRY_EXT_MAX: u16 = 0x1FFF; // 8,191 interned extensions; 0 = no extension

pub const TRIGRAM_EMPTY: u32 = u32::MAX;
pub const TRIGRAM_FLAG_ELIDED: u32 = 1 << 24;
pub const TRIGRAM_FLAG_BITSET: u32 = 1 << 25;
pub const TRIGRAM_KEY_MASK: u32 = 0x00FF_FFFF;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SectionSpan {
    pub offset: u64,
    pub len: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct IndexHeader {
    pub magic: [u8; 8],
    pub version: u32,
    pub flags: u32,
    pub entry_count: u32,
    pub dir_count: u32,
    pub root_count: u32,
    pub unique_name_count: u32,
    pub trigram_bucket_count: u32,
    pub _pad: u32,
    pub built_unix_sec: i64,
    pub checksum: u64,
    pub roots_sec: SectionSpan,
    pub entries_sec: SectionSpan,
    pub dirs_sec: SectionSpan,
    pub dir_bits_sec: SectionSpan,
    pub dir_rank_super_sec: SectionSpan,
    pub name_arena_sec: SectionSpan,
    pub name_offs_sec: SectionSpan,
    pub name_entry_meta_sec: SectionSpan,
    pub name_postings_sec: SectionSpan,
    pub ext_table_sec: SectionSpan,
    pub size_blocks_sec: SectionSpan,
    pub size_data_sec: SectionSpan,
    pub large_sizes_sec: SectionSpan,
    pub mtime_blocks_sec: SectionSpan,
    pub mtime_data_sec: SectionSpan,
    pub ext_index_sec: SectionSpan,
    pub ext_postings_sec: SectionSpan,
    pub trigram_table_sec: SectionSpan,
    pub trigram_postings_sec: SectionSpan,
}

const _: () = assert!(std::mem::size_of::<IndexHeader>() == HEADER_SIZE);

/// Starts the block of tables derived from the unique names and columns (see [`NameTablesHeader`]).
pub const NAME_TABLES_MAGIC: [u8; 8] = *b"ZFNCFLD2";
/// Ends an index file that carries that block: `block offset: u64`, then this.
pub const NAME_TABLES_FOOTER_MAGIC: [u8; 8] = *b"ZFNCEND2";
/// Filename orders stored per case mode: every [`crate::query::SortBy`] except relevance.
pub const NAME_TABLES_TOPS: usize = 16;
/// Pre-ranked entry cap per stored `sizedupe:` / `dmdupe:` order.
pub const COL_DUPE_TOP: usize = 4_096;
/// Stored orders per column (`NameAsc`, `NameDesc`, `SizeDesc`, `SizeAsc`, `ModifiedDesc`, `ModifiedAsc`, plus `!dupe` `Relevance`).
pub const COL_DUPE_TOPS: usize = 7;
/// `CaseFoldAliases` finds an alias through one bucket per this many (`1 << shift`) name ids.
pub const ALIAS_BUCKET_SHIFT: u32 = 8;

/// Head of the precomputed lookup tables (`ZFNCFLD2`) sitting behind the last section of a
/// `ZFNIDX04` file, or in `<index>.cfold` for an index written without them.
///
/// Each table starts at a multiple of 8 bytes, in this order:
/// 1. `sk_count` name ids (`u32`): names holding `ſ` or the Kelvin sign
/// 2. `ext_count` accented extensions (`[u8; 17]`), ascending
/// 3. [`NAME_TABLES_TOPS`] of [`NameDupeTopRec`], then all their entry ids (`u32`) back to back
/// 4. one bit per name id (`u64` words): spelled differently elsewhere, ignoring case
/// 5. first pair of each alias bucket, and the end (`u32`)
/// 6. `pair_count` of `[alias, canonical]` name ids, ascending
/// 7. the pair numbers in order of canonical id (`u32`)
/// 8. `size_dupe_bits`, `size_pair_bits`, `mtime_dupe_bits`, `mtime_pair_bits` (`ceil(entry_count / 64)` `u64` words each)
/// 9. `2 * COL_DUPE_TOPS` listed counts (`u32`), then all their entry ids (`u32`) back to back
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NameTablesHeader {
    pub magic: [u8; 8],
    pub entry_count: u32,
    pub unique_name_count: u32,
    pub built_unix_sec: i64,
    pub name_arena_len: u64,
    pub name_entry_meta_len: u64,
    pub index_checksum: u64,
    /// Bytes from this header to the end of the last table.
    pub total_len: u64,
    pub pair_count: u32,
    pub sk_count: u32,
    pub ext_count: u32,
    pub size_dupe_total: u32,
    pub mtime_dupe_total: u32,
    pub _pad: u32,
    /// Over the header, with this field zero, and all tables.
    pub checksum: u64,
}

const _: () = assert!(std::mem::size_of::<NameTablesHeader>() == 88);

/// How many entries share their filename, and how many of the first ones are listed.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NameDupeTopRec {
    pub total: u64,
    pub listed: u32,
    pub _pad: u32,
}

const _: () = assert!(std::mem::size_of::<NameDupeTopRec>() == 16);

/// 8-byte hot entry record (8 entries per 64-byte cache line) in DFS preorder.
/// Files always immediately follow their parent directory before any child subdirectory.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EntryRec {
    pub name_id: u32,
    pub flags: u16,
    pub depth: u8,
    pub _pad: u8,
}

const _: () = assert!(std::mem::size_of::<EntryRec>() == 8);

/// 12-byte directory topology record stored in DFS directory order (`0..dir_count`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DirRec {
    pub entry_id: u32,
    pub parent_id: u32,
    pub subtree_end: u32,
}

const _: () = assert!(std::mem::size_of::<DirRec>() == 12);

/// 12-byte header for a 128-entry bit-packed `u32` column block (`sizes` or `mtimes`).
/// `bit_width` is derived branchlessly as `32 - (max_val - min_val).leading_zeros()`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ColBlock {
    pub min_val: u32,
    pub max_val: u32,
    pub data_off: u32,
}

const _: () = assert!(std::mem::size_of::<ColBlock>() == 12);

/// 68-byte compact offset block for `NAME_BLOCK_SIZE` (32) unique filenames (`2.125 B/name`).
/// Unused trailing lanes in the final partial block replicate the block's final `rel_end`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NameOffBlock {
    pub base_off: u32,
    pub rel_end: [u16; NAME_BLOCK_SIZE],
}

const _: () = assert!(std::mem::size_of::<NameOffBlock>() == 68);
const _: () = assert!(std::mem::align_of::<NameOffBlock>() == 4);

impl Default for NameOffBlock {
    fn default() -> Self {
        Self {
            base_off: 0,
            rel_end: [0u16; NAME_BLOCK_SIZE],
        }
    }
}

impl NameOffBlock {
    #[inline(always)]
    pub fn start_at(&self, lane: usize) -> usize {
        self.base_off as usize
            + if lane == 0 {
                0
            } else {
                self.rel_end[lane - 1] as usize
            }
    }

    #[inline(always)]
    pub fn end_at(&self, lane: usize) -> usize {
        self.base_off as usize + self.rel_end[lane] as usize
    }

    #[inline(always)]
    pub fn span(&self, lane: usize) -> (usize, usize) {
        let base = self.base_off as usize;
        let start = base
            + if lane == 0 {
                0
            } else {
                self.rel_end[lane - 1] as usize
            };
        let end = base + self.rel_end[lane] as usize;
        (start, end)
    }

    #[inline(always)]
    pub fn len_at(&self, lane: usize) -> usize {
        let prev = if lane == 0 {
            0
        } else {
            self.rel_end[lane - 1] as usize
        };
        (self.rel_end[lane] as usize).saturating_sub(prev)
    }
}

impl EntryRec {
    #[inline(always)]
    pub fn is_dir(&self) -> bool {
        (self.flags & ENTRY_FLAG_DIR) != 0
    }

    #[inline(always)]
    pub fn is_symlink(&self) -> bool {
        (self.flags & ENTRY_FLAG_SYMLINK) != 0
    }

    #[inline(always)]
    pub fn is_hidden(&self) -> bool {
        (self.flags & ENTRY_FLAG_HIDDEN) != 0
    }

    #[inline(always)]
    pub fn ext_id(&self) -> u16 {
        self.flags >> ENTRY_EXT_SHIFT
    }

    #[inline(always)]
    pub fn pack_flags(is_dir: bool, is_symlink: bool, is_hidden: bool, ext_id: u16) -> u16 {
        ((ext_id.min(ENTRY_EXT_MAX)) << ENTRY_EXT_SHIFT)
            | (u16::from(is_dir) * ENTRY_FLAG_DIR)
            | (u16::from(is_symlink) * ENTRY_FLAG_SYMLINK)
            | (u16::from(is_hidden) * ENTRY_FLAG_HIDDEN)
    }
}

/// Overflow entry for files >= 4 GiB (`sizes_u32[entry_id] == u32::MAX`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LargeSizeRec {
    pub entry_id: u32,
    pub _pad: u32,
    pub size: u64,
}

const _: () = assert!(std::mem::size_of::<LargeSizeRec>() == 16);

/// Extension inverted-index descriptor (indexed by `ext_id - 1`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExtSlot {
    pub posting_off: u32,
    pub posting_len: u32,
    pub doc_freq: u32,
    pub _pad: u32,
}

const _: () = assert!(std::mem::size_of::<ExtSlot>() == 16);

/// 16-byte open-addressed hash table slot for 24-bit case-folded filename trigrams.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrigramSlot {
    /// Low 24 bits = trigram; bit 24 = elided stop-trigram; bit 25 = dense `u64` bitset posting; `u32::MAX` = empty slot.
    pub key_and_flags: u32,
    pub posting_off: u32,
    pub posting_len: u32,
    pub doc_freq: u32,
}

const _: () = assert!(std::mem::size_of::<TrigramSlot>() == 16);

impl Default for TrigramSlot {
    fn default() -> Self {
        Self {
            key_and_flags: TRIGRAM_EMPTY,
            posting_off: 0,
            posting_len: 0,
            doc_freq: 0,
        }
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct RootMeta {
    pub path: String,
    pub fstype: String,
    pub dev_id: u64,
    pub entry_id: u32,
    pub btrfs_subvol_id: u64,
    pub btrfs_transid: u64,
    pub scan_backend: String,
    /// Skipped unindexed entries (`.snapshots`, `timeshift-btrfs`, `.zfn.tmp.*`) discovered inside this root.
    #[serde(default)]
    pub skipped_paths: Vec<String>,
    /// Unix epoch timestamp (seconds) when this root was last crawled on disk.
    #[serde(default)]
    pub scanned_unix_sec: i64,
}

#[inline(always)]
pub fn hash_trigram(tri: u32) -> usize {
    ((tri as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32) as usize
}

/// Fast integrity checksum over header bytes.
pub fn fx_checksum(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut i = 0;
    while i + 8 <= bytes.len() {
        let word = u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap());
        h = (h.rotate_left(5) ^ word).wrapping_mul(0x517c_c1b7_2722_0a95);
        i += 8;
    }
    while i < bytes.len() {
        h = (h.rotate_left(5) ^ (bytes[i] as u64)).wrapping_mul(0x517c_c1b7_2722_0a95);
        i += 1;
    }
    h
}

/// Encode sorted ascending `EntryId`s using delta-varint + `+1` RLE compression.
pub fn encode_postings(ids: &[u32], out: &mut Vec<u8>) {
    if ids.is_empty() {
        return;
    }
    write_varint(ids[0], out);
    let mut prev = ids[0];
    let mut i = 1;
    while i < ids.len() {
        let delta = ids[i] - prev;
        if delta == 1 {
            let mut run = 1u32;
            while i + (run as usize) < ids.len() && ids[i + (run as usize)] == prev + 1 + run {
                run += 1;
            }
            if run >= 3 {
                out.push(0x00);
                write_varint(run, out);
                prev += run;
                i += run as usize;
                continue;
            }
        }
        write_varint(delta, out);
        prev = ids[i];
        i += 1;
    }
}

/// Decode compressed postings into `out`, clipped to `[range_start, range_end)`.
pub fn decode_postings_range(bytes: &[u8], range_start: u32, range_end: u32, out: &mut Vec<u32>) {
    if bytes.is_empty() || range_start >= range_end {
        return;
    }
    let mut pos = 0usize;
    let Some(mut cur) = read_varint(bytes, &mut pos) else {
        return;
    };
    if cur >= range_end {
        return;
    }
    if cur >= range_start {
        out.push(cur);
    }
    while pos < bytes.len() {
        if bytes[pos] == 0x00 {
            pos += 1;
            let Some(run) = read_varint(bytes, &mut pos) else {
                break;
            };
            let run_start = cur.saturating_add(1);
            let run_end = cur.saturating_add(run).saturating_add(1);
            cur = cur.saturating_add(run);
            if run_end <= range_start {
                continue;
            }
            if run_start >= range_end {
                break;
            }
            let lo = run_start.max(range_start);
            let hi = run_end.min(range_end);
            if lo < hi {
                // Cap per-step reserve so a corrupt RLE header cannot trigger multi-GB OOM.
                let span = (hi - lo) as usize;
                out.reserve(span.min(65_536));
                out.extend(lo..hi);
            }
            if cur == u32::MAX {
                break;
            }
        } else {
            let Some(delta) = read_varint(bytes, &mut pos) else {
                break;
            };
            if delta == 0 {
                break;
            }
            let Some(next) = cur.checked_add(delta) else {
                break;
            };
            cur = next;
            if cur >= range_end {
                break;
            }
            if cur >= range_start {
                out.push(cur);
            }
        }
    }
}

/// Intersect sorted `candidates` in-place against a compressed posting stream.
pub fn intersect_postings(candidates: &mut Vec<u32>, bytes: &[u8]) {
    if candidates.is_empty() || bytes.is_empty() {
        candidates.clear();
        return;
    }
    let max_cand = *candidates.last().unwrap();
    let min_cand = candidates[0];
    let mut pos = 0usize;
    let Some(mut cur) = read_varint(bytes, &mut pos) else {
        candidates.clear();
        return;
    };

    let mut ci = 0usize;
    let mut write_idx = 0usize;

    #[inline(always)]
    fn gallop_ge(slice: &[u32], mut idx: usize, target: u32) -> usize {
        let len = slice.len();
        if idx >= len || slice[idx] >= target {
            return idx;
        }
        let mut step = 1usize;
        while idx + step < len && slice[idx + step] < target {
            idx += step;
            step <<= 1;
        }
        let hi = (idx + step + 1).min(len);
        idx + slice[idx..hi].partition_point(|&x| x < target)
    }

    let advance_match = |val: u32, cands: &mut Vec<u32>, ci: &mut usize, write_idx: &mut usize| {
        *ci = gallop_ge(cands, *ci, val);
        if *ci < cands.len() && cands[*ci] == val {
            cands[*write_idx] = val;
            *write_idx += 1;
            *ci += 1;
        }
    };

    if cur <= max_cand {
        if cur >= min_cand {
            advance_match(cur, candidates, &mut ci, &mut write_idx);
        }
        while pos < bytes.len() && ci < candidates.len() {
            if bytes[pos] == 0x00 {
                pos += 1;
                let Some(run) = read_varint(bytes, &mut pos) else {
                    break;
                };
                if cur == u32::MAX {
                    break;
                }
                let run_start = cur.saturating_add(1);
                let run_end_incl = cur.saturating_add(run);
                cur = run_end_incl;
                if run_end_incl < candidates[ci] {
                    continue;
                }
                if run_start > max_cand {
                    break;
                }
                ci = gallop_ge(candidates, ci, run_start);
                while ci < candidates.len() && candidates[ci] <= run_end_incl {
                    candidates[write_idx] = candidates[ci];
                    write_idx += 1;
                    ci += 1;
                }
            } else {
                let Some(delta) = read_varint(bytes, &mut pos) else {
                    break;
                };
                cur = cur.saturating_add(delta);
                if cur > max_cand {
                    break;
                }
                if cur >= candidates[ci] {
                    advance_match(cur, candidates, &mut ci, &mut write_idx);
                }
            }
        }
    }
    candidates.truncate(write_idx);
}

/// Decode postings in ascending order, calling `f(id)` until `f` returns `false` or input ends.
#[inline]
pub fn decode_postings_until(bytes: &[u8], mut f: impl FnMut(u32) -> bool) {
    if bytes.is_empty() {
        return;
    }
    let mut pos = 0usize;
    let Some(mut cur) = read_varint(bytes, &mut pos) else {
        return;
    };
    if !f(cur) {
        return;
    }
    while pos < bytes.len() {
        if bytes[pos] == 0x00 {
            pos += 1;
            let Some(run) = read_varint(bytes, &mut pos) else {
                break;
            };
            let steps = run.min(u32::MAX - cur);
            for step in 1..=steps {
                if !f(cur + step) {
                    return;
                }
            }
            cur += steps;
            if cur == u32::MAX {
                break;
            }
        } else {
            let Some(delta) = read_varint(bytes, &mut pos) else {
                break;
            };
            cur = cur.saturating_add(delta);
            if !f(cur) {
                return;
            }
        }
    }
}

/// Encode block IDs (`< num_blocks`) as a dense little-endian `u64` bitset
/// (`num_blocks.div_ceil(64) * 8` bytes).
pub fn encode_bitset_posting(ids: &[u32], num_blocks: usize, out: &mut Vec<u8>) {
    let nwords = num_blocks.div_ceil(64);
    let start = out.len();
    out.resize(start + nwords * 8, 0);
    let dst = &mut out[start..];
    for &id in ids {
        let u = id as usize;
        if u < num_blocks {
            dst[u >> 3] |= 1u8 << (u & 7);
        }
    }
}

/// Decode a dense little-endian `u64` bitset posting into `out`, clipped to `[range_start, range_end)`.
pub fn decode_bitset_postings_range(
    bytes: &[u8],
    range_start: u32,
    range_end: u32,
    out: &mut Vec<u32>,
) {
    if bytes.is_empty() || range_start >= range_end {
        return;
    }
    let max_words = bytes.len() / 8;
    let start_word = (range_start as usize) >> 6;
    let end_word = (range_end as usize).div_ceil(64).min(max_words);
    if start_word >= end_word {
        return;
    }
    for wi in start_word..end_word {
        let off = wi * 8;
        let mut w = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
        let base = (wi as u32) << 6;
        if wi == start_word {
            let lo_bit = range_start & 63;
            if lo_bit != 0 {
                w &= u64::MAX << lo_bit;
            }
        }
        if base.saturating_add(64) > range_end {
            let rem = range_end - base;
            if rem < 64 {
                w &= (1u64 << rem) - 1;
            }
        }
        while w != 0 {
            let tz = w.trailing_zeros();
            out.push(base + tz);
            w &= w - 1;
        }
    }
}

/// Intersect sorted `candidates` in-place against a dense little-endian bitset posting.
pub fn intersect_bitset_postings(candidates: &mut Vec<u32>, bitset_bytes: &[u8]) {
    candidates.retain(|&id| {
        let byte_idx = (id as usize) >> 3;
        bitset_bytes
            .get(byte_idx)
            .is_some_and(|&b| ((b >> (id & 7)) & 1) != 0)
    });
}

#[inline(always)]
fn emit_bitset_word(mut w: u64, wi: usize, num_blocks: u32, out: &mut Vec<u32>) {
    if w == 0 {
        return;
    }
    let base = (wi as u32) << 6;
    if base.saturating_add(64) > num_blocks {
        let rem = num_blocks - base;
        if rem < 64 {
            w &= (1u64 << rem) - 1;
        }
    }
    while w != 0 {
        let tz = w.trailing_zeros();
        out.push(base + tz);
        w &= w - 1;
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx512f")]
unsafe fn intersect_multiple_bitsets_avx512(
    first: &[u8],
    rest: &[&[u8]],
    full_words: usize,
    num_blocks: u32,
    out: &mut Vec<u32>,
) {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    let v_zero = _mm512_setzero_si512();
    let mut wi = 0usize;
    while wi < full_words {
        let off = wi * 8;
        let mut acc = unsafe { _mm512_loadu_si512(first.as_ptr().add(off) as *const _) };
        let mut nz = _mm512_cmpneq_epi64_mask(acc, v_zero);
        if nz != 0 {
            for &bs in rest {
                let v = unsafe { _mm512_loadu_si512(bs.as_ptr().add(off) as *const _) };
                acc = _mm512_and_si512(acc, v);
                nz = _mm512_cmpneq_epi64_mask(acc, v_zero);
                if nz == 0 {
                    break;
                }
            }
            if nz != 0 {
                let mut lanes = [0u64; 8];
                unsafe { _mm512_storeu_si512(lanes.as_mut_ptr() as *mut _, acc) };
                let mut m = nz;
                while m != 0 {
                    let k = m.trailing_zeros() as usize;
                    m &= m - 1;
                    emit_bitset_word(lanes[k], wi + k, num_blocks, out);
                }
            }
        }
        wi += 8;
    }
}

/// # Safety
/// The CPU must support AVX2, `full_words % 4 == 0`, and every bitset must hold `full_words` words.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn intersect_multiple_bitsets_avx2(
    first: &[u8],
    rest: &[&[u8]],
    full_words: usize,
    num_blocks: u32,
    out: &mut Vec<u32>,
) {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    'words: for wi in (0..full_words).step_by(4) {
        let off = wi * 8;
        let mut acc = unsafe { _mm256_loadu_si256(first.as_ptr().add(off) as *const _) };
        if _mm256_testz_si256(acc, acc) != 0 {
            continue;
        }
        for &bs in rest {
            let v = unsafe { _mm256_loadu_si256(bs.as_ptr().add(off) as *const _) };
            acc = _mm256_and_si256(acc, v);
            if _mm256_testz_si256(acc, acc) != 0 {
                continue 'words;
            }
        }
        let mut lanes = [0u64; 4];
        unsafe { _mm256_storeu_si256(lanes.as_mut_ptr() as *mut _, acc) };
        for (k, &w) in lanes.iter().enumerate() {
            emit_bitset_word(w, wi + k, num_blocks, out);
        }
    }
}

/// # Safety
/// The CPU must support SSE2, `full_words % 2 == 0`, and every bitset must hold `full_words` words.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse2")]
unsafe fn intersect_multiple_bitsets_sse2(
    first: &[u8],
    rest: &[&[u8]],
    full_words: usize,
    num_blocks: u32,
    out: &mut Vec<u32>,
) {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    let is_zero = |v: __m128i| _mm_movemask_epi8(_mm_cmpeq_epi8(v, _mm_setzero_si128())) == 0xFFFF;
    'words: for wi in (0..full_words).step_by(2) {
        let off = wi * 8;
        let mut acc = unsafe { _mm_loadu_si128(first.as_ptr().add(off) as *const _) };
        if is_zero(acc) {
            continue;
        }
        for &bs in rest {
            let v = unsafe { _mm_loadu_si128(bs.as_ptr().add(off) as *const _) };
            acc = _mm_and_si128(acc, v);
            if is_zero(acc) {
                continue 'words;
            }
        }
        let mut lanes = [0u64; 2];
        unsafe { _mm_storeu_si128(lanes.as_mut_ptr() as *mut _, acc) };
        emit_bitset_word(lanes[0], wi, num_blocks, out);
        emit_bitset_word(lanes[1], wi + 1, num_blocks, out);
    }
}

/// # Safety
/// `full_words % 2 == 0`, and every bitset must hold `full_words` words.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn intersect_multiple_bitsets_neon(
    first: &[u8],
    rest: &[&[u8]],
    full_words: usize,
    num_blocks: u32,
    out: &mut Vec<u32>,
) {
    use std::arch::aarch64::*;

    'words: for wi in (0..full_words).step_by(2) {
        let off = wi * 8;
        let mut acc = vreinterpretq_u64_u8(unsafe { vld1q_u8(first.as_ptr().add(off)) });
        if vmaxvq_u32(vreinterpretq_u32_u64(acc)) == 0 {
            continue;
        }
        for &bs in rest {
            let v = vreinterpretq_u64_u8(unsafe { vld1q_u8(bs.as_ptr().add(off)) });
            acc = vandq_u64(acc, v);
            if vmaxvq_u32(vreinterpretq_u32_u64(acc)) == 0 {
                continue 'words;
            }
        }
        emit_bitset_word(vgetq_lane_u64::<0>(acc), wi, num_blocks, out);
        emit_bitset_word(vgetq_lane_u64::<1>(acc), wi + 1, num_blocks, out);
    }
}

/// Intersect one or more dense little-endian `u64` bitset postings word-wise (`u64 &`),
/// appending set block IDs `< num_blocks` into `out`.
pub fn intersect_multiple_bitsets(bitsets: &[&[u8]], num_blocks: u32, out: &mut Vec<u32>) {
    intersect_multiple_bitsets_on(detect_simd_tier(), bitsets, num_blocks, out);
}

/// [`intersect_multiple_bitsets`] on a given `tier`, which this CPU must support.
fn intersect_multiple_bitsets_on(
    tier: SimdTier,
    bitsets: &[&[u8]],
    num_blocks: u32,
    out: &mut Vec<u32>,
) {
    let Some((&first, rest)) = bitsets.split_first() else {
        return;
    };
    let min_words = bitsets.iter().map(|b| b.len() / 8).min().unwrap_or(0);
    let nwords = (num_blocks as usize).div_ceil(64).min(min_words);
    if nwords == 0 {
        return;
    }
    let start_word = match tier {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        SimdTier::Avx512Bw => {
            let full = nwords & !7;
            unsafe { intersect_multiple_bitsets_avx512(first, rest, full, num_blocks, out) };
            full
        }
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        SimdTier::Avx2 => {
            let full = nwords & !3;
            unsafe { intersect_multiple_bitsets_avx2(first, rest, full, num_blocks, out) };
            full
        }
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        SimdTier::Sse2 => {
            let full = nwords & !1;
            unsafe { intersect_multiple_bitsets_sse2(first, rest, full, num_blocks, out) };
            full
        }
        #[cfg(target_arch = "aarch64")]
        SimdTier::Neon => {
            let full = nwords & !1;
            unsafe { intersect_multiple_bitsets_neon(first, rest, full, num_blocks, out) };
            full
        }
        _ => 0,
    };
    for wi in start_word..nwords {
        let off = wi * 8;
        let mut w = u64::from_le_bytes(first[off..off + 8].try_into().unwrap());
        if w == 0 {
            continue;
        }
        for &bs in rest {
            w &= u64::from_le_bytes(bs[off..off + 8].try_into().unwrap());
            if w == 0 {
                break;
            }
        }
        emit_bitset_word(w, wi, num_blocks, out);
    }
}

#[inline(always)]
pub fn write_varint(mut v: u32, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7F) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline(always)]
pub fn read_varint(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let b0 = *bytes.get(*pos)?;
    *pos += 1;
    if b0 < 0x80 {
        return Some(b0 as u32);
    }
    let mut val = (b0 & 0x7F) as u32;
    let mut shift = 7u32;
    while shift < 35 {
        let b = *bytes.get(*pos)?;
        *pos += 1;
        val |= ((b & 0x7F) as u32) << shift;
        if b < 0x80 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

#[inline(always)]
pub fn align8(n: u64) -> u64 {
    (n + 7) & !7
}

/// Bit-pack a `u32` column (`sizes` or `mtimes`) in `COL_BLOCK_SIZE` (128-entry) blocks.
/// Appends 8 trailing zero bytes to `data` so O(1) `u64` unaligned reads never overrun.
pub fn encode_packed_u32_column(vals: &[u32]) -> (Vec<ColBlock>, Vec<u8>) {
    use rayon::prelude::*;

    fn pack_slice(slice: &[u32]) -> (Vec<ColBlock>, Vec<u8>) {
        let mut blocks = Vec::with_capacity(slice.len().div_ceil(COL_BLOCK_SIZE));
        let mut data = Vec::with_capacity(slice.len() * 2 + 8);
        for chunk in slice.chunks(COL_BLOCK_SIZE) {
            let (mut min_v, mut max_v) = (u32::MAX, 0u32);
            for &v in chunk {
                min_v = min_v.min(v);
                max_v = max_v.max(v);
            }
            let span = max_v - min_v;
            blocks.push(ColBlock {
                min_val: min_v,
                max_val: max_v,
                data_off: data.len() as u32,
            });
            if span == 0 {
                continue;
            }
            let bw = 32 - span.leading_zeros();
            let total_bytes = (chunk.len() * bw as usize).div_ceil(8);
            let start = data.len();
            let mut acc = 0u64;
            let mut acc_bits = 0u32;
            for &v in chunk {
                let delta = (v - min_v) as u64;
                acc |= delta << acc_bits;
                acc_bits += bw;
                if acc_bits >= 32 {
                    data.extend_from_slice(&(acc as u32).to_le_bytes());
                    acc >>= 32;
                    acc_bits -= 32;
                }
            }
            while acc_bits > 0 {
                data.push(acc as u8);
                acc >>= 8;
                acc_bits = acc_bits.saturating_sub(8);
            }
            data.truncate(start + total_bytes);
        }
        (blocks, data)
    }

    const PAR_STRIDE: usize = COL_BLOCK_SIZE * 4_096; // 524,288 values per Rayon task
    if vals.len() < PAR_STRIDE * 2 {
        let (blocks, mut data) = pack_slice(vals);
        data.extend_from_slice(&[0u8; 8]);
        return (blocks, data);
    }

    let parts: Vec<(Vec<ColBlock>, Vec<u8>)> =
        vals.par_chunks(PAR_STRIDE).map(pack_slice).collect();
    let mut blocks = Vec::with_capacity(parts.iter().map(|(b, _)| b.len()).sum());
    let mut data = Vec::with_capacity(parts.iter().map(|(_, d)| d.len()).sum::<usize>() + 8);
    for (mut b, d) in parts {
        let base_off = data.len() as u32;
        if base_off != 0 {
            for blk in &mut b {
                blk.data_off = blk.data_off.saturating_add(base_off);
            }
        }
        blocks.extend_from_slice(&b);
        data.extend_from_slice(&d);
    }
    data.extend_from_slice(&[0u8; 8]);
    (blocks, data)
}

#[inline(always)]
pub(crate) fn col_bw_mask(span: u32) -> (u32, u32) {
    let bw = 32 - span.leading_zeros();
    let mask = if bw == 32 { u32::MAX } else { (1u32 << bw) - 1 };
    (bw, mask)
}

/// O(1) random access into a block-128 bit-packed `u32` column.
#[inline(always)]
pub fn packed_col_get(blocks: &[ColBlock], data: &[u8], id: u32) -> u32 {
    let Some(b) = blocks.get((id >> COL_BLOCK_SHIFT) as usize).copied() else {
        return 0;
    };
    if b.max_val <= b.min_val {
        return b.min_val;
    }
    let (bw, mask) = col_bw_mask(b.max_val - b.min_val);
    let bit_pos = ((id as usize) & (COL_BLOCK_SIZE - 1)) * (bw as usize);
    let byte_off = (b.data_off as usize).saturating_add(bit_pos >> 3);
    let Some(slice) = data.get(byte_off..byte_off.saturating_add(8)) else {
        return b.min_val;
    };
    let word = u64::from_le_bytes(slice.try_into().unwrap());
    b.min_val
        .wrapping_add(((word >> (bit_pos & 7)) as u32) & mask)
}

#[inline(always)]
fn unpack_col_block_scalar<const BW: usize>(
    min_val: u32,
    win: &[u8],
    start: usize,
    count: usize,
    out: &mut [u32; COL_BLOCK_SIZE],
) {
    let ptr = win.as_ptr();
    if BW == 8 {
        for (dst, &b) in out[start..count].iter_mut().zip(&win[start..count]) {
            *dst = min_val.wrapping_add(b as u32);
        }
        return;
    }
    if BW == 16 {
        for (i, slot) in out[start..count].iter_mut().enumerate() {
            let idx = start + i;
            let v = unsafe { (ptr.add(idx * 2) as *const u16).read_unaligned() }.to_le() as u32;
            *slot = min_val.wrapping_add(v);
        }
        return;
    }
    if BW == 32 {
        for (i, slot) in out[start..count].iter_mut().enumerate() {
            let idx = start + i;
            let v = unsafe { (ptr.add(idx * 4) as *const u32).read_unaligned() }.to_le();
            *slot = min_val.wrapping_add(v);
        }
        return;
    }
    let mask: u32 = if BW == 32 { u32::MAX } else { (1u32 << BW) - 1 };
    for (i, slot) in out[start..count].iter_mut().enumerate() {
        let bit_pos = (start + i) * BW;
        let word = unsafe { (ptr.add(bit_pos >> 3) as *const u64).read_unaligned() }.to_le();
        *slot = min_val.wrapping_add(((word >> (bit_pos & 7)) as u32) & mask);
    }
}

#[inline(always)]
fn unpack_col_block_const<const BW: usize>(
    tier: SimdTier,
    min_val: u32,
    win: &[u8],
    count: usize,
    out: &mut [u32; COL_BLOCK_SIZE],
) {
    let count = count.min(COL_BLOCK_SIZE);
    if count == 0 {
        return;
    }
    assert!((((count - 1) * BW) >> 3) + 8 <= win.len());

    let start = match tier {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        SimdTier::Avx512Bw if count >= 16 => {
            let full = count & !15;
            unsafe { crate::simd::unpack_col_block_avx512::<BW>(min_val, win, full, out) };
            full
        }
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        SimdTier::Avx2 if count >= 8 => {
            let full = count & !7;
            unsafe { crate::simd::unpack_col_block_avx2::<BW>(min_val, win, full, out) };
            full
        }
        #[cfg(target_arch = "aarch64")]
        SimdTier::Neon if count >= 4 => {
            let full = count & !3;
            unsafe { crate::simd::unpack_col_block_neon::<BW>(min_val, win, full, out) };
            full
        }
        _ => 0,
    };
    if start == count {
        return;
    }
    unpack_col_block_scalar::<BW>(min_val, win, start, count, out);
}

/// Compute a 128-bit range mask (`lo <= value[i] <= hi`) directly from a packed column block
/// without materializing `[u32; 128]` on the stack.
#[inline]
pub fn range_mask_col_block(
    blocks: &[ColBlock],
    data: &[u8],
    bi: usize,
    count: usize,
    lo: u32,
    hi: u32,
) -> u128 {
    let n = count.min(COL_BLOCK_SIZE);
    if n == 0 || lo > hi {
        return 0;
    }
    let valid_mask: u128 = if n == COL_BLOCK_SIZE {
        u128::MAX
    } else {
        (1u128 << n) - 1
    };
    let Some(b) = blocks.get(bi).copied() else {
        return if lo == 0 { valid_mask } else { 0 };
    };
    if b.max_val < lo || b.min_val > hi {
        return 0;
    }
    if b.min_val >= lo && b.max_val <= hi {
        return valid_mask;
    }
    if b.max_val <= b.min_val {
        return 0;
    }
    let (bw, _) = col_bw_mask(b.max_val - b.min_val);
    let base_off = b.data_off as usize;
    let end_off = base_off
        .saturating_add(((n - 1) * (bw as usize)) >> 3)
        .saturating_add(8);
    let Some(win) = data.get(base_off..end_off) else {
        return if b.min_val >= lo && b.min_val <= hi {
            valid_mask
        } else {
            0
        };
    };
    crate::simd::unpack_and_range_mask_u32_block128(b.min_val, b.max_val, win, n, lo, hi)
}

/// Unpack one entire block (`bi`) of up to `COL_BLOCK_SIZE` (128) values into a stack buffer.
#[inline]
pub fn unpack_col_block(
    blocks: &[ColBlock],
    data: &[u8],
    bi: usize,
    count: usize,
    out: &mut [u32; COL_BLOCK_SIZE],
) {
    unpack_col_block_on(detect_simd_tier(), blocks, data, bi, count, out);
}

/// [`unpack_col_block`] on a given `tier`, which this CPU must support.
#[inline(always)]
fn unpack_col_block_on(
    tier: SimdTier,
    blocks: &[ColBlock],
    data: &[u8],
    bi: usize,
    count: usize,
    out: &mut [u32; COL_BLOCK_SIZE],
) {
    let count = count.min(COL_BLOCK_SIZE);
    let Some(b) = blocks.get(bi).copied() else {
        out[..count].fill(0);
        return;
    };
    if b.max_val <= b.min_val || count == 0 {
        out[..count].fill(b.min_val);
        return;
    }
    let (bw, _) = col_bw_mask(b.max_val - b.min_val);
    let base_off = b.data_off as usize;
    let bw_usize = bw as usize;
    let end_off = base_off
        .saturating_add(((count - 1) * bw_usize) >> 3)
        .saturating_add(8);
    let Some(win) = data.get(base_off..end_off) else {
        out[..count].fill(b.min_val);
        return;
    };
    macro_rules! dispatch_bw {
        ($($w:literal),+ $(,)?) => {
            match bw {
                $($w => unpack_col_block_const::<$w>(tier, b.min_val, win, count, out),)+
                _ => out[..count].fill(b.min_val),
            }
        };
    }
    dispatch_bw!(
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
        26, 27, 28, 29, 30, 31, 32
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::simd::test_util::{next_u32, packed_deltas};

    #[test]
    fn unpack_matches_on_every_tier_width_and_count_without_overreading() {
        let mut rng = 0x9E37_79B9_7F4A_7C15u64;
        for bw in 1usize..=32 {
            let span = ((1u64 << bw) - 1) as u32;
            for count in 1usize..=COL_BLOCK_SIZE {
                let (deltas, win) = packed_deltas(bw, count, &mut rng);
                let min_val = next_u32(&mut rng) % (u32::MAX - span).max(1);
                let block = ColBlock {
                    min_val,
                    max_val: min_val + span,
                    data_off: 0,
                };
                for tier in SimdTier::supported() {
                    let mut out = [0xDEAD_BEEFu32; COL_BLOCK_SIZE];
                    unpack_col_block_on(tier, &[block], win.get(), 0, count, &mut out);
                    for (i, &v) in out.iter().enumerate() {
                        // Slots past `count` keep whatever they held.
                        let want = deltas.get(i).map_or(0xDEAD_BEEF, |&d| min_val + d);
                        assert_eq!(v, want, "{tier:?} bw={bw} count={count} i={i}");
                    }
                }
            }
        }
    }

    #[test]
    fn bitset_intersection_matches_on_every_tier() {
        let mut rng = 0x2545_F491_4F6C_DD1Du64;
        for num_blocks in (1usize..=1_400).step_by(37) {
            for sets in 1usize..=4 {
                let keep: Vec<Vec<u32>> = (0..sets)
                    .map(|_| {
                        // Whole empty words exercise the early exits.
                        let gap = next_u32(&mut rng) % 5;
                        (0..num_blocks as u32)
                            .filter(|b| (b >> 6) % 5 != gap && next_u32(&mut rng) % 3 != 0)
                            .collect()
                    })
                    .collect();
                let encoded: Vec<Vec<u8>> = keep
                    .iter()
                    .map(|ids| {
                        let mut buf = Vec::new();
                        encode_bitset_posting(ids, num_blocks, &mut buf);
                        buf
                    })
                    .collect();
                let views: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();
                let want: Vec<u32> = (0..num_blocks as u32)
                    .filter(|b| keep.iter().all(|ids| ids.binary_search(b).is_ok()))
                    .collect();
                for tier in SimdTier::supported() {
                    let mut got = Vec::new();
                    intersect_multiple_bitsets_on(tier, &views, num_blocks as u32, &mut got);
                    assert_eq!(got, want, "{tier:?} num_blocks={num_blocks} sets={sets}");
                }
            }
        }
    }

    #[test]
    fn packed_u32_column_roundtrip_all_bit_widths() {
        let mut vals = Vec::new();
        // Block 0: constant (bw = 0)
        vals.extend(std::iter::repeat_n(42_000u32, 128));
        // Block 1: small deltas (bw = 7)
        for i in 0..128u32 {
            vals.push(1_700_000_000 + i);
        }
        // Block 2: full 32-bit span (bw = 32)
        for i in 0..128u32 {
            vals.push(if i % 2 == 0 { 0 } else { u32::MAX - i });
        }
        // Partial final block (37 entries, bw = 19)
        for i in 0..37u32 {
            vals.push(100 + i * 10_000);
        }

        let (blocks, data) = encode_packed_u32_column(&vals);
        assert_eq!(blocks.len(), 4);
        assert!(data.len() < vals.len() * 4);
        for (i, &expected) in vals.iter().enumerate() {
            assert_eq!(
                packed_col_get(&blocks, &data, i as u32),
                expected,
                "idx={i}"
            );
        }
        let mut buf = [0u32; COL_BLOCK_SIZE];
        for (bi, chunk) in vals.chunks(COL_BLOCK_SIZE).enumerate() {
            unpack_col_block(&blocks, &data, bi, chunk.len(), &mut buf);
            assert_eq!(&buf[..chunk.len()], chunk, "block={bi}");
        }

        // Exercise multi-chunk Rayon parallel bit-packer (`> 1,048,576` values) across mixed spans.
        let big: Vec<u32> = (0..1_100_013u32)
            .map(|i| match (i >> 7) % 4 {
                0 => 777,
                1 => 1_700_000_000 + (i & 63),
                2 => i.wrapping_mul(2_654_435_761),
                _ => i * 13,
            })
            .collect();
        let (b2, d2) = encode_packed_u32_column(&big);
        for &probe in &[0usize, 127, 524_287, 524_288, 524_289, 1_048_576, 1_100_012] {
            assert_eq!(
                packed_col_get(&b2, &d2, probe as u32),
                big[probe],
                "probe={probe}"
            );
        }
    }

    #[test]
    fn simd_unpack_matches_scalar_exact_for_all_bit_widths_0_to_32() {
        for bw in 0u32..=32 {
            let max_delta: u32 = match bw {
                0 => 0,
                32 => u32::MAX,
                w => (1u32 << w) - 1,
            };
            let min_val: u32 = if bw == 32 {
                0
            } else {
                1_000_000u32.min(u32::MAX - max_delta)
            };
            for &count in &[1usize, 7, 15, 16, 17, 31, 32, 37, 64, 127, 128] {
                let mut vals = Vec::with_capacity(count);
                let mut rng = 0x9E37_79B9_7F4A_7C15u64 ^ ((bw as u64) << 32) ^ (count as u64);
                for i in 0..count {
                    rng = rng
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    let delta = if bw == 0 || i == 0 {
                        0
                    } else if i == count - 1 {
                        // Force exact bit-width `bw` so the block encodes at `bw` (not smaller)!
                        max_delta
                    } else {
                        ((rng >> 32) as u32) & max_delta
                    };
                    vals.push(min_val.wrapping_add(delta));
                }
                let (blocks, data) = encode_packed_u32_column(&vals);
                assert_eq!(blocks.len(), 1);
                if count >= 2 {
                    let span = blocks[0].max_val - blocks[0].min_val;
                    let actual_bw = if span == 0 {
                        0
                    } else {
                        32 - span.leading_zeros()
                    };
                    assert_eq!(actual_bw, bw, "bw={bw} count={count}");
                }

                let mut simd_out = [0xDEAD_BEEFu32; COL_BLOCK_SIZE];
                unpack_col_block(&blocks, &data, 0, count, &mut simd_out);

                let mut scalar_out = [0xDEAD_BEEFu32; COL_BLOCK_SIZE];
                for (i, slot) in scalar_out.iter_mut().enumerate().take(count) {
                    *slot = packed_col_get(&blocks, &data, i as u32);
                }
                assert_eq!(
                    &simd_out[..count],
                    &scalar_out[..count],
                    "SIMD vs scalar mismatch at bw={bw} count={count}"
                );
                assert_eq!(
                    &simd_out[..count],
                    &vals[..],
                    "unpack vs source mismatch at bw={bw} count={count}"
                );
                // Guard: unpack must never clobber slots past `count`.
                assert!(
                    simd_out[count..].iter().all(|&x| x == 0xDEAD_BEEF),
                    "overwrote past count={count} at bw={bw}"
                );
            }
        }
    }

    #[test]
    fn fused_unpack_and_range_mask_matches_scalar_all_bit_widths_0_to_32() {
        for bw in 0u32..=32 {
            let max_delta: u32 = match bw {
                0 => 0,
                32 => u32::MAX,
                w => (1u32 << w) - 1,
            };
            let min_val: u32 = if bw == 32 {
                0
            } else {
                1_000_000u32.min(u32::MAX - max_delta)
            };
            for &count in &[1usize, 7, 15, 16, 17, 31, 32, 37, 64, 127, 128] {
                let mut vals = Vec::with_capacity(count);
                let mut rng = 0x517C_C1B7_2722_0A95u64 ^ ((bw as u64) << 32) ^ (count as u64);
                for i in 0..count {
                    rng = rng
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    let delta = if bw == 0 || i == 0 {
                        0
                    } else if i == count - 1 {
                        max_delta
                    } else {
                        ((rng >> 32) as u32) & max_delta
                    };
                    vals.push(min_val.wrapping_add(delta));
                }
                let (blocks, data) = encode_packed_u32_column(&vals);
                let mid = min_val.saturating_add(max_delta / 2);
                let q1 = min_val.saturating_add(max_delta / 4);
                let q3 = min_val.saturating_add((max_delta / 4).saturating_mul(3));
                let ranges = [
                    (0, u32::MAX),
                    (min_val, min_val.saturating_add(max_delta)),
                    (0, mid),
                    (mid, u32::MAX),
                    (q1, q3),
                    (min_val.saturating_add(1), u32::MAX),
                    (0, min_val.saturating_sub(1)),
                    (
                        min_val.saturating_add(max_delta).saturating_add(1),
                        u32::MAX,
                    ),
                    (q3.saturating_add(1), q1), // inverted
                ];
                for (lo, hi) in ranges {
                    let mut want = 0u128;
                    for (i, &v) in vals.iter().enumerate() {
                        if v >= lo && v <= hi {
                            want |= 1u128 << i;
                        }
                    }
                    let got = range_mask_col_block(&blocks, &data, 0, count, lo, hi);
                    assert_eq!(
                        got, want,
                        "fused unpack+range mismatch bw={bw} count={count} lo={lo} hi={hi}"
                    );
                }
            }
        }
    }

    #[test]
    fn posting_rle_near_u32_max_does_not_overflow() {
        let mut corrupt = Vec::new();
        write_varint(u32::MAX - 2, &mut corrupt);
        corrupt.push(0x00);
        write_varint(10, &mut corrupt);
        let mut out = Vec::new();
        decode_postings_range(&corrupt, u32::MAX - 5, u32::MAX, &mut out);
        assert_eq!(out, vec![u32::MAX - 2, u32::MAX - 1]);

        let mut cands = vec![u32::MAX - 2, u32::MAX - 1, u32::MAX];
        intersect_postings(&mut cands, &corrupt);
        assert_eq!(cands, vec![u32::MAX - 2, u32::MAX - 1, u32::MAX]);
    }

    #[test]
    fn intersect_multiple_bitsets_large_avx512_and_tail_parity() {
        let num_blocks = 1_205usize; // 19 u64 words: 2 full 512-bit ZMM chunks + 3 tail words
        let a: Vec<u32> = (0..num_blocks as u32).filter(|x| x % 3 == 0).collect();
        let b: Vec<u32> = (0..num_blocks as u32).filter(|x| x % 5 == 0).collect();
        let c: Vec<u32> = (0..num_blocks as u32).filter(|x| x % 7 == 0).collect();
        let (mut ba, mut bb, mut bc) = (Vec::new(), Vec::new(), Vec::new());
        encode_bitset_posting(&a, num_blocks, &mut ba);
        encode_bitset_posting(&b, num_blocks, &mut bb);
        encode_bitset_posting(&c, num_blocks, &mut bc);
        let mut got = Vec::new();
        intersect_multiple_bitsets(&[&ba, &bb, &bc], num_blocks as u32, &mut got);
        let want: Vec<u32> = (0..num_blocks as u32).filter(|x| x % 105 == 0).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn posting_codec_roundtrip_and_intersect() {
        let ids = vec![5, 6, 7, 8, 9, 10, 42, 100, 101, 102, 5000, 5001, 99999];
        let mut encoded = Vec::new();
        encode_postings(&ids, &mut encoded);
        assert!(encoded.len() < ids.len() * 2);

        let mut decoded = Vec::new();
        decode_postings_range(&encoded, 0, u32::MAX, &mut decoded);
        assert_eq!(decoded, ids);

        let mut ranged = Vec::new();
        decode_postings_range(&encoded, 7, 102, &mut ranged);
        assert_eq!(ranged, vec![7, 8, 9, 10, 42, 100, 101]);

        let mut cands = vec![1, 6, 8, 42, 99, 101, 5001, 88888, 99999];
        intersect_postings(&mut cands, &encoded);
        assert_eq!(cands, vec![6, 8, 42, 101, 5001, 99999]);
    }

    #[test]
    fn bitset_posting_codec_and_intersections() {
        let num_blocks = 195usize; // non-multiple of 64 (4 u64 words = 32 bytes)
        let a: Vec<u32> = (0..num_blocks as u32).filter(|x| x % 3 == 0).collect();
        let b: Vec<u32> = (0..num_blocks as u32).filter(|x| x % 5 == 0).collect();
        let c: Vec<u32> = (0..num_blocks as u32).filter(|x| x % 2 == 0).collect();

        let (mut ba, mut bb, mut bc) = (Vec::new(), Vec::new(), Vec::new());
        encode_bitset_posting(&a, num_blocks, &mut ba);
        encode_bitset_posting(&b, num_blocks, &mut bb);
        encode_bitset_posting(&c, num_blocks, &mut bc);
        assert_eq!(ba.len(), num_blocks.div_ceil(64) * 8);

        let mut decoded = Vec::new();
        decode_bitset_postings_range(&ba, 0, num_blocks as u32, &mut decoded);
        assert_eq!(decoded, a);

        let mut ranged = Vec::new();
        decode_bitset_postings_range(&ba, 10, 140, &mut ranged);
        let want_ranged: Vec<u32> = a
            .iter()
            .copied()
            .filter(|&x| (10..140).contains(&x))
            .collect();
        assert_eq!(ranged, want_ranged);

        // Multi-bitset word-wise intersection (`a & b & c` = multiples of 30)
        let mut multi = Vec::new();
        intersect_multiple_bitsets(&[&ba, &bb, &bc], num_blocks as u32, &mut multi);
        let want_multi: Vec<u32> = (0..num_blocks as u32).filter(|x| x % 30 == 0).collect();
        assert_eq!(multi, want_multi);

        // Varint-decoded candidates intersected against bitset
        let mut var_cands = vec![0, 3, 5, 15, 30, 63, 64, 65, 180, 194, 195, 500];
        intersect_bitset_postings(&mut var_cands, &bb);
        assert_eq!(var_cands, vec![0, 5, 15, 30, 65, 180]);
    }

    #[test]
    fn name_off_block_o1_spans() {
        let mut blk = NameOffBlock {
            base_off: 1000,
            rel_end: [0u16; NAME_BLOCK_SIZE],
        };
        let lens = [0usize, 5, 12, 1, 255];
        let mut rel = 0u16;
        for (i, &l) in lens.iter().enumerate() {
            rel += l as u16;
            blk.rel_end[i] = rel;
        }
        for slot in &mut blk.rel_end[lens.len()..] {
            *slot = rel;
        }
        assert_eq!(blk.span(0), (1000, 1000));
        assert_eq!(blk.len_at(0), 0);
        assert_eq!(blk.span(1), (1000, 1005));
        assert_eq!(blk.len_at(1), 5);
        assert_eq!(blk.span(2), (1005, 1017));
        assert_eq!(blk.span(3), (1017, 1018));
        assert_eq!(blk.span(4), (1018, 1273));
        assert_eq!(blk.len_at(4), 255);
        assert_eq!(blk.end_at(31), 1273);
    }

    #[test]
    fn decode_postings_until_caps_rle_near_u32_max() {
        let mut raw = Vec::new();
        write_varint(u32::MAX - 2, &mut raw);
        raw.push(0x00);
        write_varint(u32::MAX, &mut raw);
        let mut out = Vec::new();
        decode_postings_until(&raw, |id| {
            out.push(id);
            true
        });
        assert_eq!(out, vec![u32::MAX - 2, u32::MAX - 1, u32::MAX]);
    }
}
