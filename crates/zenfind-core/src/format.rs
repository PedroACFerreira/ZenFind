//! Zero-copy columnar binary index format (`ZFNIDX03`) for ZenFind.
//!
//! Layout improvements in v3 (~43% smaller on disk & faster trigram search than v2):
//! - Compact 8-byte `EntryRec` (8 entries per 64-byte cache line) storing `name_id: u32`, `flags: u16`,
//!   and `depth: u8`, paired with a 12-byte `DirRec` table (`entry_id`, `parent_id`, `subtree_end`)
//!   and an O(1) 512-entry popcount `dir_rank` bitmap (files inherit their parent from the nearest
//!   preceding directory in DFS preorder).
//! - Block-32 unique-name trigram index (`trigram_table` + `trigram_postings`) with inline-singleton
//!   `name_entry_meta` + `name_postings` (~3x smaller trigram postings & faster duplicate-name queries).
//! - Block-128 bit-packed `sizes` and `mtimes` (`ColBlock` min/max headers double as zero-heap
//!   mmap zone maps at 8x finer granularity than v2!).
//! - Compressed extension inverted index (`ext_index` + `ext_postings`).

pub const INDEX_MAGIC: [u8; 8] = *b"ZFNIDX03";
pub const INDEX_VERSION: u32 = 3;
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
        let mut f = (ext_id.min(ENTRY_EXT_MAX)) << ENTRY_EXT_SHIFT;
        if is_dir {
            f |= ENTRY_FLAG_DIR;
        }
        if is_symlink {
            f |= ENTRY_FLAG_SYMLINK;
        }
        if is_hidden {
            f |= ENTRY_FLAG_HIDDEN;
        }
        f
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
    /// Low 24 bits = trigram; bit 24 = elided stop-trigram; `u32::MAX` = empty slot.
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
            let run_start = cur + 1;
            let run_end = cur.saturating_add(run) + 1;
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
                let run_start = cur + 1;
                let run_end_incl = cur.saturating_add(run);
                cur = run_end_incl;
                if run_end_incl < candidates[ci] {
                    continue;
                }
                if run_start > max_cand {
                    break;
                }
                while ci < candidates.len() && candidates[ci] < run_start {
                    ci += 1;
                }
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
                    if bw == 32 && acc_bits >= 32 {
                        data.extend_from_slice(&(acc as u32).to_le_bytes());
                        acc = 0;
                        acc_bits = 0;
                    }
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

/// O(1) random access into a block-128 bit-packed `u32` column.
#[inline(always)]
pub fn packed_col_get(blocks: &[ColBlock], data: &[u8], id: u32) -> u32 {
    let Some(b) = blocks.get((id >> COL_BLOCK_SHIFT) as usize).copied() else {
        return 0;
    };
    if b.max_val <= b.min_val {
        return b.min_val;
    }
    let span = b.max_val - b.min_val;
    let bw = 32 - span.leading_zeros();
    let bit_pos = ((id as usize) & (COL_BLOCK_SIZE - 1)) * (bw as usize);
    let byte_off = (b.data_off as usize).saturating_add(bit_pos >> 3);
    let Some(slice) = data.get(byte_off..byte_off.saturating_add(8)) else {
        return b.min_val;
    };
    let word = u64::from_le_bytes(slice.try_into().unwrap());
    let mask = if bw == 32 { u32::MAX } else { (1u32 << bw) - 1 };
    b.min_val
        .wrapping_add(((word >> (bit_pos & 7)) as u32) & mask)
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
    let Some(b) = blocks.get(bi).copied() else {
        out[..count].fill(0);
        return;
    };
    if b.max_val <= b.min_val {
        out[..count].fill(b.min_val);
        return;
    }
    let span = b.max_val - b.min_val;
    let bw = 32 - span.leading_zeros();
    let mask = if bw == 32 { u32::MAX } else { (1u32 << bw) - 1 };
    let base_off = b.data_off as usize;
    let bw_usize = bw as usize;
    let end_off = base_off
        .saturating_add((count * bw_usize).div_ceil(8))
        .saturating_add(8);
    let Some(win) = data.get(base_off..end_off) else {
        out[..count].fill(b.min_val);
        return;
    };
    let mut bit_pos = 0usize;
    for slot in out.iter_mut().take(count) {
        let byte_off = bit_pos >> 3;
        let word = unsafe { (win.as_ptr().add(byte_off) as *const u64).read_unaligned() }.to_le();
        *slot = b
            .min_val
            .wrapping_add(((word >> (bit_pos & 7)) as u32) & mask);
        bit_pos += bw_usize;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
