//! Precomputed case-fold, Unicode `ſ`/`K`, accented-extension, and `dupe:`/`sizedupe:`/`dmdupe:`
//! lookup tables (`ZFNCFLD2`), embedded behind the last section of `.zfn` or mapped from `<index>.cfold`.

use std::io::{Seek, SeekFrom, Write};
use std::mem::{align_of, size_of};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};

use rayon::prelude::*;

use crate::format::{
    ALIAS_BUCKET_SHIFT, COL_DUPE_TOP, COL_DUPE_TOPS, IndexHeader, NAME_BLOCK_SHIFT,
    NAME_BLOCK_SIZE, NAME_TABLES_FOOTER_MAGIC, NAME_TABLES_MAGIC, NAME_TABLES_TOPS, NameDupeTopRec,
    NameOffBlock, NameTablesHeader, align8, fx_checksum,
};
use crate::index::{
    Advice, MmapIndex, RawMmap, TMP_SEQ, TempFileGuard, folded_ext_key, private_file_options,
    replace_file, slice_as_bytes,
};
use crate::query::SortBy;

const SORT_ORDERS: usize = SortBy::ModifiedAsc as usize + 1;

/// Smallest index, in unique names, for which a `.cfold` sidecar saves more time than it costs to open.
pub(crate) const SIDECAR_MIN_NAMES: u32 = 16_384;

pub(crate) fn sidecar_path(index: &Path) -> PathBuf {
    let mut p = index.as_os_str().to_os_string();
    p.push(".cfold");
    p.into()
}

/// A table worked out in memory, or zero-copy mapped inside `.zfn` / `.cfold`.
pub(crate) enum Table<T: 'static> {
    Owned(Box<[T]>),
    Mapped(&'static [T]),
}

impl<T> std::ops::Deref for Table<T> {
    type Target = [T];
    #[inline(always)]
    fn deref(&self) -> &[T] {
        match self {
            Self::Owned(v) => v,
            Self::Mapped(v) => v,
        }
    }
}

impl<T> From<Vec<T>> for Table<T> {
    fn from(v: Vec<T>) -> Self {
        Self::Owned(v.into_boxed_slice())
    }
}

/// Compact table mapping ASCII case-fold duplicate `name_id`s to their canonical (lowest) `name_id`.
pub struct CaseFoldAliases {
    has_alias: Table<u64>,
    buckets: Table<u32>,
    pairs: Table<[u32; 2]>,
    by_canon: Table<u32>,
    unique_names: u32,
}

impl CaseFoldAliases {
    fn from_pairs(has_alias: Vec<u64>, mut pairs: Vec<[u32; 2]>, unique_names: usize) -> Self {
        pairs.par_sort_unstable();
        let mut buckets = vec![0u32; alias_bucket_count(unique_names)];
        for &[alias, _] in &pairs {
            buckets[(alias >> ALIAS_BUCKET_SHIFT) as usize + 1] += 1;
        }
        let mut end = 0;
        for b in &mut buckets {
            end += *b;
            *b = end;
        }
        let mut by_canon: Vec<u32> = (0..pairs.len() as u32).collect();
        by_canon.par_sort_unstable_by_key(|&i| (pairs[i as usize][1], i));
        Self {
            has_alias: has_alias.into(),
            buckets: buckets.into(),
            pairs: pairs.into(),
            by_canon: by_canon.into(),
            unique_names: unique_names as u32,
        }
    }

    #[inline(always)]
    pub fn has_alias_bit(&self, nid: u32) -> bool {
        let idx = nid as usize;
        self.has_alias
            .get(idx >> 6)
            .is_some_and(|&w| ((w >> (idx & 63)) & 1) != 0)
    }

    pub fn iter_canon_pairs(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        let limit = self.unique_names;
        self.pairs
            .iter()
            .map(|&[alias, canon]| (alias, canon))
            .filter(move |&(a, c)| a < limit && c < limit)
    }

    pub(crate) fn pairs_by_canon(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        let limit = self.unique_names;
        self.by_canon
            .iter()
            .filter_map(|&i| self.pairs.get(i as usize))
            .map(|&[alias, canon]| (alias, canon))
            .filter(move |&(a, c)| a < limit && c < limit)
    }

    pub(crate) fn aliases_of(&self, canon: u32) -> impl Iterator<Item = u32> + '_ {
        let limit = self.unique_names;
        let canon_at = |i: u32| self.pairs.get(i as usize).map_or(u32::MAX, |p| p[1]);
        let from = if self.has_alias_bit(canon) {
            self.by_canon.partition_point(|&i| canon_at(i) < canon)
        } else {
            self.by_canon.len()
        };
        self.by_canon[from..]
            .iter()
            .filter_map(|&i| self.pairs.get(i as usize))
            .take_while(move |p| p[1] == canon)
            .map(|p| p[0])
            .filter(move |&a| a < limit)
    }

    #[inline(always)]
    pub fn canonical_of(&self, nid: u32) -> u32 {
        if !self.has_alias_bit(nid) {
            nid
        } else {
            self.lookup_canon(nid).unwrap_or(nid)
        }
    }

    fn lookup_canon(&self, nid: u32) -> Option<u32> {
        let b = (nid >> ALIAS_BUCKET_SHIFT) as usize;
        let (&lo, &hi) = (self.buckets.get(b)?, self.buckets.get(b + 1)?);
        let bucket = self.pairs.get(lo as usize..hi as usize)?;
        let i = bucket.binary_search_by_key(&nid, |p| p[0]).ok()?;
        Some(bucket[i][1]).filter(|&c| c < self.unique_names)
    }
}

fn alias_bucket_count(unique_names: usize) -> usize {
    unique_names.div_ceil(1 << ALIAS_BUCKET_SHIFT) + 1
}

pub(crate) struct NameDupeTop {
    pub total: u64,
    pub first: Table<u32>,
}

#[derive(Default)]
pub(crate) struct NameDupeSlot {
    pub top: OnceLock<NameDupeTop>,
    pub asked: AtomicBool,
}

/// Precomputed `sizedupe:` (`idx = 0`) or `dmdupe:` (`idx = 1`) bitmaps + top-`COL_DUPE_TOP` lists.
pub(crate) struct ColDupeTables {
    pub total: u32,
    pub dupe_bits: Table<u64>,
    pub pair_bits: Table<u64>,
    pub tops: [Table<u32>; COL_DUPE_TOPS],
}

impl ColDupeTables {
    #[inline(always)]
    pub fn is_dupe(&self, id: u32) -> bool {
        let i = id as usize;
        self.dupe_bits
            .get(i >> 6)
            .is_some_and(|&w| ((w >> (i & 63)) & 1) != 0)
    }

    #[inline(always)]
    pub fn is_pair(&self, id: u32) -> bool {
        let i = id as usize;
        self.pair_bits
            .get(i >> 6)
            .is_some_and(|&w| ((w >> (i & 63)) & 1) != 0)
    }

    #[inline]
    pub fn top_for(&self, sort: SortBy, negated: bool) -> Option<&[u32]> {
        let slot = if negated {
            match sort {
                SortBy::Relevance => 6,
                _ => return None,
            }
        } else {
            match sort {
                SortBy::NameAsc => 0,
                SortBy::NameDesc => 1,
                SortBy::SizeDesc => 2,
                SortBy::SizeAsc => 3,
                SortBy::ModifiedDesc => 4,
                SortBy::ModifiedAsc => 5,
                SortBy::Relevance | SortBy::PathAsc | SortBy::PathDesc => return None,
            }
        };
        Some(&self.tops[slot])
    }
}

#[derive(Default)]
pub(crate) struct ColDupeSlot {
    pub tables: OnceLock<ColDupeTables>,
    pub asked: AtomicBool,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum EnsureState {
    #[default]
    Idle,
    Building,
    Done,
}

#[derive(Default)]
pub(crate) struct NameTablesCache {
    case_fold_aliases: OnceLock<CaseFoldAliases>,
    unicode_sk_name_ids: OnceLock<Box<[u32]>>,
    folded_ascii_exts: OnceLock<Box<[[u8; 17]]>>,
    name_dupe_tops: [NameDupeSlot; 2 * SORT_ORDERS],
    col_dupes: [ColDupeSlot; 2],
    stored_names: OnceLock<Option<StoredNames>>,
    written_names: OnceLock<StoredNames>,
    ensure_done: AtomicBool,
    ensure_state: Mutex<EnsureState>,
    ensure_cv: Condvar,
    #[cfg(test)]
    disable_col_dupes: AtomicBool,
}

#[inline]
fn casefold_hash32(bytes: &[u8]) -> u32 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h = (h ^ (b.to_ascii_lowercase() as u64)).wrapping_mul(0x0000_0100_0000_01B3);
    }
    h ^= (bytes.len() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (h ^ (h >> 32)) as u32
}

pub(crate) fn alias_bloom_bits(unique_names: usize) -> usize {
    (unique_names as u64)
        .saturating_mul(10)
        .next_power_of_two()
        .clamp(1 << 16, 1 << 28) as usize
}

fn build_case_fold_aliases(idx: &MmapIndex) -> CaseFoldAliases {
    use std::sync::atomic::AtomicU64;

    let unc = idx.unique_name_count() as usize;
    let words = unc.div_ceil(64);
    let no_aliases = || CaseFoldAliases::from_pairs(vec![0u64; words], Vec::new(), unc);
    if unc < 2 {
        return no_aliases();
    }

    let bloom_bits = alias_bloom_bits(unc);
    let bloom: Vec<AtomicU64> = (0..bloom_bits / 64).map(|_| AtomicU64::new(0)).collect();
    let bloom_mask = bloom_bits - 1;
    let probes = |h: u32| {
        let h2 = (h as u64 ^ 0x5bd1_e995).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32;
        [h as usize & bloom_mask, h2 as usize & bloom_mask]
    };

    const STRIDE: usize = 32_768;
    let mut hashes = vec![0u32; unc];
    let mut upper = vec![0u64; words];
    hashes
        .par_chunks_mut(STRIDE)
        .zip(upper.par_chunks_mut(STRIDE / 64))
        .enumerate()
        .for_each(|(ci, (hashes, upper))| {
            for (i, slot) in hashes.iter_mut().enumerate() {
                let nb = idx.name_bytes_by_id((ci * STRIDE + i) as u32);
                *slot = casefold_hash32(nb);
                if nb.iter().any(u8::is_ascii_uppercase) {
                    upper[i >> 6] |= 1u64 << (i & 63);
                    for b in probes(*slot) {
                        bloom[b >> 6].fetch_or(1u64 << (b & 63), Ordering::Relaxed);
                    }
                }
            }
        });
    if upper.iter().all(|&w| w == 0) {
        return no_aliases();
    }

    let batches: Vec<Vec<(u32, u32)>> = hashes
        .par_chunks(STRIDE)
        .zip(upper.par_chunks(STRIDE / 64))
        .enumerate()
        .map(|(ci, (hashes, upper))| {
            let mut local = Vec::new();
            for (i, &h) in hashes.iter().enumerate() {
                if (upper[i >> 6] >> (i & 63)) & 1 != 0
                    || probes(h)
                        .iter()
                        .all(|&b| (bloom[b >> 6].load(Ordering::Relaxed) >> (b & 63)) & 1 != 0)
                {
                    local.push((h, (ci * STRIDE + i) as u32));
                }
            }
            local
        })
        .collect();
    drop((bloom, hashes, upper));
    let mut cands = batches.concat();
    drop(batches);
    cands.par_sort_unstable();

    let mut has_alias = vec![0u64; words];
    let mut pairs: Vec<[u32; 2]> = Vec::new();
    let mut i = 0;
    while i < cands.len() {
        let h = cands[i].0;
        let start = i;
        while i < cands.len() && cands[i].0 == h {
            i += 1;
        }
        let run = &cands[start..i];
        if run.len() < 2 {
            continue;
        }
        let n0 = run[0].1;
        let b0 = idx.name_bytes_by_id(n0);
        if run[1..]
            .iter()
            .all(|&(_, n)| b0.eq_ignore_ascii_case(idx.name_bytes_by_id(n)))
        {
            let u0 = n0 as usize;
            has_alias[u0 >> 6] |= 1u64 << (u0 & 63);
            for &(_, n) in &run[1..] {
                let u = n as usize;
                has_alias[u >> 6] |= 1u64 << (u & 63);
                pairs.push([n, n0]);
            }
        } else {
            let mut used = vec![false; run.len()];
            for a in 0..run.len() {
                if used[a] {
                    continue;
                }
                let canon = run[a].1;
                let ba = idx.name_bytes_by_id(canon);
                let mut has_any = false;
                for b in (a + 1)..run.len() {
                    if !used[b] && ba.eq_ignore_ascii_case(idx.name_bytes_by_id(run[b].1)) {
                        used[b] = true;
                        has_any = true;
                        let n = run[b].1;
                        let u = n as usize;
                        has_alias[u >> 6] |= 1u64 << (u & 63);
                        pairs.push([n, canon]);
                    }
                }
                if has_any {
                    let uc = canon as usize;
                    has_alias[uc >> 6] |= 1u64 << (uc & 63);
                }
            }
        }
    }
    drop(cands);
    crate::trim_allocator();

    CaseFoldAliases::from_pairs(has_alias, pairs, unc)
}

pub(crate) struct NameTables {
    aliases: CaseFoldAliases,
    sk: Box<[u32]>,
    exts: Box<[[u8; 17]]>,
    tops: Vec<NameDupeTop>,
    col_dupes: [ColDupeTables; 2],
}

impl NameTables {
    pub(crate) fn build(idx: &MmapIndex) -> Self {
        let aliases = build_case_fold_aliases(idx);
        let sk = find_unicode_sk_names(idx);
        let exts = find_folded_ascii_exts(idx);
        idx.release_cold_pages();
        let tops = crate::search::all_name_dupe_tops(idx, &aliases);
        debug_assert_eq!(tops.len(), NAME_TABLES_TOPS);
        idx.release_cold_pages();
        crate::trim_allocator();
        let col_dupes = crate::search::build_all_col_dupe_tables(idx);
        idx.release_cold_pages();
        crate::trim_allocator();
        Self {
            aliases,
            sk,
            exts,
            tops,
            col_dupes,
        }
    }

    /// Stream encoded `ZFNCFLD2` tables directly to `writer` via a 512 KiB chunk buffer (never
    /// allocating a giant 26 MiB `Vec<u8>` in RAM), returning total bytes written.
    pub(crate) fn write_to(
        &self,
        writer: &mut (impl Write + Seek),
        idx: &IndexHeader,
    ) -> std::io::Result<u64> {
        struct BodyStream<'a, W: Write> {
            w: &'a mut W,
            buf: Vec<u8>,
            body_len: u64,
            chunk_idx: u64,
            body_h: u64,
        }
        impl<W: Write> BodyStream<'_, W> {
            fn push_bytes(&mut self, mut src: &[u8]) -> std::io::Result<()> {
                while !src.is_empty() {
                    let space = CHECKSUM_CHUNK - self.buf.len();
                    let take = src.len().min(space);
                    self.buf.extend_from_slice(&src[..take]);
                    src = &src[take..];
                    self.body_len += take as u64;
                    if self.buf.len() == CHECKSUM_CHUNK {
                        self.flush_full_chunk()?;
                    }
                }
                Ok(())
            }
            fn push_table<T>(&mut self, table: &[T]) -> std::io::Result<()> {
                let raw = slice_as_bytes(table);
                self.push_bytes(raw)?;
                let pad = (align8(self.body_len) - self.body_len) as usize;
                if pad > 0 {
                    self.push_bytes(&[0u8; 8][..pad])?;
                }
                Ok(())
            }
            fn flush_full_chunk(&mut self) -> std::io::Result<()> {
                let h = hash_chunk_ilp(self.chunk_idx, &self.buf);
                self.body_h ^= h.rotate_left(((self.chunk_idx as usize * 7) & 63) as u32);
                self.chunk_idx += 1;
                self.w.write_all(&self.buf)?;
                self.buf.clear();
                Ok(())
            }
            fn finish(mut self) -> std::io::Result<(u64, u64)> {
                if !self.buf.is_empty() {
                    let h = hash_chunk_ilp(self.chunk_idx, &self.buf);
                    self.body_h ^= h.rotate_left(((self.chunk_idx as usize * 7) & 63) as u32);
                    self.w.write_all(&self.buf)?;
                    self.buf.clear();
                }
                Ok((self.body_len, self.body_h))
            }
        }

        let start_pos = writer.stream_position()?;
        let mut header = NameTablesHeader {
            pair_count: self.aliases.pairs.len() as u32,
            sk_count: self.sk.len() as u32,
            ext_count: self.exts.len() as u32,
            size_dupe_total: self.col_dupes[0].total,
            mtime_dupe_total: self.col_dupes[1].total,
            ..name_tables_header_for(idx)
        };
        writer.write_all(slice_as_bytes(&[header]))?;

        let mut stream = BodyStream {
            w: writer,
            buf: Vec::with_capacity(CHECKSUM_CHUNK),
            body_len: 0,
            chunk_idx: 0,
            body_h: 0,
        };
        stream.push_table(&self.sk)?;
        stream.push_table(&self.exts)?;
        for top in &self.tops {
            let rec = NameDupeTopRec {
                total: top.total,
                listed: top.first.len() as u32,
                _pad: 0,
            };
            stream.push_table(&[rec])?;
        }
        let ids: Vec<u32> = self
            .tops
            .iter()
            .flat_map(|t| t.first.iter().copied())
            .collect();
        stream.push_table(&ids)?;
        stream.push_table(&self.aliases.has_alias)?;
        stream.push_table(&self.aliases.buckets)?;
        stream.push_table(&self.aliases.pairs)?;
        stream.push_table(&self.aliases.by_canon)?;

        let mut col_listed = [0u32; COL_DUPE_TOPS * 2];
        let mut col_ids = Vec::with_capacity(COL_DUPE_TOPS * 2 * COL_DUPE_TOP);
        for (ci, col) in self.col_dupes.iter().enumerate() {
            for (ti, top) in col.tops.iter().enumerate() {
                col_listed[ci * COL_DUPE_TOPS + ti] = top.len() as u32;
                col_ids.extend_from_slice(top);
            }
        }
        stream.push_table(&col_listed)?;
        stream.push_table(&col_ids)?;

        for col in &self.col_dupes {
            stream.push_table(&col.dupe_bits)?;
            stream.push_table(&col.pair_bits)?;
        }

        let (body_len, body_h) = stream.finish()?;
        header.total_len = (size_of::<NameTablesHeader>() as u64) + body_len;
        let base_h = {
            let mut h0 = header;
            h0._pad = 0;
            h0.checksum = 0;
            fx_checksum(slice_as_bytes(&[h0])).rotate_left(1)
        };
        header.checksum = base_h ^ body_h;
        header._pad = header_stamp_u32(header);

        writer.seek(SeekFrom::Start(start_pos))?;
        writer.write_all(slice_as_bytes(&[header]))?;
        writer.seek(SeekFrom::Start(start_pos + header.total_len))?;
        Ok(header.total_len)
    }
}

#[inline]
fn header_stamp_u32(mut h: NameTablesHeader) -> u32 {
    h._pad = 0;
    let mut x = fx_checksum(slice_as_bytes(&[h]));
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    ((x ^ (x >> 32)) as u32) | 1
}

fn name_tables_header_for(idx: &IndexHeader) -> NameTablesHeader {
    NameTablesHeader {
        magic: NAME_TABLES_MAGIC,
        entry_count: idx.entry_count,
        unique_name_count: idx.unique_name_count,
        built_unix_sec: idx.built_unix_sec,
        name_arena_len: idx.name_arena_sec.len,
        name_entry_meta_len: idx.name_entry_meta_sec.len,
        index_checksum: idx.checksum,
        total_len: 0,
        pair_count: 0,
        sk_count: 0,
        ext_count: 0,
        size_dupe_total: 0,
        mtime_dupe_total: 0,
        _pad: 0,
        checksum: 0,
    }
}

const CHECKSUM_CHUNK: usize = 512 * 1024;

#[inline]
fn hash_chunk_ilp(seed: u64, bytes: &[u8]) -> u64 {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    let mut h0 = seed ^ 0xcbf2_9ce4_8422_2325;
    let mut h1 = seed.rotate_left(17) ^ 0x9e37_79b9_7f4a_7c15;
    let mut h2 = seed.rotate_left(33) ^ 0xbf58_476d_1ce4_e5b9;
    let mut h3 = seed.rotate_left(49) ^ 0x94d0_49bb_1331_11eb;
    let mut i = 0;
    while i + 32 <= bytes.len() {
        let w0 = u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap());
        let w1 = u64::from_le_bytes(bytes[i + 8..i + 16].try_into().unwrap());
        let w2 = u64::from_le_bytes(bytes[i + 16..i + 24].try_into().unwrap());
        let w3 = u64::from_le_bytes(bytes[i + 24..i + 32].try_into().unwrap());
        h0 = (h0.rotate_left(5) ^ w0).wrapping_mul(K);
        h1 = (h1.rotate_left(5) ^ w1).wrapping_mul(K);
        h2 = (h2.rotate_left(5) ^ w2).wrapping_mul(K);
        h3 = (h3.rotate_left(5) ^ w3).wrapping_mul(K);
        i += 32;
    }
    let mut h = h0
        ^ h1.rotate_left(13)
        ^ h2.rotate_left(29)
        ^ h3.rotate_left(43)
        ^ (bytes.len() as u64).wrapping_mul(K);
    while i + 8 <= bytes.len() {
        let w = u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap());
        h = (h.rotate_left(5) ^ w).wrapping_mul(K);
        i += 8;
    }
    while i < bytes.len() {
        h = (h.rotate_left(5) ^ (bytes[i] as u64)).wrapping_mul(K);
        i += 1;
    }
    h
}

fn name_tables_checksum(
    mut header: NameTablesHeader,
    tables: &[u8],
    on_chunk_done: impl Fn(usize, usize) + Sync,
) -> u64 {
    header._pad = 0;
    header.checksum = 0;
    let base_h = fx_checksum(slice_as_bytes(&[header])).rotate_left(1);
    let body_h = if tables.len() <= CHECKSUM_CHUNK {
        let h = hash_chunk_ilp(0, tables);
        on_chunk_done(0, tables.len());
        h
    } else {
        tables
            .par_chunks(CHECKSUM_CHUNK)
            .enumerate()
            .map(|(ci, ch)| {
                let h = hash_chunk_ilp(ci as u64, ch);
                on_chunk_done(ci * CHECKSUM_CHUNK, ch.len());
                h.rotate_left(((ci * 7) & 63) as u32)
            })
            .reduce(|| 0u64, |a, b| a ^ b)
    };
    base_h ^ body_h
}

struct StoredNames {
    aliases: CaseFoldAliases,
    sk: &'static [u32],
    exts: &'static [[u8; 17]],
    tops: Vec<NameDupeTop>,
    col_dupes: [ColDupeTables; 2],
    sidecar: Option<RawMmap>,
}

struct TableReader {
    bytes: &'static [u8],
    pos: usize,
}

impl TableReader {
    fn take<T: Copy>(&mut self, n: usize) -> Option<&'static [T]> {
        let end = self.pos.checked_add(n.checked_mul(size_of::<T>())?)?;
        let table = self.bytes.get(self.pos..end)?;
        if !(table.as_ptr() as usize).is_multiple_of(align_of::<T>()) {
            return None;
        }
        self.pos = end.checked_next_multiple_of(8)?;
        Some(unsafe { std::slice::from_raw_parts(table.as_ptr() as *const T, n) })
    }
}

fn valid_entry_bitmap(bits: &[u64], entry_count: u32) -> bool {
    let rem = (entry_count as usize) & 63;
    if rem == 0 {
        return true;
    }
    bits.last().is_none_or(|&last| (last >> rem) == 0)
}

impl StoredNames {
    /// Fast zero-copy open: validates the 88-byte `NameTablesHeader` (magic, index identity,
    /// counts, section-length algebra, and 32-bit header stamp) WITHOUT paging in or re-checksumming
    /// the multi-MiB `ZFNCFLD2` body on every short-lived `--direct` CLI invocation.
    /// Full body checksum + element verification is provided via [`MmapIndex::verify_body_checksum`].
    ///
    /// # Safety
    /// `bytes` must remain mapped for the lifetime of the owning `MmapIndex` / `sidecar`.
    unsafe fn parse(bytes: &[u8], idx: &IndexHeader) -> Option<Self> {
        let bytes: &'static [u8] =
            unsafe { std::slice::from_raw_parts(bytes.as_ptr(), bytes.len()) };
        let mut r = TableReader { bytes, pos: 0 };
        let header = *r.take::<NameTablesHeader>(1)?.first()?;
        let expected = NameTablesHeader {
            total_len: bytes.len() as u64,
            pair_count: header.pair_count,
            sk_count: header.sk_count,
            ext_count: header.ext_count,
            size_dupe_total: header.size_dupe_total,
            mtime_dupe_total: header.mtime_dupe_total,
            _pad: header._pad,
            checksum: header.checksum,
            ..name_tables_header_for(idx)
        };
        if header != expected
            || (header._pad != 0 && header._pad != header_stamp_u32(header))
            || header.size_dupe_total > idx.entry_count
            || header.mtime_dupe_total > idx.entry_count
        {
            return None;
        }

        let names = idx.unique_name_count;
        let sk = r.take::<u32>(header.sk_count as usize)?;
        let exts = r.take::<[u8; 17]>(header.ext_count as usize)?;
        let recs = r.take::<NameDupeTopRec>(NAME_TABLES_TOPS)?;
        let listed = recs
            .iter()
            .try_fold(0usize, |acc, t| acc.checked_add(t.listed as usize))?;
        let mut ids = r.take::<u32>(listed)?;
        let tops = recs
            .iter()
            .map(|t| {
                let (first, rest) = ids.split_at(t.listed as usize);
                ids = rest;
                NameDupeTop {
                    total: t.total,
                    first: Table::Mapped(first),
                }
            })
            .collect();
        let names_usize = names as usize;
        let pair_count = header.pair_count as usize;
        let aliases = CaseFoldAliases {
            has_alias: Table::Mapped(r.take(names_usize.div_ceil(64))?),
            buckets: Table::Mapped(r.take(alias_bucket_count(names_usize))?),
            pairs: Table::Mapped(r.take(pair_count)?),
            by_canon: Table::Mapped(r.take(pair_count)?),
            unique_names: names,
        };

        let col_listed = r.take::<u32>(COL_DUPE_TOPS * 2)?;
        if col_listed.iter().any(|&n| n as usize > COL_DUPE_TOP) {
            return None;
        }
        let col_total_listed = col_listed
            .iter()
            .try_fold(0usize, |acc, &n| acc.checked_add(n as usize))?;
        let mut col_ids = r.take::<u32>(col_total_listed)?;

        let entry_words = (idx.entry_count as usize).div_ceil(64);
        let col_bitmaps: [&[u64]; 4] = [
            r.take(entry_words)?,
            r.take(entry_words)?,
            r.take(entry_words)?,
            r.take(entry_words)?,
        ];
        if r.pos != bytes.len() {
            return None;
        }

        let mut take_col_tops = |counts: &[u32]| -> [Table<u32>; COL_DUPE_TOPS] {
            std::array::from_fn(|i| {
                let (first, rest) = col_ids.split_at(counts[i] as usize);
                col_ids = rest;
                Table::Mapped(first)
            })
        };
        let totals = [header.size_dupe_total, header.mtime_dupe_total];
        let col_dupes = std::array::from_fn(|ci| ColDupeTables {
            total: totals[ci],
            dupe_bits: Table::Mapped(col_bitmaps[ci * 2]),
            pair_bits: Table::Mapped(col_bitmaps[ci * 2 + 1]),
            tops: take_col_tops(&col_listed[ci * COL_DUPE_TOPS..(ci + 1) * COL_DUPE_TOPS]),
        });

        Some(Self {
            aliases,
            sk,
            exts,
            tops,
            col_dupes,
            sidecar: None,
        })
    }
}

/// Full body checksum + element-bounds verification for `doctor` and corruption tests.
fn verify_name_tables_bytes(
    bytes: &[u8],
    idx: &IndexHeader,
    drop_span: impl Fn(usize, usize) + Sync,
) -> bool {
    let parsed = unsafe { StoredNames::parse(bytes, idx) };
    let Some(names_view) = parsed else {
        return false;
    };
    let bytes_static: &'static [u8] =
        unsafe { std::slice::from_raw_parts(bytes.as_ptr(), bytes.len()) };
    let mut r = TableReader {
        bytes: bytes_static,
        pos: 0,
    };
    let Some(&header) = r.take::<NameTablesHeader>(1).and_then(|s| s.first()) else {
        return false;
    };
    let tables_start = r.pos;
    if name_tables_checksum(header, &bytes[tables_start..], |off, len| {
        drop_span(tables_start + off, len);
    }) != header.checksum
    {
        return false;
    }
    let unc = idx.unique_name_count;
    let ec = idx.entry_count;
    names_view.sk.iter().all(|&nid| nid < unc)
        && names_view
            .tops
            .iter()
            .all(|t| t.first.iter().all(|&id| id < ec))
        && names_view
            .aliases
            .pairs
            .iter()
            .flatten()
            .all(|&nid| nid < unc)
        && names_view.col_dupes.iter().all(|c| {
            valid_entry_bitmap(&c.dupe_bits, ec)
                && valid_entry_bitmap(&c.pair_bits, ec)
                && c.tops.iter().all(|t| t.iter().all(|&id| id < ec))
        })
}

#[inline]
fn find_name_id_for_arena_off(
    blocks: &[NameOffBlock],
    min_nid: usize,
    hi: usize,
    at: usize,
) -> Option<(usize, usize)> {
    if min_nid >= hi || blocks.is_empty() {
        return None;
    }
    let cur_blk = min_nid >> NAME_BLOCK_SHIFT;
    let hi_blk = (hi - 1) >> NAME_BLOCK_SHIFT;
    if cur_blk > hi_blk || hi_blk >= blocks.len() {
        return None;
    }
    let bi =
        cur_blk + blocks[cur_blk..=hi_blk].partition_point(|b| b.end_at(NAME_BLOCK_SIZE - 1) <= at);
    if bi > hi_blk {
        return None;
    }
    let blk = &blocks[bi];
    let rel = at.checked_sub(blk.base_off as usize)?;
    let valid = (hi - (bi << NAME_BLOCK_SHIFT)).min(NAME_BLOCK_SIZE);
    let start_lane = if bi == cur_blk {
        min_nid & (NAME_BLOCK_SIZE - 1)
    } else {
        0
    };
    if start_lane >= valid {
        return None;
    }
    let lane = start_lane
        + blk.rel_end[start_lane..valid].partition_point(|&end_rel| (end_rel as usize) <= rel);
    if lane >= valid {
        return None;
    }
    Some(((bi << NAME_BLOCK_SHIFT) + lane, blk.end_at(lane)))
}

fn find_folded_ascii_exts(idx: &MmapIndex) -> Box<[[u8; 17]]> {
    const NAMES_PER_TASK: usize = 65_536;
    let (arena, blocks) = (idx.name_arena(), idx.name_off_blocks());
    let unc = idx.unique_name_count() as usize;
    let mut found: Vec<[u8; 17]> = (0..unc.div_ceil(NAMES_PER_TASK))
        .into_par_iter()
        .flat_map_iter(|task| {
            let lo = task * NAMES_PER_TASK;
            let hi = (lo + NAMES_PER_TASK).min(unc);
            if lo >= hi {
                return Vec::new();
            }
            let start = idx.name_start_off(lo);
            let end = idx.name_end_off(hi - 1);
            let hay = arena.get(start..end).unwrap_or(&[]);
            let mut out: Vec<[u8; 17]> = Vec::new();
            let (mut nid, mut name_end) = (lo, 0usize);
            for p in memchr::memchr3_iter(0xC3, 0xC4, 0xC5, hay) {
                let at = start + p;
                if at < name_end {
                    continue;
                }
                let Some((found_nid, found_end)) = find_name_id_for_arena_off(blocks, nid, hi, at)
                else {
                    break;
                };
                nid = found_nid;
                name_end = found_end;
                let name = idx.name_bytes_by_id(nid as u32);
                let Some(dot) = memchr::memrchr(b'.', name) else {
                    continue;
                };
                let ext = &name[dot + 1..];
                if dot == 0 || ext.is_ascii() {
                    continue;
                }
                let key = crate::query::with_folded_diacritics(ext, folded_ext_key);
                if let Some(key) = key.flatten()
                    && !out.contains(&key)
                {
                    out.push(key);
                }
            }
            out
        })
        .collect();
    found.par_sort_unstable();
    found.dedup();
    found.into()
}

fn find_unicode_sk_names(idx: &MmapIndex) -> Box<[u32]> {
    const NAMES_PER_TASK: usize = 65_536;
    let (arena, blocks) = (idx.name_arena(), idx.name_off_blocks());
    let unc = idx.unique_name_count() as usize;
    (0..unc.div_ceil(NAMES_PER_TASK))
        .into_par_iter()
        .flat_map_iter(|task| {
            let lo = task * NAMES_PER_TASK;
            let hi = (lo + NAMES_PER_TASK).min(unc);
            if lo >= hi {
                return Vec::new();
            }
            let start = idx.name_start_off(lo);
            let end = idx.name_end_off(hi - 1);
            let hay = arena.get(start..end).unwrap_or(&[]);
            let mut out: Vec<u32> = Vec::new();
            let mut nid = lo;
            for p in memchr::memchr2_iter(0xC5, 0xE2, hay) {
                if !crate::query::has_unicode_sk(&hay[p..(p + 3).min(hay.len())]) {
                    continue;
                }
                let Some((found_nid, _)) = find_name_id_for_arena_off(blocks, nid, hi, start + p)
                else {
                    break;
                };
                nid = found_nid;
                if out.last() != Some(&(nid as u32))
                    && crate::query::has_unicode_sk(idx.name_bytes_by_id(nid as u32))
                {
                    out.push(nid as u32);
                }
            }
            out
        })
        .collect::<Vec<_>>()
        .into()
}

impl MmapIndex {
    pub(crate) fn release_sidecar(&self) {
        let nt = &self.name_tables;
        let stored = nt.stored_names.get().and_then(Option::as_ref);
        for names in stored.into_iter().chain(nt.written_names.get()) {
            if let Some(map) = &names.sidecar {
                map.advise_span(0, map.len, Advice::Drop);
            }
        }
    }

    fn stored_names(&self) -> Option<&StoredNames> {
        let nt = &self.name_tables;
        if let Some(names) = nt.written_names.get() {
            return Some(names);
        }
        nt.stored_names
            .get_or_init(|| self.embedded_names().or_else(|| self.open_sidecar()))
            .as_ref()
    }

    /// True when valid `ZFNCFLD2` lookup tables are embedded inside `.zfn` (`ZFNCEND2` trailer).
    pub fn has_embedded_name_tables(&self) -> bool {
        self.stored_names().is_some_and(|s| s.sidecar.is_none())
    }

    /// Re-verify the full body checksum and element bounds of embedded or sidecar `ZFNCFLD2` tables
    /// (skipped on fast `MmapIndex::open` so `--direct` never hashes 26 MiB per CLI invocation).
    pub fn verify_body_checksum(&self) -> bool {
        if let Some((rest, magic)) = self.mmap.bytes().split_last_chunk::<8>()
            && *magic == NAME_TABLES_FOOTER_MAGIC
        {
            let Some((rest, off_bytes)) = rest.split_last_chunk::<8>() else {
                return false;
            };
            let Ok(offset) = usize::try_from(u64::from_le_bytes(*off_bytes)) else {
                return false;
            };
            let Some(slice) = rest.get(offset..) else {
                return false;
            };
            return verify_name_tables_bytes(slice, self.header(), |off, len| {
                self.mmap.advise_span(offset + off, len, Advice::Drop);
            });
        }
        if let Some(names) = self.stored_names()
            && let Some(ref map) = names.sidecar
        {
            return verify_name_tables_bytes(map.bytes(), self.header(), |off, len| {
                map.advise_span(off, len, Advice::Drop);
            });
        }
        if self.unique_name_count() >= SIDECAR_MIN_NAMES
            && let Ok(map) = RawMmap::open(&sidecar_path(&self.path))
        {
            return verify_name_tables_bytes(map.bytes(), self.header(), |off, len| {
                map.advise_span(off, len, Advice::Drop);
            });
        }
        true
    }

    pub(crate) fn probe_embedded_name_tables_on_open(&self) {
        if self
            .mmap
            .bytes()
            .split_last_chunk::<8>()
            .is_some_and(|(_, m)| *m == NAME_TABLES_FOOTER_MAGIC)
            && let Some(names) = self.embedded_names()
        {
            let _ = self.name_tables.stored_names.set(Some(names));
        }
    }

    fn embedded_names(&self) -> Option<StoredNames> {
        let (rest, magic) = self.mmap.bytes().split_last_chunk::<8>()?;
        if *magic != NAME_TABLES_FOOTER_MAGIC {
            return None;
        }
        let (rest, offset) = rest.split_last_chunk::<8>()?;
        let offset = usize::try_from(u64::from_le_bytes(*offset)).ok()?;
        let slice = rest.get(offset..)?;
        unsafe { StoredNames::parse(slice, self.header()) }
    }

    fn open_sidecar(&self) -> Option<StoredNames> {
        if self.unique_name_count() < SIDECAR_MIN_NAMES {
            return None;
        }
        let map = RawMmap::open(&sidecar_path(&self.path)).ok()?;
        let mut names = unsafe { StoredNames::parse(map.bytes(), self.header()) }?;
        names.sidecar = Some(map);
        Some(names)
    }

    pub(crate) fn ensure_name_tables(&self) {
        let nt = &self.name_tables;
        if self.unique_name_count() < SIDECAR_MIN_NAMES
            || nt.ensure_done.load(Ordering::Acquire)
            || self.stored_names().is_some()
        {
            return;
        }
        {
            let mut state = nt.ensure_state.lock().unwrap();
            while *state == EnsureState::Building {
                if rayon::current_thread_index().is_some() {
                    return;
                }
                state = nt.ensure_cv.wait(state).unwrap();
            }
            if *state == EnsureState::Done || self.stored_names().is_some() {
                return;
            }
            *state = EnsureState::Building;
        }

        struct FinishEnsure<'a>(&'a NameTablesCache);
        impl Drop for FinishEnsure<'_> {
            fn drop(&mut self) {
                if let Ok(mut state) = self.0.ensure_state.lock() {
                    *state = EnsureState::Done;
                }
                self.0.ensure_done.store(true, Ordering::Release);
                self.0.ensure_cv.notify_all();
            }
        }
        let _finish = FinishEnsure(nt);

        let tables = NameTables::build(self);
        let mut tmp = self.path.as_os_str().to_os_string();
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        tmp.push(format!(".cfold.tmp.{}.{seq}", std::process::id()));
        let tmp = PathBuf::from(tmp);
        if let Ok(mut file) = private_file_options().create_new(true).open(&tmp) {
            let mut guard = TempFileGuard::new(tmp.clone());
            let written = tables
                .write_to(&mut file, self.header())
                .and_then(|_| file.sync_data());
            drop(file);
            if written
                .and_then(|()| replace_file(&tmp, &sidecar_path(&self.path)))
                .is_ok()
            {
                guard.disarm();
                if let Some(names) = self.open_sidecar() {
                    let _ = nt.written_names.set(names);
                    self.release_cold_pages();
                    return;
                }
            }
        }
        let _ = nt.case_fold_aliases.set(tables.aliases);
        let _ = nt.unicode_sk_name_ids.set(tables.sk);
        let _ = nt.folded_ascii_exts.set(tables.exts);
        for (slot, top) in nt.name_dupe_tops[2..].iter().zip(tables.tops) {
            let _ = slot.top.set(top);
        }
        for (slot, col) in nt.col_dupes.iter().zip(tables.col_dupes) {
            let _ = slot.tables.set(col);
        }
    }

    pub fn case_fold_aliases(&self) -> &CaseFoldAliases {
        let nt = &self.name_tables;
        if nt.case_fold_aliases.get().is_none() {
            self.ensure_name_tables();
        }
        if let Some(names) = self.stored_names() {
            return &names.aliases;
        }
        if let Some(aliases) = nt.case_fold_aliases.get() {
            return aliases;
        }
        let aliases = build_case_fold_aliases(self);
        nt.case_fold_aliases.get_or_init(|| aliases)
    }

    pub fn warm_case_fold_aliases(&self) {
        self.ensure_name_tables();
        let _ = self.case_fold_aliases();
        let _ = self.unicode_sk_name_ids();
        let _ = self.folded_ascii_exts();
        crate::search::warm_name_dupes(self);
    }

    pub(crate) fn name_dupe_slot(&self, sort: SortBy, match_case: bool) -> &NameDupeSlot {
        &self.name_tables.name_dupe_tops[sort as usize * 2 + usize::from(match_case)]
    }

    pub(crate) fn known_name_dupe_top(
        &self,
        sort: SortBy,
        match_case: bool,
    ) -> Option<&NameDupeTop> {
        let stored = (sort as usize * 2 + usize::from(match_case)).checked_sub(2);
        self.stored_names()
            .and_then(|names| names.tops.get(stored?))
            .or_else(|| self.name_dupe_slot(sort, match_case).top.get())
    }

    pub(crate) fn col_dupe_slot(&self, is_mtime: bool) -> &ColDupeSlot {
        &self.name_tables.col_dupes[usize::from(is_mtime)]
    }

    #[cfg(test)]
    pub(crate) fn set_col_dupes_disabled(&self, disabled: bool) {
        self.name_tables
            .disable_col_dupes
            .store(disabled, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn col_dupes_disabled(&self) -> bool {
        self.name_tables.disable_col_dupes.load(Ordering::Relaxed)
    }

    pub(crate) fn known_col_dupes(&self, is_mtime: bool) -> Option<&ColDupeTables> {
        let i = usize::from(is_mtime);
        self.stored_names()
            .map(|names| &names.col_dupes[i])
            .or_else(|| self.col_dupe_slot(is_mtime).tables.get())
    }

    fn folded_ascii_exts(&self) -> &[[u8; 17]] {
        if self.name_tables.folded_ascii_exts.get().is_none() {
            self.ensure_name_tables();
        }
        if let Some(names) = self.stored_names() {
            return names.exts;
        }
        if let Some(exts) = self.name_tables.folded_ascii_exts.get() {
            return exts;
        }
        let exts = find_folded_ascii_exts(self);
        self.name_tables.folded_ascii_exts.get_or_init(|| exts)
    }

    pub fn has_folded_ascii_ext(&self, lower_ext: &str) -> bool {
        folded_ext_key(lower_ext.as_bytes())
            .is_some_and(|k| self.folded_ascii_exts().binary_search(&k).is_ok())
    }

    pub fn unicode_sk_name_ids(&self) -> &[u32] {
        if self.name_tables.unicode_sk_name_ids.get().is_none() {
            self.ensure_name_tables();
        }
        if let Some(names) = self.stored_names() {
            return names.sk;
        }
        if let Some(ids) = self.name_tables.unicode_sk_name_ids.get() {
            return ids;
        }
        let ids = find_unicode_sk_names(self);
        self.name_tables.unicode_sk_name_ids.get_or_init(|| ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::build_and_write_index;
    use std::fs;

    #[test]
    fn case_fold_aliases_pair_exactly_the_names_that_differ_only_in_case() {
        assert_eq!(alias_bloom_bits(2), 1 << 16);
        assert_eq!(alias_bloom_bits(1_000_000), 1 << 24);
        assert_eq!(
            alias_bloom_bits(usize::try_from(500_000_000u64).unwrap_or(usize::MAX)),
            1 << 28
        );

        let d = crate::TestScratchDir::new("zfr3", "aliases");
        let root = d.join("root");
        for (i, names) in [
            &["README.md", "readme.md", "ReadMe.md", "plain.txt"][..],
            &["plain.txt", "Makefile", "makefile", "ONLY", "x"],
            &["X", "Ärger", "ärger", "ReadMe.md"],
        ]
        .iter()
        .enumerate()
        {
            let sub = root.join(format!("s{i}"));
            fs::create_dir_all(&sub).unwrap();
            for n in *names {
                fs::write(sub.join(n), b"").unwrap();
            }
        }
        let scanned = crate::scanner::scan_roots(std::slice::from_ref(&root), &[], None).unwrap();
        let idx = build_and_write_index(scanned, &d.join("i.zfn")).unwrap();
        assert!(idx.has_embedded_name_tables());
        assert!(idx.verify_body_checksum());
        let aliases = idx.case_fold_aliases();
        let unc = idx.unique_name_count();
        for a in 0..unc {
            let same: Vec<u32> = (0..unc)
                .filter(|&b| {
                    let (a, b) = (idx.name_bytes_by_id(a), idx.name_bytes_by_id(b));
                    a.eq_ignore_ascii_case(b)
                })
                .collect();
            assert_eq!(aliases.has_alias_bit(a), same.len() > 1);
            assert_eq!(aliases.canonical_of(a), same[0]);
        }
    }
}
