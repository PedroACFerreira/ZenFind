//! Parallel sharded `ZFNIDX04` builder, lazy `4 MiB` slab arena (`ParIntern`), and iterative tree linearization.

use std::fs::{self, File};
use std::hash::Hasher;
use std::io::{self, BufWriter, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicPtr, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHasher};

use crate::format::{
    DirRec, ENTRY_EXT_MAX, EntryRec, ExtSlot, HEADER_SIZE, INDEX_MAGIC, INDEX_VERSION, IndexHeader,
    LargeSizeRec, NAME_BLOCK_SHIFT, NAME_BLOCK_SIZE, NAME_META_MULTI_BIT, NAME_TABLES_FOOTER_MAGIC,
    NameOffBlock, RootMeta, SectionSpan, TRIGRAM_EMPTY, TRIGRAM_FLAG_BITSET, TRIGRAM_FLAG_ELIDED,
    TrigramSlot, align8, encode_bitset_posting, encode_packed_u32_column, encode_postings,
    fx_checksum, hash_trigram, write_varint,
};
use crate::name_tables::{NameTables, sidecar_path};
use crate::paths::ensure_private_dir;
use crate::scanner::{DiscoveredMount, RawDirNode, ScannedRoot};
use crate::simd::pack_trigram;

use super::{
    DeltaSnapshot, ExtBuf, MAX_INDEX_ENTRIES, MmapIndex, clamp_name_255, cmp_sibling,
    extract_ext_lower_buf, header_bytes, invalid_data, normalize_path_str, private_file_options,
    slice_as_bytes,
};

/// RAII temp-file guard that unlinks `.zfn.tmp.<pid>` on early error returns.
pub(crate) struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }
    pub(crate) fn disarm(&mut self) {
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

/// Whether process `pid` is running.
fn process_alive(pid: u32) -> bool {
    #[cfg(windows)]
    return crate::win::process_alive(pid);
    #[cfg(unix)]
    libc::pid_t::try_from(pid).is_ok_and(|pid| {
        (unsafe { libc::kill(pid, 0) }) == 0
            || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    })
}

/// Rename `tmp` to `dest`, replacing it even while some process has it mapped.
pub(crate) fn replace_file(tmp: &Path, dest: &Path) -> io::Result<()> {
    let res = fs::rename(tmp, dest);
    #[cfg(windows)]
    if res.is_err() && dest.exists() {
        // A mapped file cannot be replaced here, but it can be moved. Named as if left behind by a
        // process that is gone, so a later sweep removes it once nobody maps it.
        let mut aside = dest.as_os_str().to_os_string();
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        aside.push(format!(".tmp.{}.{}.{seq}", u32::MAX, std::process::id()));
        fs::rename(dest, &aside)?;
        if let Err(e) = fs::rename(tmp, dest) {
            let _ = fs::rename(&aside, dest);
            return Err(e);
        }
        let _ = fs::remove_file(&aside);
        return Ok(());
    }
    res
}

/// Remove orphaned `<dest>.{tmp,delta,preserved}.<dead_pid>.*` files left behind by a prior SIGKILL or power loss.
pub fn sweep_stale_temp_files(dest_path: &Path) {
    let Some(parent) = dest_path.parent() else {
        return;
    };
    let Some(base_name) = dest_path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let prefixes = [
        format!("{base_name}.tmp."),
        format!("{base_name}.delta."),
        format!("{base_name}.preserved."),
    ];
    let Ok(rd) = fs::read_dir(parent) else {
        return;
    };
    for ent in rd.flatten() {
        let name = ent.file_name();
        let Some(ns) = name.to_str() else {
            continue;
        };
        let Some(rest) = prefixes
            .iter()
            .find_map(|pfx| ns.strip_prefix(pfx.as_str()))
        else {
            continue;
        };
        let pid_str = rest.split('.').next().unwrap_or("");
        if let Ok(pid) = pid_str.parse::<u32>()
            && pid > 0
            && !process_alive(pid)
        {
            let _ = fs::remove_file(ent.path());
        }
    }
}

pub(crate) static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

/// Iteratively dismantle a potentially arbitrarily deep `RawDirNode` tree so compiler-generated
/// `Drop` never recurses down deep directory chains on bounded thread stacks.
fn drop_raw_dir_tree_iteratively(mut root: RawDirNode) {
    let mut stack: Vec<Vec<RawDirNode>> = Vec::new();
    if !root.subdirs.is_empty() {
        stack.push(std::mem::take(&mut root.subdirs));
    }
    while let Some(mut children) = stack.pop() {
        for mut child in children.drain(..) {
            if !child.subdirs.is_empty() {
                stack.push(std::mem::take(&mut child.subdirs));
            }
        }
    }
}

/// Build a DFS-preorder columnar `ZFNIDX04` index with parallel flatten, lazy `4 MiB` slab
/// interning, and 4x128 counting-scatter trigram compression, then publish atomically (`0600`) to `dest_path`.
pub fn build_and_write_index(scanned: Vec<ScannedRoot>, dest_path: &Path) -> io::Result<MmapIndex> {
    build_and_write_index_inner(scanned, dest_path, None)
}

fn build_and_write_index_inner(
    mut scanned: Vec<ScannedRoot>,
    dest_path: &Path,
    before_publish: Option<&mut dyn FnMut() -> io::Result<()>>,
) -> io::Result<MmapIndex> {
    if let Some(parent) = dest_path.parent() {
        ensure_private_dir(parent)?;
    }
    sweep_stale_temp_files(dest_path);

    // Pass 1: Linearize directories iteratively (explicit heap stack, ~0.3s on 4M dirs), assigning exact DFS ID ranges.
    let mut tasks: Vec<DirTask<'_>> = Vec::new();
    let mut cursor = 0u64;
    let mut root_ids = Vec::with_capacity(scanned.len());
    for sr in &mut scanned {
        root_ids.push(cursor as u32);
        let root_depth = crate::paths::slash_depth(&sr.meta.path).min(255) as u8;
        linearize_dirs(&mut sr.tree, u32::MAX, root_depth, &mut cursor, &mut tasks);
    }

    if cursor > MAX_INDEX_ENTRIES as u64 {
        return Err(invalid_data(format!(
            "too many entries ({cursor} exceeds {MAX_INDEX_ENTRIES})"
        )));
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
    let out_file = private_file_options().create_new(true).open(&tmp_path)?;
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

    // Pass 2: Parallel flatten into 8-byte EntryRec + packed directory table with lazy 4 MiB slab ParIntern.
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

    let intern = ParIntern::new(total_entries);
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
                        _pad: nm.len() as u8,
                    };
                    ms[i] = t.mtime.clamp(0, u32::MAX as i64) as u32;
                    i += 1;

                    let mut files = std::mem::take(t.files);
                    let raw_names = std::mem::take(t.names);
                    let names = raw_names.as_slice();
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
                            _pad: c.len() as u8,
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

    let (spans, unique_name_count) = intern.collect_spans();

    drop(tasks);
    for (sr, rid) in scanned.iter_mut().zip(root_ids) {
        sr.meta.entry_id = rid;
    }
    let entry_count = entries.len() as u32;
    let roots_meta: Vec<RootMeta> = scanned
        .into_iter()
        .map(|s| {
            drop_raw_dir_tree_iteratively(s.tree);
            s.meta
        })
        .collect();
    let roots_bytes = serde_json::to_vec(&roots_meta).map_err(io::Error::other)?;
    let roots_sec = write_sec(&mut w, &mut written, &roots_bytes)?;
    drop(roots_bytes);

    // Bit-pack & stream `sizes` and `mtimes` BEFORE allocating `name_arena` + `name_offs`,
    // freeing ~254 MiB of temporary `u32` vectors at peak heap for 16 GB RAM machines!
    let mut write_packed_col = |vals: Vec<u32>| -> io::Result<(SectionSpan, SectionSpan)> {
        let (blocks, data) = encode_packed_u32_column(&vals);
        drop(vals);
        let b_sec = write_sec(&mut w, &mut written, slice_as_bytes(&blocks))?;
        drop(blocks);
        let d_sec = write_sec(&mut w, &mut written, &data)?;
        Ok((b_sec, d_sec))
    };
    let (size_blocks_sec, size_data_sec) = write_packed_col(sizes_u32)?;
    let (mtime_blocks_sec, mtime_data_sec) = write_packed_col(mtimes_u32)?;
    crate::trim_allocator();

    // Compact unique names tightly in `name_id` order (`0..unique_name_count`) into 68-byte `NameOffBlock`s!
    let exact_arena_bytes: usize = spans.iter().map(|&(_, len)| len as usize).sum();
    if exact_arena_bytes > u32::MAX as usize {
        return Err(invalid_data("name_arena exceeds 4 GiB limit"));
    }
    let mut name_arena = Vec::with_capacity(exact_arena_bytes);
    let num_name_blocks_usize = (unique_name_count as usize).div_ceil(NAME_BLOCK_SIZE);
    let mut name_off_blocks = Vec::with_capacity(num_name_blocks_usize);
    for chunk in spans.chunks(NAME_BLOCK_SIZE) {
        let base_off = name_arena.len() as u32;
        let mut rel_end = [0u16; NAME_BLOCK_SIZE];
        let mut rel: usize = 0;
        for (lane, &(off, len)) in chunk.iter().enumerate() {
            let l = len as usize;
            name_arena.extend_from_slice(intern.span_bytes(off, len));
            rel += l;
            if rel > u16::MAX as usize {
                return Err(invalid_data(
                    "32-name block exceeds 65,535-byte NameOffBlock limit",
                ));
            }
            rel_end[lane] = rel as u16;
        }
        for slot in &mut rel_end[chunk.len()..] {
            *slot = rel as u16;
        }
        name_off_blocks.push(NameOffBlock { base_off, rel_end });
    }
    drop(spans);
    drop(intern);
    crate::trim_allocator();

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
            return Err(invalid_data(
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
    crate::trim_allocator();

    // Pass 3C: Block-32 unique-name trigram index (runs with >600 MiB of earlier sections already freed!).
    let num_name_blocks = num_name_blocks_usize as u32;
    let stop_threshold = if num_name_blocks >= 4_096 {
        (num_name_blocks / 2).max(512)
    } else {
        u32::MAX
    };

    let (trigram_table, posting_chunks, total_posting_bytes) = build_unique_name_trigram_index(
        &name_arena,
        &name_off_blocks,
        unique_name_count,
        stop_threshold,
    )?;
    let bucket_count = trigram_table.len();
    let name_arena_sec = write_sec(&mut w, &mut written, &name_arena)?;
    drop(name_arena);
    let name_offs_sec = write_sec(&mut w, &mut written, slice_as_bytes(&name_off_blocks))?;
    drop(name_off_blocks);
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

    // Stamp when this `.zfn` artifact was built; per-root crawl times live in `RootMeta.scanned_unix_sec`.
    let built_unix_sec = crate::now_unix_sec();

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
    header.checksum = fx_checksum(header_bytes(&header));

    w.flush()?;
    let mut file = w.into_inner().map_err(|e| e.into_error())?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(header_bytes(&header))?;
    file.flush()?;
    // The index is complete: read it back for the tables that make the first `dupe:` instant.
    let reopen_for_tables = || -> io::Result<NameTables> {
        let idx = MmapIndex::open(&tmp_path)?;
        Ok(NameTables::build(&idx))
    };
    let tables = match reopen_for_tables() {
        Ok(t) => Some(t),
        Err(e1) => {
            eprintln!(
                "[zenfind] warning: reopening {} for ZFNCFLD2 tables failed ({e1}); syncing and retrying once",
                tmp_path.display()
            );
            let _ = file.sync_data();
            match reopen_for_tables() {
                Ok(t) => Some(t),
                Err(e2) => {
                    eprintln!(
                        "[zenfind] warning: ZFNCFLD2 table embed skipped for {} after retry ({e2})",
                        tmp_path.display()
                    );
                    None
                }
            }
        }
    };
    if let Some(tables) = tables {
        let end = file.seek(SeekFrom::End(0))?;
        let start = align8(end);
        file.write_all(&[0u8; 8][..(start - end) as usize])?;
        if let Err(e) = tables.write_to(&mut file, &header).and_then(|_| {
            file.write_all(&start.to_le_bytes())?;
            file.write_all(&NAME_TABLES_FOOTER_MAGIC)
        }) {
            eprintln!(
                "[zenfind] warning: failed to append ZFNCFLD2 footer to {} ({e}); truncating trailer",
                tmp_path.display()
            );
            let _ = file.set_len(end);
        }
    }
    file.sync_data()?;
    // On <=20 GiB RAM hosts, drop freshly written `.zfn` pages from kernel page cache after
    // `fdatasync` so a 1 GB rebuild never evicts browser/IDE working sets; on larger workstations,
    // keep the new index hot in page cache so the very next query avoids NVMe refaults.
    #[cfg(target_os = "linux")]
    if crate::is_low_ram_host() {
        let fd = std::os::fd::AsRawFd::as_raw_fd(&file);
        unsafe {
            let _ = libc::posix_fadvise(fd, 0, 0, libc::POSIX_FADV_DONTNEED);
        }
    }
    drop(file);

    if let Some(hook) = before_publish {
        hook()?;
    }

    replace_file(&tmp_path, dest_path)?;
    tmp_guard.disarm();
    // It belonged to the index file just replaced.
    let _ = fs::remove_file(sidecar_path(dest_path));

    // Fsync parent directory so the atomic rename survives power loss.
    if let Some(parent) = dest_path.parent()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
    crate::trim_allocator();

    MmapIndex::open(dest_path)
}

/// Summary statistics from `build_index_with_logging` / `build_index_selective`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BuildStats {
    pub entry_count: usize,
    pub dir_count: u32,
    pub root_count: usize,
    pub reused_roots: usize,
    pub scanned_roots: usize,
    pub file_size_bytes: u64,
    pub scan_ms: u128,
    pub build_ms: u128,
    pub built_unix_sec: i64,
}

/// Build an index across `roots` (or auto-discovered local mounts if `roots` is empty),
/// writing atomically to `existing_index` (or `user_index_path()` when `None`).
pub fn build_index_with_logging(
    roots: &[PathBuf],
    existing_index: Option<&Path>,
    log_progress: bool,
) -> io::Result<BuildStats> {
    build_index_selective(roots, existing_index, None, log_progress)
}

#[derive(Clone, Debug, Default)]
pub struct SelectiveBuildReport {
    pub stats: BuildStats,
    /// Roots preserved raw from `old_mmap` without folding delta (offline or scan-failure fallback).
    pub preserved_roots: Vec<PathBuf>,
    /// Subset of `preserved_roots` where an online scan failed with an OS error and fell back to `old_mmap`.
    pub failed_roots: Vec<PathBuf>,
}

/// Build an index across `roots`, optionally crawling ONLY `scan_only_roots` on disk
/// and extracting clean/offline roots directly from `existing_index` with zero disk crawl.
pub fn build_index_selective(
    roots: &[PathBuf],
    existing_index: Option<&Path>,
    scan_only_roots: Option<&[PathBuf]>,
    log_progress: bool,
) -> io::Result<BuildStats> {
    build_index_selective_with_delta(roots, existing_index, scan_only_roots, None, log_progress)
        .map(|r| r.stats)
}

pub fn write_preserved_manifest(
    path: &Path,
    preserved_roots: &[PathBuf],
    failed_roots: &[PathBuf],
) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let _ = fs::remove_file(path);
    let mut file = private_file_options().create_new(true).open(path)?;
    for p in preserved_roots {
        let tag = if failed_roots.contains(p) { '!' } else { '?' };
        writeln!(file, "{tag}{}", p.to_string_lossy())?;
    }
    file.flush()?;
    file.sync_data()
}

pub fn read_preserved_manifest(path: &Path) -> Option<(Vec<PathBuf>, Vec<PathBuf>)> {
    let text = fs::read_to_string(path).ok()?;
    let mut preserved = Vec::new();
    let mut failed = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix('!') {
            if !rest.is_empty() {
                let pb = PathBuf::from(rest);
                preserved.push(pb.clone());
                failed.push(pb);
            }
        } else if let Some(rest) = line.strip_prefix('?')
            && !rest.is_empty()
        {
            preserved.push(PathBuf::from(rest));
        }
    }
    Some((preserved, failed))
}

/// Like [`build_index_selective`], optionally folding `delta_snapshot` in memory for unscanned
/// online roots (`extract_scanned_root_with_delta`) and reporting any offline/error-fallback roots.
pub fn build_index_selective_with_delta(
    roots: &[PathBuf],
    existing_index: Option<&Path>,
    scan_only_roots: Option<&[PathBuf]>,
    delta_snapshot: Option<&DeltaSnapshot>,
    log_progress: bool,
) -> io::Result<SelectiveBuildReport> {
    build_index_selective_with_delta_and_manifest(
        roots,
        existing_index,
        scan_only_roots,
        delta_snapshot,
        None,
        log_progress,
    )
}

/// Like [`build_index_selective_with_delta`], writing `preserved_out_path` BEFORE atomically
/// renaming the built `.zfn` into `existing_index` so the manifest can never be missing after publish.
pub fn build_index_selective_with_delta_and_manifest(
    roots: &[PathBuf],
    existing_index: Option<&Path>,
    scan_only_roots: Option<&[PathBuf]>,
    delta_snapshot: Option<&DeltaSnapshot>,
    preserved_out_path: Option<&Path>,
    log_progress: bool,
) -> io::Result<SelectiveBuildReport> {
    use rustc_hash::FxHashSet;
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    let default_dest;
    let dest_path = match existing_index {
        Some(p) => p,
        None => {
            default_dest = crate::paths::user_index_path();
            default_dest.as_path()
        }
    };

    let old_mmap = existing_index
        .filter(|p| p.is_file())
        .and_then(|p| MmapIndex::open(p).ok());

    let effective_delta: Option<&DeltaSnapshot> = match delta_snapshot {
        Some(snap) => match old_mmap.as_ref() {
            Some(old) if snap.matches_base(old) => Some(snap),
            Some(old) => {
                eprintln!(
                    "[zenfindd] warning: delta snapshot base mismatch (expected built={}, entries={}, checksum={:#x}; on-disk built={}, entries={}, checksum={:#x}); ignoring delta and rescanning online roots from disk",
                    snap.base_built_unix_sec,
                    snap.base_entry_count,
                    snap.base_header_checksum,
                    old.header().built_unix_sec,
                    old.header().entry_count,
                    old.header().checksum,
                );
                None
            }
            None => {
                eprintln!(
                    "[zenfindd] warning: delta snapshot has no matching base index on disk; rescanning online roots from disk"
                );
                None
            }
        },
        None => None,
    };
    let delta_rejected = delta_snapshot.is_some() && effective_delta.is_none();

    let mut old_root_by_path: FxHashMap<String, usize> = FxHashMap::default();
    let mut old_offline_by_path: FxHashMap<String, usize> = FxHashMap::default();
    if let Some(ref old) = old_mmap {
        for (idx, r) in old.roots.iter().enumerate() {
            old_root_by_path.insert(r.path.clone(), idx);
        }
        let (_, offline) = crate::scanner::partition_roots_mount_state(old);
        for (idx, _) in offline {
            old_offline_by_path.insert(old.roots[idx].path.clone(), idx);
        }
    }

    struct PlannedRoot {
        path_str: String,
        online_mount: Option<crate::scanner::DiscoveredMount>,
        old_idx: Option<usize>,
        is_offline: bool,
    }

    let discovered = crate::scanner::discover_local_mounts();
    let mut planned: Vec<PlannedRoot> = Vec::new();
    let mut seen_paths: FxHashSet<String> = FxHashSet::default();

    if roots.is_empty() {
        let whole_disk = discovered.iter().any(|dm| dm.path.parent().is_none());
        let mut online_devs: FxHashSet<u64> = FxHashSet::default();
        for dm in discovered {
            let pstr = dm.path.to_string_lossy().to_string();
            if seen_paths.insert(pstr.clone()) {
                if dm.dev_id != 0 {
                    online_devs.insert(dm.dev_id);
                }
                let old_idx = old_root_by_path.get(&pstr).copied();
                planned.push(PlannedRoot {
                    path_str: pstr,
                    online_mount: Some(dm),
                    old_idx,
                    is_offline: false,
                });
            }
        }
        if let Some(ref old) = old_mmap {
            for (&idx, r_path) in old_offline_by_path
                .values()
                .map(|&i| (i, &old.roots[i].path))
                .collect::<Vec<_>>()
                .iter()
                .map(|(i, p)| (i, *p))
            {
                let old_dev = old.roots[idx].dev_id;
                let same_dev_online = old_dev != 0 && online_devs.contains(&old_dev);
                if !crate::scanner::is_excluded_path(r_path)
                    && (!whole_disk || !crate::scanner::is_transient_mount_path(r_path))
                    && !same_dev_online
                    && seen_paths.insert(r_path.clone())
                {
                    planned.push(PlannedRoot {
                        path_str: r_path.clone(),
                        online_mount: None,
                        old_idx: Some(idx),
                        is_offline: true,
                    });
                }
            }
        }
    } else {
        for r in roots {
            let norm = normalize_path_str(r);
            if let Some(&off_idx) = old_offline_by_path.get(&norm) {
                if seen_paths.insert(norm.clone()) {
                    planned.push(PlannedRoot {
                        path_str: norm,
                        online_mount: None,
                        old_idx: Some(off_idx),
                        is_offline: true,
                    });
                }
                continue;
            }
            match crate::scanner::resolve_explicit_mount(r, &discovered) {
                Ok(dm) => {
                    let pstr = dm.path.to_string_lossy().to_string();
                    if seen_paths.insert(pstr.clone()) {
                        let old_idx = old_root_by_path.get(&pstr).copied();
                        planned.push(PlannedRoot {
                            path_str: pstr,
                            online_mount: Some(dm),
                            old_idx,
                            is_offline: false,
                        });
                    }
                }
                Err(err) => {
                    if let Some(&old_idx) = old_root_by_path.get(&norm) {
                        if seen_paths.insert(norm.clone()) {
                            planned.push(PlannedRoot {
                                path_str: norm,
                                online_mount: None,
                                old_idx: Some(old_idx),
                                is_offline: true,
                            });
                        }
                    } else {
                        return Err(err);
                    }
                }
            }
        }
    }

    if planned.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no readable roots to index",
        ));
    }

    let dirty_set: Option<FxHashSet<String>> = if delta_rejected {
        None
    } else {
        scan_only_roots.map(|only| only.iter().map(|p| normalize_path_str(p)).collect())
    };

    let all_target_strs: Vec<String> = planned.iter().map(|p| p.path_str.clone()).collect();
    let progress = Arc::new(crate::scanner::ScanProgress::new());

    struct ProgressStopGuard {
        done: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }
    impl Drop for ProgressStopGuard {
        fn drop(&mut self) {
            self.done.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    let done = Arc::new(AtomicBool::new(false));
    let logger_handle = if log_progress {
        eprintln!("[zenfindd] building index -> {} ...", dest_path.display());
        let p_log = Arc::clone(&progress);
        let done_log = Arc::clone(&done);
        std::thread::Builder::new()
            .name("zenfind-scan-log".into())
            .spawn(move || {
                while !done_log.load(Ordering::Relaxed) {
                    for _ in 0..50 {
                        if done_log.load(Ordering::Relaxed) {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    let f = p_log.files.load(Ordering::Relaxed);
                    let d = p_log.dirs.load(Ordering::Relaxed);
                    let secs = p_log.started.elapsed().as_secs_f64();
                    eprintln!(
                        "[zenfindd] scanned {} files, {} dirs ({:.0}/sec)...",
                        f,
                        d,
                        ((f + d) as f64) / secs.max(0.001)
                    );
                }
            })
            .ok()
    } else {
        None
    };
    let mut log_guard = ProgressStopGuard {
        done,
        handle: logger_handle,
    };

    let t_scan = Instant::now();
    let mut reused_roots = 0usize;
    let mut scanned_roots_cnt = 0usize;
    let mut non_error_roots = 0usize;
    let mut preserved_roots: Vec<PathBuf> = Vec::new();
    let mut failed_roots: Vec<PathBuf> = Vec::new();
    let mut first_scan_err: Option<io::Error> = None;

    // Reused roots come from memory; the rest are left for the disk pass below.
    let mut slots: Vec<Option<ScannedRoot>> = Vec::with_capacity(planned.len());
    let mut to_scan: Vec<(usize, &DiscoveredMount)> = Vec::new();
    for (pi, item) in planned.iter().enumerate() {
        // 1. Offline / unmounted root: preserve raw snapshot from `old_mmap` (delta stays in LiveIndex!).
        if (item.is_offline || item.online_mount.is_none())
            && let (Some(idx), Some(old)) = (item.old_idx, old_mmap.as_ref())
            && let Some(sr) = old.extract_scanned_root(idx)
        {
            if log_progress {
                eprintln!(
                    "[zenfindd] preserving offline mount snapshot for {}",
                    item.path_str
                );
            }
            preserved_roots.push(PathBuf::from(&item.path_str));
            slots.push(Some(sr));
            reused_roots += 1;
            continue;
        }

        // 2. Selective mode: reuse clean root or fold delta in RAM from `old_mmap` with zero disk I/O!
        if let (Some(dset), Some(idx), Some(old)) = (&dirty_set, item.old_idx, old_mmap.as_ref())
            && !dset.contains(&item.path_str)
            && let Some(sr) = match effective_delta {
                Some(snap) => old.extract_scanned_root_with_delta(idx, snap),
                None => old.extract_scanned_root(idx),
            }
        {
            let root_id = old.roots[idx].entry_id;
            let root_end = old.subtree_end_of(root_id).min(old.entry_count() as u32);
            let n_entries = root_end.saturating_sub(root_id);
            if effective_delta.is_none() {
                preserved_roots.push(PathBuf::from(&item.path_str));
            }
            if log_progress {
                if effective_delta.is_some() {
                    eprintln!(
                        "[zenfind] compacted root {} in memory ({} base entries, zero disk crawl)",
                        item.path_str, n_entries
                    );
                } else {
                    eprintln!(
                        "[zenfind] reused clean root {} ({} entries)",
                        item.path_str, n_entries
                    );
                }
            }
            slots.push(Some(sr));
            reused_roots += 1;
            non_error_roots += 1;
            continue;
        }

        // 3. Online root: crawl on disk.
        let dm = item.online_mount.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("root offline without prior snapshot: {}", item.path_str),
            )
        })?;
        to_scan.push((pi, dm));
        slots.push(None);
    }

    let mounts: Vec<&DiscoveredMount> = to_scan.iter().map(|&(_, dm)| dm).collect();
    let results = crate::scanner::scan_each(&mounts, |dm| {
        crate::scanner::scan_single_root(dm, &all_target_strs, &[], Some(&progress))
    });
    for (&(pi, _), res) in to_scan.iter().zip(results) {
        let item = &planned[pi];
        match res {
            Ok(sr) => {
                slots[pi] = Some(sr);
                scanned_roots_cnt += 1;
                non_error_roots += 1;
            }
            // Keep what the old index knew if a fatal I/O or descriptor error hits while at least one
            // other online root succeeds.
            Err(err) => {
                let Some(sr) = item
                    .old_idx
                    .zip(old_mmap.as_ref())
                    .and_then(|(idx, old)| old.extract_scanned_root(idx))
                else {
                    return Err(err);
                };
                eprintln!(
                    "[zenfindd] warning: scan failed on {} ({err}); preserving prior snapshot",
                    item.path_str
                );
                let pb = PathBuf::from(&item.path_str);
                preserved_roots.push(pb.clone());
                failed_roots.push(pb);
                first_scan_err.get_or_insert(err);
                slots[pi] = Some(sr);
                reused_roots += 1;
            }
        }
    }
    let scanned_out: Vec<ScannedRoot> = slots.into_iter().flatten().collect();

    if non_error_roots == 0 {
        if let Some(err) = first_scan_err {
            return Err(err);
        }
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "all configured roots are currently offline",
        ));
    }

    let scan_ms = t_scan.elapsed().as_millis();
    log_guard.done.store(true, Ordering::Relaxed);
    if let Some(h) = log_guard.handle.take() {
        let _ = h.join();
    }
    // Unmap `old_mmap` BEFORE writing the new `.zfn` to minimize peak RSS!
    drop(old_mmap);

    let t_build = Instant::now();
    let mut write_manifest = || {
        preserved_out_path.map_or(Ok(()), |po| {
            write_preserved_manifest(po, &preserved_roots, &failed_roots)
        })
    };
    let idx = build_and_write_index_inner(
        scanned_out,
        dest_path,
        preserved_out_path.map(|_| &mut write_manifest as &mut dyn FnMut() -> io::Result<()>),
    )?;
    let build_ms = t_build.elapsed().as_millis();
    let file_size_bytes = fs::metadata(dest_path).map(|m| m.len()).unwrap_or(0);

    if log_progress {
        eprintln!(
            "[zenfindd] index ready: {} entries, {} dirs, {:.1} MiB (scan {} ms, build {} ms)",
            idx.entry_count(),
            idx.header().dir_count,
            file_size_bytes as f64 / (1024.0 * 1024.0),
            scan_ms,
            build_ms
        );
    }

    Ok(SelectiveBuildReport {
        stats: BuildStats {
            entry_count: idx.entry_count(),
            dir_count: idx.header().dir_count,
            root_count: idx.roots.len(),
            reused_roots,
            scanned_roots: scanned_roots_cnt,
            file_size_bytes,
            scan_ms,
            build_ms,
            built_unix_sec: idx.header().built_unix_sec,
        },
        preserved_roots,
        failed_roots,
    })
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
                    write_varint(c as u32, &mut blob);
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
        return Err(invalid_data("name_postings section exceeds 2 GiB limit"));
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
pub(super) fn for_each_entry_trigram(
    name: &[u8],
    keep: impl Fn(u32) -> bool,
    mut emit: impl FnMut(u32),
) {
    if name.len() < 3 {
        return;
    }
    let mut seen = [0u32; 64];
    let mut seen_len = 0usize;
    let mut run = |bytes: &[u8]| {
        for w in bytes.windows(3) {
            let tri = pack_trigram(w[0], w[1], w[2]);
            if !keep(tri) {
                continue;
            }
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
        crate::query::with_folded_diacritics(name, |folded| {
            if folded.len() >= 3 && folded != name {
                run(folded);
            }
        });
    }
}

/// Trigrams of every name in block `b` that `keep` wants; one repeated in a long name or in several
/// names may be emitted more than once.
#[inline]
fn walk_block_trigrams(
    b: usize,
    unc: usize,
    name_off_blocks: &[NameOffBlock],
    name_arena: &[u8],
    keep: impl Fn(u32) -> bool + Copy,
    mut emit: impl FnMut(u32),
) {
    let blk = &name_off_blocks[b];
    let base = blk.base_off as usize;
    let n_start = b << NAME_BLOCK_SHIFT;
    let lanes = (unc - n_start).min(NAME_BLOCK_SIZE);
    let mut prev = 0usize;
    for &rel_end in &blk.rel_end[..lanes] {
        let end = rel_end as usize;
        for_each_entry_trigram(&name_arena[base + prev..base + end], keep, &mut emit);
        prev = end;
    }
}

/// How many times (as a power of two) to split the trigram count table (64 MiB in one piece): it
/// should not outweigh the names it counts, nor take more than 1/32 of the RAM that is free.
pub(super) fn trigram_count_split(num_blocks: usize, available_ram_mib: usize) -> u32 {
    const FULL_TABLE: usize = 4 << 24;
    let for_names = num_blocks.saturating_mul(256);
    let for_ram = available_ram_mib.saturating_mul((1 << 20) / 32);
    let budget = for_names.min(for_ram).max(1);
    (0..4)
        .find(|&split| (FULL_TABLE >> split) <= budget)
        .unwrap_or(4)
}

/// `(trigram, posting_off, posting_len, doc_freq, flags)` rows and the postings they point into.
type TrigramShard = (Vec<(u32, u32, u32, u32, u32)>, Vec<u8>);

/// Build block-32 unique-name trigram hash table and streamed posting chunks.
///
/// Posting IDs are `block_id = name_id >> 5` (32 unique names per block). Dense non-elided
/// trigrams (`df >= (num_blocks / 8).max(64)`) are encoded as raw little-endian `u64` bitsets
/// (`TRIGRAM_FLAG_BITSET`) for word-wise `u64 &` intersection; sparser trigrams use delta-varint+RLE.
fn build_unique_name_trigram_index(
    name_arena: &[u8],
    name_off_blocks: &[NameOffBlock],
    unique_name_count: u32,
    stop_threshold: u32,
) -> io::Result<(Vec<TrigramSlot>, Vec<Vec<u8>>, usize)> {
    let unc = unique_name_count as usize;
    let num_blocks = unc.div_ceil(NAME_BLOCK_SIZE);
    let bitset_threshold = (num_blocks / 8).max(64) as u32;

    let encoded_shards: Vec<TrigramShard> = if num_blocks >= 4_096 {
        trigram_shards(
            name_arena,
            name_off_blocks,
            unc,
            stop_threshold,
            bitset_threshold,
            trigram_count_split(num_blocks, crate::available_ram_mib()),
        )
    } else {
        // Small index: a map of the trigrams it has is far smaller than a table of all there can be.
        let mut by_tri: FxHashMap<u32, Vec<u32>> = FxHashMap::default();
        for b in 0..num_blocks {
            let bid = b as u32;
            let all = |_| true;
            walk_block_trigrams(b, unc, name_off_blocks, name_arena, all, |tri| {
                let v = by_tri.entry(tri).or_default();
                if v.last().copied() != Some(bid) {
                    v.push(bid);
                }
            });
        }
        let mut meta = Vec::with_capacity(by_tri.len());
        let mut blob = Vec::new();
        for (tri, ids) in by_tri {
            let df = ids.len() as u32;
            if df >= stop_threshold {
                meta.push((tri, 0, 0, df, TRIGRAM_FLAG_ELIDED));
            } else {
                let off = blob.len() as u32;
                let flags = if df >= bitset_threshold {
                    encode_bitset_posting(&ids, num_blocks, &mut blob);
                    TRIGRAM_FLAG_BITSET
                } else {
                    encode_postings(&ids, &mut blob);
                    0
                };
                let len = (blob.len() as u32) - off;
                meta.push((tri, off, len, df, flags));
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
        return Err(invalid_data(format!(
            "trigram postings ({total_posting_bytes} B) exceed 4 GiB section limit"
        )));
    }

    let mut posting_chunks: Vec<Vec<u8>> = Vec::with_capacity(encoded_shards.len());
    let mut cur_off: u32 = 0;

    for (meta, blob) in encoded_shards {
        let base_off = cur_off;
        for (tri, off, len, df, flags) in meta {
            let mut slot_idx = hash_trigram(tri) & mask;
            while trigram_table[slot_idx].key_and_flags != TRIGRAM_EMPTY {
                slot_idx = (slot_idx + 1) & mask;
            }
            let elided = (flags & TRIGRAM_FLAG_ELIDED) != 0;
            trigram_table[slot_idx] = TrigramSlot {
                key_and_flags: tri | flags,
                posting_off: if elided { 0 } else { base_off + off },
                posting_len: if elided { 0 } else { len },
                doc_freq: df,
            };
        }
        if !blob.is_empty() {
            cur_off += blob.len() as u32;
            posting_chunks.push(blob);
        }
    }

    Ok((trigram_table, posting_chunks, total_posting_bytes))
}

/// Postings of a large index, counted exactly first so that every list is written in place.
///
/// Trigrams are handled in `2^split` groups by their low bits, each with a count table of
/// `64 MiB >> split`.
pub(super) fn trigram_shards(
    name_arena: &[u8],
    name_off_blocks: &[NameOffBlock],
    unc: usize,
    stop_threshold: u32,
    bitset_threshold: u32,
    split: u32,
) -> Vec<TrigramShard> {
    const SB: usize = 7; // 128 shards per batch
    const CH: usize = 1 << 17; // 131,072 blocks per chunk, so an offset takes 17 bits
    let num_blocks = unc.div_ceil(NAME_BLOCK_SIZE);
    let num_chunks = num_blocks.div_ceil(CH);
    let split = split as usize;
    // At least 4 batches; more when the counts come in more groups than that.
    let bb = split.max(2);
    let keys = 1usize << (24 - bb - SB);

    let counts: Vec<AtomicU32> = (0..(1usize << (24 - split)))
        .map(|_| AtomicU32::new(0))
        .collect();
    let blk_chunk = (num_blocks / 64).clamp(1_024, 32_768);
    let mut elided: TrigramShard = Default::default();
    let mut all_shards: Vec<TrigramShard> = Vec::with_capacity((1 << (bb + SB)) + 1);

    for group in 0..(1usize << split) {
        // Pass 1: number of blocks holding each trigram of this group.
        if group > 0 {
            counts
                .par_iter()
                .for_each(|c| c.store(0, Ordering::Relaxed));
        }
        let in_group = |tri: u32| (tri as usize & ((1 << split) - 1)) == group;
        (0..num_blocks)
            .into_par_iter()
            .step_by(blk_chunk)
            .for_each(|b_start| {
                let b_end = (b_start + blk_chunk).min(num_blocks);
                let mut block_tris: Vec<u32> = Vec::with_capacity(256);
                for b in b_start..b_end {
                    block_tris.clear();
                    walk_block_trigrams(b, unc, name_off_blocks, name_arena, in_group, |tri| {
                        block_tris.push(tri)
                    });
                    block_tris.sort_unstable();
                    block_tris.dedup();
                    for &tri in &block_tris {
                        counts[tri as usize >> split].fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        let count_of = |tri: usize| counts[tri >> split].load(Ordering::Relaxed);
        for (i, c) in counts.iter().enumerate() {
            let df = c.load(Ordering::Relaxed);
            if df >= stop_threshold {
                let tri = (i << split) | group;
                elided.0.push((tri as u32, 0, 0, df, TRIGRAM_FLAG_ELIDED));
            }
        }

        // Pass 2, one batch at a time: collect `(rest of the trigram | block offset)` packed into one
        // u32, then counting-sort each shard into posting lists.
        for batch in (group..(1usize << bb)).step_by(1 << split) {
            let wanted = |tri: u32| {
                let t = tri as usize;
                (t & ((1 << bb) - 1)) == batch && count_of(t) < stop_threshold
            };
            let chunks: Vec<Vec<Vec<u32>>> = (0..num_chunks)
                .into_par_iter()
                .map(|ci| {
                    let b_start = ci * CH;
                    let b_end = (b_start + CH).min(num_blocks);
                    let mut local: Vec<Vec<u32>> = vec![Vec::new(); 1 << SB];
                    let mut block_tris: Vec<u32> = Vec::with_capacity(256);
                    for b in b_start..b_end {
                        block_tris.clear();
                        walk_block_trigrams(b, unc, name_off_blocks, name_arena, wanted, |tri| {
                            block_tris.push(tri)
                        });
                        block_tris.sort_unstable();
                        block_tris.dedup();
                        let off = (b - b_start) as u32;
                        for &tri in &block_tris {
                            let t = tri as usize;
                            let shard = (t >> bb) & ((1 << SB) - 1);
                            let rem_key = (t >> (bb + SB)) as u32;
                            local[shard].push((rem_key << 17) | off);
                        }
                    }
                    local
                })
                .collect();

            let enc: Vec<TrigramShard> = (0..(1usize << SB))
                .into_par_iter()
                .map(|s| {
                    let tri_of = |k: usize| (k << (bb + SB)) | (s << bb) | batch;
                    let mut offsets = vec![0u32; keys + 1];
                    let mut total = 0u32;
                    for (k, slot) in offsets.iter_mut().enumerate().take(keys) {
                        *slot = total;
                        let c = count_of(tri_of(k));
                        if c < stop_threshold {
                            total += c;
                        }
                    }
                    offsets[keys] = total;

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
                    for k in 0..keys {
                        let list = &ids[offsets[k] as usize..offsets[k + 1] as usize];
                        if list.is_empty() {
                            continue;
                        }
                        let df = list.len() as u32;
                        let off = blob.len() as u32;
                        let flags = if df >= bitset_threshold {
                            encode_bitset_posting(list, num_blocks, &mut blob);
                            TRIGRAM_FLAG_BITSET
                        } else {
                            encode_postings(list, &mut blob);
                            0
                        };
                        let len = (blob.len() as u32) - off;
                        meta.push((tri_of(k) as u32, off, len, df, flags));
                    }
                    (meta, blob)
                })
                .collect();

            drop(chunks);
            all_shards.extend(enc);
            crate::trim_allocator();
        }
    }
    // The commonest trigrams go into the lookup table first, so they are found at the first try.
    elided.0.sort_unstable();
    all_shards.insert(0, elided);
    all_shards
}

const INTERN_BLK: usize = 4_096;
const SLAB_SHIFT: usize = 22;
pub(super) const SLAB_SIZE: usize = 1 << SLAB_SHIFT; // 4 MiB
const SLAB_MASK: usize = SLAB_SIZE - 1;
const NUM_SLABS: usize = 1024; // 1024 * 4 MiB = 4 GiB (`u32::MAX + 1`)

struct DirTask<'a> {
    name: &'a [u8],
    names: &'a mut Vec<u8>,
    files: &'a mut Vec<crate::scanner::RawEntry>,
    mtime: i64,
    id: u32,
    parent: u32,
    end: u32,
    depth: u8,
}

/// Iterative DFS-preorder directory linearizer using an explicit heap `Vec` stack
/// (zero stack-overflow risk regardless of directory nesting depth).
fn linearize_dirs<'a>(
    root_node: &'a mut RawDirNode,
    root_parent: u32,
    root_depth: u8,
    cursor: &mut u64,
    out: &mut Vec<DirTask<'a>>,
) {
    enum LinStep<'a> {
        Enter {
            node: &'a mut RawDirNode,
            parent: u32,
            depth: u8,
        },
        Exit {
            out_idx: usize,
        },
    }

    let mut stack: Vec<LinStep<'a>> = Vec::with_capacity(64);
    stack.push(LinStep::Enter {
        node: root_node,
        parent: root_parent,
        depth: root_depth,
    });

    while let Some(step) = stack.pop() {
        match step {
            LinStep::Exit { out_idx } => {
                out[out_idx].end = *cursor as u32;
            }
            LinStep::Enter {
                node,
                parent,
                depth,
            } => {
                let id = *cursor as u32;
                *cursor += 1 + node.files.len() as u64;
                let out_idx = out.len();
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
                stack.push(LinStep::Exit { out_idx });
                let cd = depth.saturating_add(1);
                for sub in subdirs.iter_mut().rev() {
                    stack.push(LinStep::Enter {
                        node: sub,
                        parent: id,
                        depth: cd,
                    });
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
struct InternSlot {
    /// Byte offset inside the lazy `4 MiB` slab address space (`0..u32::MAX`), or `u32::MAX` when empty.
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

/// 1024-shard parallel exact filename interner backed by on-demand `4 MiB` (`1 << 22`) slabs
/// (`[AtomicPtr<u8>; 1024]`), scaling peak arena RAM strictly with *unique* names (~200 MiB
/// instead of 1.5 GiB of repeated names) and aligning claims so NO name ever straddles a 4 MiB boundary.
///
/// Safety invariant: each thread atomically claims disjoint `[blk.0, blk.1)` slices confined to a
/// single `4 MiB` slab via `claim_block`, writes bytes ONLY into its own claimed range, and publishes
/// the slot under `shards[s].lock()` (Release -> Acquire) before any other thread reads those bytes.
pub(super) struct ParIntern {
    shards: Vec<Mutex<InternShard>>,
    slabs: Box<[AtomicPtr<u8>; NUM_SLABS]>,
    next: AtomicUsize,
    next_id: AtomicU32,
}

unsafe impl Send for ParIntern {}
unsafe impl Sync for ParIntern {}

impl Drop for ParIntern {
    fn drop(&mut self) {
        let layout = std::alloc::Layout::from_size_align(SLAB_SIZE, 64).unwrap();
        for slot in self.slabs.iter_mut() {
            let ptr = *slot.get_mut();
            if !ptr.is_null() {
                unsafe {
                    std::alloc::dealloc(ptr, layout);
                }
            }
        }
    }
}

impl ParIntern {
    pub(super) fn new(total_entries: usize) -> Self {
        let init_slots = ((total_entries / 2048).clamp(16, 4_096)).next_power_of_two();
        let slabs: Vec<AtomicPtr<u8>> = (0..NUM_SLABS)
            .map(|_| AtomicPtr::new(std::ptr::null_mut()))
            .collect();
        let slabs: Box<[AtomicPtr<u8>; NUM_SLABS]> = slabs.into_boxed_slice().try_into().unwrap();
        Self {
            shards: (0..1024)
                .map(|_| {
                    Mutex::new(InternShard {
                        slots: vec![InternSlot::EMPTY; init_slots],
                        occ: 0,
                    })
                })
                .collect(),
            slabs,
            next: AtomicUsize::new(0),
            next_id: AtomicU32::new(1), // 0 reserved for empty name ""
        }
    }

    /// Return `(spans[name_id] = (slab_off, len), unique_name_count)` while keeping slabs alive
    /// until `name_arena` compaction finishes.
    pub(super) fn collect_spans(&self) -> (Vec<(u32, u8)>, u32) {
        let count = self.next_id.load(Ordering::Acquire);
        let mut spans = vec![(0u32, 0u8); count as usize];
        for shard_mu in &self.shards {
            let shard = shard_mu.lock().unwrap();
            for &s in &shard.slots {
                if s.off != u32::MAX {
                    spans[s.id as usize] = (s.off, (s.len_tag >> 24) as u8);
                }
            }
        }
        (spans, count)
    }

    #[cfg(test)]
    pub(super) fn allocated_slab_count(&self) -> usize {
        self.slabs
            .iter()
            .filter(|s| !s.load(Ordering::Acquire).is_null())
            .count()
    }

    #[inline]
    pub(super) fn span_bytes(&self, off: u32, len: u8) -> &[u8] {
        if len == 0 {
            return &[];
        }
        unsafe { self.slice_published(off as usize, len as usize) }
    }

    #[inline]
    fn ensure_slab(&self, slab_idx: usize) -> io::Result<*mut u8> {
        let slot = &self.slabs[slab_idx];
        let ptr = slot.load(Ordering::Acquire);
        if !ptr.is_null() {
            return Ok(ptr);
        }
        let layout = std::alloc::Layout::from_size_align(SLAB_SIZE, 64).unwrap();
        let fresh = unsafe { std::alloc::alloc_zeroed(layout) };
        if fresh.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "failed to allocate 4 MiB ParIntern slab",
            ));
        }
        match slot.compare_exchange(
            std::ptr::null_mut(),
            fresh,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(fresh),
            Err(winner) => {
                unsafe {
                    std::alloc::dealloc(fresh, layout);
                }
                Ok(winner)
            }
        }
    }

    /// Claim a contiguous byte range `[start, end)` strictly within a single `4 MiB` slab
    /// (`start >> 22 == (end - 1) >> 22`) and `end <= u32::MAX as usize`.
    fn claim_block(&self, min_len: usize) -> io::Result<(usize, usize)> {
        let want = INTERN_BLK.max(min_len);
        let mut cur = self.next.load(Ordering::Relaxed);
        let (start, end) = loop {
            let in_slab = cur & SLAB_MASK;
            let slab_rem = SLAB_SIZE - in_slab;
            let start = if min_len > slab_rem {
                cur.checked_add(slab_rem)
                    .ok_or_else(|| invalid_data("unique interned name bytes exceed u32::MAX"))?
            } else {
                cur
            };
            if start >= u32::MAX as usize {
                return Err(invalid_data("unique interned name bytes exceed u32::MAX"));
            }
            let max_in_this_slab = ((start >> SLAB_SHIFT) + 1) * SLAB_SIZE;
            let cap_end = max_in_this_slab.min(u32::MAX as usize);
            if cap_end - start < min_len {
                return Err(invalid_data("unique interned name bytes exceed u32::MAX"));
            }
            let claim = want.min(cap_end - start);
            let end = start + claim;
            match self
                .next
                .compare_exchange_weak(cur, end, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => break (start, end),
                Err(actual) => cur = actual,
            }
        };
        self.ensure_slab(start >> SLAB_SHIFT)?;
        Ok((start, end))
    }

    #[inline(always)]
    fn hash_bytes(b: &[u8]) -> u64 {
        let mut h = FxHasher::default();
        h.write(b);
        let x = h.finish();
        (x ^ (x >> 32)).wrapping_mul(0x9E37_79B9_7F4A_7C15)
    }

    /// SAFETY: `off..off + len` MUST have been previously written inside a single initialized slab
    /// and published under a shard mutex (`len > 0`).
    #[inline(always)]
    unsafe fn slice_published(&self, off: usize, len: usize) -> &[u8] {
        let slab_idx = off >> SLAB_SHIFT;
        let slab_off = off & SLAB_MASK;
        debug_assert!(slab_off + len <= SLAB_SIZE);
        let base = self.slabs[slab_idx].load(Ordering::Acquire);
        unsafe { std::slice::from_raw_parts(base.add(slab_off), len) }
    }

    #[inline]
    pub(super) fn intern(&self, bytes: &[u8], blk: &mut (usize, usize)) -> io::Result<u32> {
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
                    *blk = self.claim_block(len)?;
                }
                let off = blk.0;
                let slab_idx = off >> SLAB_SHIFT;
                let slab_off = off & SLAB_MASK;
                debug_assert!(slab_off + len <= SLAB_SIZE);
                // SAFETY: `off..off + len` lies strictly inside `slabs[slab_idx]` (ensured by `claim_block`)
                // and is owned exclusively by this thread (`blk`).
                unsafe {
                    let dst = self.slabs[slab_idx].load(Ordering::Acquire).add(slab_off);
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
