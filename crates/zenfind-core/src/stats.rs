//! Instant zero-disk-I/O directory & repository X-ray (`zf stats` / `zf du`)
//! with O(threads) bounded RAM (never allocates per-subdir extension histograms!).

use std::cmp::Reverse;
use std::time::Instant;

use rayon::prelude::*;
use rustc_hash::FxHashMap;

use crate::index::{DeltaOverlay, LiveIndex, MmapIndex};
use crate::search::enclosing_skip_end;
use crate::search::{
    empty_delta, is_ignored_dir_name, path_has_hidden_component, path_has_ignored_component,
};

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SubdirStat {
    pub name: String,
    pub bytes: u64,
    pub files: u64,
    pub dirs: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ExtStat {
    pub ext: String,
    pub files: u64,
    pub bytes: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct FileStat {
    pub path: String,
    pub size: u64,
    pub mtime_sec: i64,
}

/// Instant zero-disk-I/O directory & repository X-ray computed directly from the DFS index.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct DirStats {
    pub path: String,
    pub total_files: u64,
    pub total_dirs: u64,
    pub total_bytes: u64,
    pub skipped_ignored: bool,
    pub elapsed_us: u64,
    pub top_subdirs: Vec<SubdirStat>,
    pub top_extensions: Vec<ExtStat>,
    pub largest_files: Vec<FileStat>,
    pub newest_files: Vec<FileStat>,
}

pub fn compute_dir_stats(
    base: &MmapIndex,
    root_dir: &str,
    include_hidden: bool,
    skip_ignored: bool,
    top_n: usize,
) -> Result<DirStats, String> {
    compute_stats_with_delta(
        base,
        empty_delta(),
        root_dir,
        include_hidden,
        skip_ignored,
        top_n,
    )
}

pub fn compute_live_dir_stats(
    live: &LiveIndex,
    root_dir: &str,
    include_hidden: bool,
    skip_ignored: bool,
    top_n: usize,
) -> Result<DirStats, String> {
    let (base, delta) = live.snapshot_state();
    compute_stats_with_delta(&base, &delta, root_dir, include_hidden, skip_ignored, top_n)
}

fn trim_top_k<K: Ord + Copy, T>(v: &mut Vec<T>, top_n: usize, key: fn(&T) -> K, zero: K) -> K {
    v.sort_unstable_by_key(|a| Reverse(key(a)));
    v.truncate(top_n);
    v.last().map_or(zero, key)
}

fn push_top_k<K: Ord + Copy, T>(
    v: &mut Vec<T>,
    min_k: &mut K,
    item: T,
    key: fn(&T) -> K,
    top_n: usize,
    cap: usize,
    zero: K,
) {
    if key(&item) > *min_k || v.len() < top_n {
        v.push(item);
        if v.len() >= cap {
            *min_k = trim_top_k(v, top_n, key, zero);
        }
    }
}

struct ThreadAcc {
    files: u64,
    dirs: u64,
    bytes: u64,
    ext_acc: Vec<(u64, u64)>,
    largest: Vec<(u64, u32, i64)>,
    min_large: u64,
    newest: Vec<(i64, u32, u64)>,
    min_new: i64,
    subdirs: Vec<(u32, u64, u64, u64)>,
}

impl ThreadAcc {
    fn new(ext_slots: usize, top_n: usize) -> Self {
        let cap = top_n.saturating_mul(2).max(16);
        Self {
            files: 0,
            dirs: 0,
            bytes: 0,
            ext_acc: vec![(0, 0); ext_slots],
            largest: Vec::with_capacity(cap),
            min_large: 0,
            newest: Vec::with_capacity(cap),
            min_new: 0,
            subdirs: Vec::new(),
        }
    }

    fn merge(mut self, other: Self, top_n: usize) -> Self {
        self.files += other.files;
        self.dirs += other.dirs;
        self.bytes = self.bytes.saturating_add(other.bytes);
        for (dst, (c, b)) in self.ext_acc.iter_mut().zip(other.ext_acc) {
            dst.0 += c;
            dst.1 = dst.1.saturating_add(b);
        }
        self.largest.extend_from_slice(&other.largest);
        if self.largest.len() > top_n {
            self.min_large = trim_top_k(&mut self.largest, top_n, |x| x.0, 0);
        }
        self.newest.extend_from_slice(&other.newest);
        if self.newest.len() > top_n {
            self.min_new = trim_top_k(&mut self.newest, top_n, |x| x.0, 0);
        }
        self.subdirs.extend(other.subdirs);
        self
    }

    fn record_file(&mut self, id: u32, ext_id: usize, sz: u64, mt: i64, top_n: usize, cap: usize) {
        let eid = ext_id.min(self.ext_acc.len() - 1);
        self.ext_acc[eid].0 += 1;
        self.ext_acc[eid].1 = self.ext_acc[eid].1.saturating_add(sz);
        push_top_k(
            &mut self.largest,
            &mut self.min_large,
            (sz, id, mt),
            |x| x.0,
            top_n,
            cap,
            0,
        );
        push_top_k(
            &mut self.newest,
            &mut self.min_new,
            (mt, id, sz),
            |x| x.0,
            top_n,
            cap,
            0,
        );
    }

    /// Scan one subtree chunk `[chunk_lo, chunk_hi)` under `stop_id` into `acc` (zero per-subdir allocations!).
    #[allow(clippy::too_many_arguments)]
    fn scan_chunk(
        &mut self,
        base: &MmapIndex,
        delta: &DeltaOverlay,
        stop_id: u32,
        chunk_lo: u32,
        chunk_hi: u32,
        include_hidden: bool,
        skip_ignored: bool,
        top_n: usize,
    ) -> (u64, u64, u64) {
        let entries = base.entries();
        let n = entries.len() as u32;
        let end_id = chunk_hi.min(n);
        if chunk_lo >= end_id {
            return (0, 0, 0);
        }
        let cap = top_n.saturating_mul(2).max(16);
        let has_del = delta.has_deletions();

        // If `chunk_lo` starts mid-subtree inside a hidden/ignored/deleted ancestor strictly below `stop_id`, jump past it!
        let mut id = chunk_lo;
        if let Some(skip_end) = enclosing_skip_end(base, id, stop_id, skip_ignored, !include_hidden)
        {
            id = skip_end.min(end_id);
        }
        if has_del && id < end_id {
            let mut anc = base.parent_id_of(id);
            while anc != u32::MAX && anc < n && anc != stop_id {
                if delta.is_subtree_deleted(anc) {
                    id = base.subtree_end_of(anc).min(end_id);
                    break;
                }
                let next_anc = base.parent_id_of(anc);
                if next_anc >= anc {
                    break;
                }
                anc = next_anc;
            }
        }

        let (mut s_files, mut s_dirs, mut s_bytes) = (0u64, 0u64, 0u64);
        let mut sz_blk_id = usize::MAX;
        let mut sz_buf = [0u32; crate::format::COL_BLOCK_SIZE];
        let mut mt_buf = [0u32; crate::format::COL_BLOCK_SIZE];
        while id < end_id {
            let rec = &entries[id as usize];
            if !include_hidden && rec.is_hidden() {
                id = base.subtree_end_of(id).max(id + 1);
                continue;
            }
            if rec.is_dir() {
                // Only skip a directory subtree when the subtree was ACTUALLY deleted, never when merely touched!
                if has_del && delta.is_subtree_deleted(id) {
                    id = base.subtree_end_of(id).max(id + 1);
                    continue;
                }
                if skip_ignored && is_ignored_dir_name(base.name_bytes(id)) {
                    id = base.subtree_end_of(id).max(id + 1);
                    continue;
                }
                // If the base dir's metadata row was superseded by a live entry, avoid double-counting the dir itself
                // (it will be counted in the live-added fold below), while STILL descending its base children!
                if !(has_del && delta.is_base_deleted(id)) {
                    s_dirs += 1;
                }
            } else {
                if has_del && delta.is_base_deleted(id) {
                    id += 1;
                    continue;
                }
                let blk = (id as usize) >> crate::format::COL_BLOCK_SHIFT;
                if blk != sz_blk_id {
                    sz_blk_id = blk;
                    base.unpack_size_block(blk, &mut sz_buf);
                    base.unpack_mtime_block(blk, &mut mt_buf);
                }
                let lane = (id as usize) & (crate::format::COL_BLOCK_SIZE - 1);
                let raw_sz = sz_buf[lane];
                let sz = if raw_sz != u32::MAX {
                    raw_sz as u64
                } else {
                    base.size_of(id)
                };
                let mt = mt_buf[lane] as i64;
                s_files += 1;
                s_bytes = s_bytes.saturating_add(sz);
                self.record_file(id, rec.ext_id() as usize, sz, mt, top_n, cap);
            }
            id += 1;
        }
        self.files += s_files;
        self.dirs += s_dirs;
        self.bytes = self.bytes.saturating_add(s_bytes);
        (s_files, s_dirs, s_bytes)
    }
}

fn compute_stats_with_delta(
    base: &MmapIndex,
    delta: &DeltaOverlay,
    root_dir: &str,
    include_hidden: bool,
    skip_ignored: bool,
    top_n: usize,
) -> Result<DirStats, String> {
    let t0 = Instant::now();
    let norm = MmapIndex::normalize_dir_path(root_dir)
        .ok_or_else(|| format!("directory not in index: {root_dir}"))?;
    let top_n = top_n.clamp(1, 100);
    let entries = base.entries();
    let n = entries.len() as u32;
    let ext_slots = base.ext_names.len() + 1;
    let has_del = delta.has_deletions();

    let primary_dir_id = match base.resolve_dir_id(&norm) {
        Some(id) if !delta.is_subtree_deleted(id) => Some(id),
        _ => None,
    };
    let live_dir_exists = delta
        .path_to_added
        .get(norm.as_str())
        .and_then(|&idx| delta.added.get(idx as usize))
        .is_some_and(|le| le.alive && le.is_dir);

    // Also include separately mounted indexed roots underneath `norm` (e.g. `zf stats /` covers `/home` & drives!).
    let sub_mounts: Vec<(String, u32)> = base
        .roots
        .iter()
        .filter(|r| {
            let is_under = if norm == "/" {
                r.path != "/"
            } else {
                r.path
                    .strip_prefix(&norm)
                    .is_some_and(|rest| rest.starts_with('/'))
            };
            is_under && !delta.is_subtree_deleted(r.entry_id)
        })
        .map(|r| {
            let rel = if norm == "/" {
                r.path.trim_start_matches('/').to_string()
            } else {
                r.path
                    .strip_prefix(&norm)
                    .unwrap_or(&r.path)
                    .trim_start_matches('/')
                    .to_string()
            };
            (rel, r.entry_id)
        })
        .collect();

    if primary_dir_id.is_none() && !live_dir_exists && sub_mounts.is_empty() {
        return Err(format!("directory not in index: {root_dir}"));
    }

    let root_path = if let Some(id) = primary_dir_id {
        let mut s = String::new();
        base.reconstruct_path(id, &mut s);
        s
    } else {
        norm.clone()
    };

    let mut top_acc = ThreadAcc::new(ext_slots, top_n);
    let top_cap = top_n.saturating_mul(2).max(16);
    // `(display_name, stop_dir_id, subtree_start, subtree_end, count_dir_self)`
    let mut work_items: Vec<(String, u32, u32, u32, bool)> = Vec::new();
    let mut span_total = 0u64;

    if let Some(dir_id) = primary_dir_id {
        let end = base.subtree_end_of(dir_id).min(n);
        span_total += (end - dir_id) as u64;
        let mut child = dir_id + 1;
        while child < end {
            let rec = &entries[child as usize];
            let next = base.subtree_end_of(child).min(n).max(child + 1);
            if !include_hidden && rec.is_hidden() {
                child = next;
                continue;
            }
            if rec.is_dir() {
                if has_del && delta.is_subtree_deleted(child) {
                    child = next;
                    continue;
                }
                let nb = base.name_bytes(child);
                if !skip_ignored || !is_ignored_dir_name(nb) {
                    let count_self = !(has_del && delta.is_base_deleted(child));
                    work_items.push((
                        String::from_utf8_lossy(nb).into_owned(),
                        child,
                        child + 1,
                        next,
                        count_self,
                    ));
                }
            } else if !(has_del && delta.is_base_deleted(child)) {
                let sz = base.size_of(child);
                let mt = base.mtime_of(child);
                top_acc.files += 1;
                top_acc.bytes = top_acc.bytes.saturating_add(sz);
                top_acc.record_file(child, rec.ext_id() as usize, sz, mt, top_n, top_cap);
            }
            child = next;
        }
    }

    for (label, rid) in sub_mounts {
        let rend = base.subtree_end_of(rid).min(n);
        span_total += (rend - rid) as u64;
        let count_self = !(has_del && delta.is_base_deleted(rid));
        work_items.push((label, rid, rid + 1, rend, count_self));
    }

    // Split huge subtrees into 131k-entry chunks so even a single massive drive uses ALL CPU cores!
    const STATS_CHUNK: u32 = 131_072;
    let mut chunk_jobs: Vec<(usize, u32, u32, u32)> = Vec::with_capacity(work_items.len() + 32);
    for (idx, &(_, stop_id, lo, hi, count_self)) in work_items.iter().enumerate() {
        if count_self {
            top_acc.dirs += 1;
        }
        if lo >= hi {
            continue;
        }
        let mut cur = lo;
        while cur < hi {
            let next = cur.saturating_add(STATS_CHUNK).min(hi);
            chunk_jobs.push((idx, stop_id, cur, next));
            cur = next;
        }
    }

    // Parallel fold/reduce: at most O(threads) `ThreadAcc` (~1.6 MiB total even for 50k subfolders!).
    let mut acc = if span_total >= 65_536 && chunk_jobs.len() >= 2 {
        let folded = chunk_jobs
            .into_par_iter()
            .fold(
                || ThreadAcc::new(ext_slots, top_n),
                |mut acc, (idx, stop_id, lo, hi)| {
                    let (sf, sd, sb) = acc.scan_chunk(
                        base,
                        delta,
                        stop_id,
                        lo,
                        hi,
                        include_hidden,
                        skip_ignored,
                        top_n,
                    );
                    acc.subdirs.push((idx as u32, sb, sf, sd));
                    acc
                },
            )
            .reduce(
                || ThreadAcc::new(ext_slots, top_n),
                |a, b| a.merge(b, top_n),
            );
        top_acc.merge(folded, top_n)
    } else {
        for (idx, stop_id, lo, hi) in chunk_jobs {
            let (sf, sd, sb) = top_acc.scan_chunk(
                base,
                delta,
                stop_id,
                lo,
                hi,
                include_hidden,
                skip_ignored,
                top_n,
            );
            top_acc.subdirs.push((idx as u32, sb, sf, sd));
        }
        top_acc
    };
    let mut subdir_totals: Vec<(u64, u64, u64)> = vec![(0, 0, 0); work_items.len()];
    for (idx, b, f, d) in acc.subdirs.drain(..) {
        let slot = &mut subdir_totals[idx as usize];
        slot.0 = slot.0.saturating_add(b);
        slot.1 += f;
        slot.2 += d;
    }
    let mut subdir_map: FxHashMap<String, (u64, u64, u64)> =
        FxHashMap::with_capacity_and_hasher(work_items.len(), Default::default());
    for ((name, _, _, _, _), (b, f, d)) in work_items.into_iter().zip(subdir_totals) {
        let e = subdir_map.entry(name).or_insert((0, 0, 0));
        e.0 = e.0.saturating_add(b);
        e.1 += f;
        e.2 += d;
    }

    let mut live_ext_extra: FxHashMap<String, (u64, u64)> = FxHashMap::default();
    let mut largest_files: Vec<FileStat> = Vec::with_capacity(top_n + 4);
    let mut newest_files: Vec<FileStat> = Vec::with_capacity(top_n + 4);

    let mut path_buf = String::with_capacity(256);
    acc.largest.sort_unstable_by_key(|a| Reverse(a.0));
    acc.largest.truncate(top_n);
    for (sz, fid, mt) in acc.largest {
        base.reconstruct_path(fid, &mut path_buf);
        largest_files.push(FileStat {
            path: path_buf.clone(),
            size: sz,
            mtime_sec: mt,
        });
    }
    acc.newest.sort_unstable_by_key(|a| Reverse(a.0));
    acc.newest.truncate(top_n);
    for (mt, fid, sz) in acc.newest {
        base.reconstruct_path(fid, &mut path_buf);
        newest_files.push(FileStat {
            path: path_buf.clone(),
            size: sz,
            mtime_sec: mt,
        });
    }

    // Fold live-added entries into totals, extensions, top files, AND top_subdirs via O(log L + K) BTreeMap range!
    let mut live_iter = delta.live_in_subtree(&root_path).peekable();
    if live_iter.peek().is_some() {
        let root_trim = if root_path == "/" {
            ""
        } else {
            root_path.trim_end_matches('/')
        };
        let (mut min_large, mut min_new) = (0u64, 0i64);
        for lidx in live_iter {
            let le = &delta.added[lidx as usize];
            if !le.alive {
                continue;
            }
            let Some(rel) = le
                .full_path
                .strip_prefix(root_trim)
                .and_then(|r| r.strip_prefix('/'))
            else {
                continue;
            };
            if !include_hidden && (le.is_hidden || path_has_hidden_component(rel, None)) {
                continue;
            }
            if skip_ignored {
                let check_rel = if le.is_dir {
                    rel
                } else {
                    rel.rsplit_once('/').map_or("", |(p, _)| p)
                };
                if !check_rel.is_empty() && path_has_ignored_component(check_rel, None) {
                    continue;
                }
            }
            let top_seg = rel
                .split('/')
                .next()
                .filter(|_| rel.contains('/') || le.is_dir);
            if le.is_dir {
                acc.dirs += 1;
                if let Some(seg) = top_seg {
                    let e = subdir_map.entry(seg.to_string()).or_insert((0, 0, 0));
                    if rel.contains('/') {
                        e.2 += 1;
                    }
                }
            } else {
                acc.files += 1;
                acc.bytes = acc.bytes.saturating_add(le.size);
                if let Some(seg) = top_seg {
                    let e = subdir_map.entry(seg.to_string()).or_insert((0, 0, 0));
                    e.0 = e.0.saturating_add(le.size);
                    e.1 += 1;
                }
                let ext = le.ext_lower();
                let ext_ref: &str = if ext.is_empty() { "(no ext)" } else { &ext };
                if let Some(e) = live_ext_extra.get_mut(ext_ref) {
                    e.0 += 1;
                    e.1 = e.1.saturating_add(le.size);
                } else {
                    live_ext_extra.insert(ext_ref.to_string(), (1, le.size));
                }
                // Check top-K thresholds BEFORE allocating `String`!
                let qualifies_large = largest_files.len() < top_n || le.size > min_large;
                let qualifies_new = newest_files.len() < top_n || le.mtime_sec > min_new;
                if qualifies_large && qualifies_new {
                    let fs_item = FileStat {
                        path: le.full_path.to_string(),
                        size: le.size,
                        mtime_sec: le.mtime_sec,
                    };
                    push_top_k(
                        &mut largest_files,
                        &mut min_large,
                        fs_item.clone(),
                        |x| x.size,
                        top_n,
                        top_cap,
                        0,
                    );
                    push_top_k(
                        &mut newest_files,
                        &mut min_new,
                        fs_item,
                        |x| x.mtime_sec,
                        top_n,
                        top_cap,
                        0,
                    );
                } else if qualifies_large {
                    push_top_k(
                        &mut largest_files,
                        &mut min_large,
                        FileStat {
                            path: le.full_path.to_string(),
                            size: le.size,
                            mtime_sec: le.mtime_sec,
                        },
                        |x| x.size,
                        top_n,
                        top_cap,
                        0,
                    );
                } else if qualifies_new {
                    push_top_k(
                        &mut newest_files,
                        &mut min_new,
                        FileStat {
                            path: le.full_path.to_string(),
                            size: le.size,
                            mtime_sec: le.mtime_sec,
                        },
                        |x| x.mtime_sec,
                        top_n,
                        top_cap,
                        0,
                    );
                }
            }
        }
        trim_top_k(&mut largest_files, top_n, |x| x.size, 0);
        trim_top_k(&mut newest_files, top_n, |x| x.mtime_sec, 0);
    }

    let mut subdirs: Vec<SubdirStat> = subdir_map
        .into_iter()
        .map(|(name, (bytes, files, dirs))| SubdirStat {
            name,
            bytes,
            files,
            dirs,
        })
        .collect();
    subdirs.sort_unstable_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| b.files.cmp(&a.files)));
    subdirs.truncate(top_n);

    let mut top_extensions: Vec<ExtStat> = Vec::with_capacity(top_n + 16);
    for (eid, &(cnt, bytes)) in acc.ext_acc.iter().enumerate() {
        if cnt == 0 {
            continue;
        }
        let ext = if eid == 0 {
            "(no ext)".to_string()
        } else {
            base.ext_name(eid as u16).unwrap_or("?").to_string()
        };
        let (ec, eb) = live_ext_extra.remove(&ext).unwrap_or((0, 0));
        top_extensions.push(ExtStat {
            ext,
            files: cnt + ec,
            bytes: bytes.saturating_add(eb),
        });
    }
    for (ext, (files, bytes)) in live_ext_extra {
        top_extensions.push(ExtStat { ext, files, bytes });
    }
    top_extensions
        .sort_unstable_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| b.files.cmp(&a.files)));
    top_extensions.truncate(top_n);

    Ok(DirStats {
        path: root_path,
        total_files: acc.files,
        total_dirs: acc.dirs,
        total_bytes: acc.bytes,
        skipped_ignored: skip_ignored,
        elapsed_us: t0.elapsed().as_micros() as u64,
        top_subdirs: subdirs,
        top_extensions,
        largest_files,
        newest_files,
    })
}
