use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use rayon::prelude::*;

use crate::format::{
    HEADER_SIZE, IndexHeader, NAME_BLOCK_SIZE, NameOffBlock, RootMeta, TRIGRAM_FLAG_BITSET,
    TRIGRAM_FLAG_ELIDED, decode_postings_range, fx_checksum, intersect_multiple_bitsets,
};
use crate::query::ParsedQuery;
#[cfg(unix)]
use crate::query::SortBy;
use crate::scanner::{RawDirNode, RawEntry, ScannedRoot};
use crate::search::{SearchOptions, execute_live_search, execute_mmap_search};

use super::build::{
    ParIntern, SLAB_SIZE, for_each_entry_trigram, trigram_count_split, trigram_shards,
};
use super::live::{JournalEntry, coalesce_rebuild_journal};
use super::*;

/// Whatever a damaged file holds, opening and reading it must end, and must not panic.
#[test]
fn damaged_index_files_never_hang_or_panic() {
    let d = crate::test_scratch_dir("zfr3", "damaged");
    let root = d.join("root");
    for i in 0..40 {
        let sub = root.join(format!("Dir{i:02}/inner{}/deep", i % 3));
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join(format!("file{i}.txt")), vec![b'x'; i * 7]).unwrap();
        fs::write(root.join(format!("Dir{i:02}/top.rs")), b"").unwrap();
    }
    let good_path = d.join("good.zfn");
    let scanned = crate::scanner::scan_roots(std::slice::from_ref(&root), &[], None).unwrap();
    let good = build_and_write_index(scanned, &good_path).unwrap();
    let root_str = root.to_str().unwrap();
    let wanted: Vec<String> = [0, 7, 20, 39]
        .iter()
        .map(|i| format!("{root_str}/Dir{i:02}/inner{}/deep", i % 3))
        .chain([format!("{root_str}/missing/x"), format!("{root_str}/zz")])
        .collect();
    // Every read a query, rebuild or watcher makes by folder position.
    let exercise = |idx: &MmapIndex| {
        for w in &wanted {
            if let Some(id) = idx.resolve_dir_id(w) {
                let _ = idx.find_direct_child(id, b"file7.txt");
                let _ = idx.direct_child_counts(id);
            }
        }
        let _ = idx.resolve_scope_ranges(root_str);
        let mut path = String::new();
        for id in (0..idx.entry_count() as u32).chain([u32::MAX - 1, u32::MAX]) {
            idx.reconstruct_path(id, &mut path);
            let parent = idx.parent_id_of(id);
            assert!(parent < id || parent == u32::MAX);
            assert!(idx.subtree_end_of(id) > id || id == u32::MAX);
            let _ = (idx.is_dir_bit(id), idx.size_of(id), idx.mtime_of(id));
        }
        for r in 0..idx.roots.len() {
            let _ = idx.extract_scanned_root(r);
        }
        let _ = idx.case_fold_aliases();
        let _ = idx.lookup_exact_name_id(b"file7.txt");
    };
    exercise(&good);
    assert!(good.resolve_dir_id(&wanted[1]).is_some());

    let bytes = fs::read(&good_path).unwrap();
    let h = *good.header();
    let bad_path = d.join("bad.zfn");
    let mut opened = 0usize;
    let mut check = |buf: &[u8]| {
        fs::write(&bad_path, buf).unwrap();
        if let Ok(idx) = MmapIndex::open(&bad_path) {
            opened += 1;
            exercise(&idx);
        }
    };
    let sections = [
        h.roots_sec,
        h.entries_sec,
        h.dirs_sec,
        h.dir_bits_sec,
        h.dir_rank_super_sec,
        h.name_arena_sec,
        h.name_offs_sec,
        h.name_entry_meta_sec,
        h.name_postings_sec,
        h.ext_table_sec,
        h.size_blocks_sec,
        h.size_data_sec,
        h.large_sizes_sec,
        h.mtime_blocks_sec,
        h.mtime_data_sec,
        h.ext_index_sec,
        h.ext_postings_sec,
        h.trigram_table_sec,
        h.trigram_postings_sec,
    ];
    // Deterministic xorshift, so a failure repeats.
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut rng = move |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n.max(1) as u64) as usize
    };
    for sec in sections.iter().filter(|s| s.len > 0) {
        let span = sec.offset as usize..(sec.offset + sec.len) as usize;
        for fill in [0x00u8, 0xFF] {
            let mut buf = bytes.clone();
            buf[span.clone()].fill(fill);
            check(&buf);
        }
        for round in 0..60 {
            let mut buf = bytes.clone();
            // One flipped word, then more and more of them.
            for _ in 0..=round / 10 {
                let at = span.start + (rng(span.len()) & !3);
                let word = [0u32, 1, u32::MAX, rng(1 << 32) as u32][rng(4)];
                let end = (at + 4).min(span.end);
                buf[at..end].copy_from_slice(&word.to_le_bytes()[..end - at]);
            }
            check(&buf);
        }
    }
    // Header fields, with the checksum made right again so they are actually looked at.
    for at in (12..HEADER_SIZE).step_by(4) {
        for word in [0u32, 1, u32::MAX, u32::MAX / 2] {
            let mut buf = bytes.clone();
            buf[at..at + 4].copy_from_slice(&word.to_le_bytes());
            let mut hdr = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<IndexHeader>()) };
            hdr.checksum = 0;
            hdr.checksum = fx_checksum(header_bytes(&hdr));
            buf[..HEADER_SIZE].copy_from_slice(header_bytes(&hdr));
            check(&buf);
        }
    }
    for cut in [
        0,
        HEADER_SIZE - 1,
        HEADER_SIZE,
        bytes.len() / 2,
        bytes.len() - 1,
    ] {
        check(&bytes[..cut]);
    }
    assert!(
        opened > 200,
        "only {opened} damaged files got past the checks"
    );
    let _ = fs::remove_dir_all(&d);
}

/// Splitting the count table to save memory must not change a single posting.
#[test]
fn trigram_index_is_the_same_for_every_memory_budget() {
    assert_eq!(trigram_count_split(400_000, 64 * 1024), 0);
    assert_eq!(trigram_count_split(131_072, 64 * 1024), 1);
    assert_eq!(trigram_count_split(4_096, 64 * 1024), 4);
    assert_eq!(trigram_count_split(400_000, 512), 2);
    assert_eq!(trigram_count_split(400_000, 0), 4);

    let names: Vec<String> = (0..12_000u32)
        .map(|i| match i % 4 {
            0 => format!("report_{i:05}.txt"),
            1 => format!("{:x}.rs", i.wrapping_mul(2_654_435_761)),
            2 => format!("Año{i}é.md"),
            _ => format!("a{i}"),
        })
        .collect();
    let mut arena = Vec::new();
    let mut blocks: Vec<NameOffBlock> = Vec::new();
    let mut want: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (b, chunk) in names.chunks(NAME_BLOCK_SIZE).enumerate() {
        let mut blk = NameOffBlock {
            base_off: arena.len() as u32,
            rel_end: [0; NAME_BLOCK_SIZE],
        };
        let start = arena.len();
        for (i, end) in blk.rel_end.iter_mut().enumerate() {
            if let Some(n) = chunk.get(i) {
                arena.extend_from_slice(n.as_bytes());
                let add = |t| {
                    let v = want.entry(t).or_default();
                    if v.last() != Some(&(b as u32)) {
                        v.push(b as u32);
                    }
                };
                for_each_entry_trigram(n.as_bytes(), |_| true, add);
            }
            *end = (arena.len() - start) as _;
        }
        blocks.push(blk);
    }
    let (stop, bitset) = (300u32, 64u32);
    for split in 0..=4 {
        let shards = trigram_shards(&arena, &blocks, names.len(), stop, bitset, split);
        let mut got: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for (meta, blob) in &shards {
            for &(tri, off, len, df, flags) in meta {
                let bytes = MmapIndex::slice_postings(blob, off, len);
                let mut ids = Vec::new();
                match flags {
                    TRIGRAM_FLAG_ELIDED => ids.clone_from(&want[&tri]),
                    TRIGRAM_FLAG_BITSET => {
                        intersect_multiple_bitsets(&[bytes], blocks.len() as u32, &mut ids)
                    }
                    _ => decode_postings_range(bytes, 0, u32::MAX, &mut ids),
                }
                assert_eq!(flags == TRIGRAM_FLAG_ELIDED, df >= stop);
                assert_eq!(ids.len(), df as usize);
                assert!(got.insert(tri, ids).is_none(), "{tri:#x} listed twice");
            }
        }
        assert!(got == want, "split {split} gives other postings");
    }
}

fn scratch_dir(tag: &str) -> PathBuf {
    let d = crate::test_scratch_dir("zfr3", tag);
    fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn selective_build_and_dirty_roots_nested_mounts_preserve_clean_timestamps() {
    let d = scratch_dir("selective_roots");
    let outer = d.join("slash_root");
    let home = outer.join("home");
    let volume = d.join("volume");
    fs::create_dir_all(outer.join("etc")).unwrap();
    fs::create_dir_all(home.join("alice")).unwrap();
    fs::create_dir_all(&volume).unwrap();
    fs::write(outer.join("etc/hosts"), b"127.0.0.1 localhost\n").unwrap();
    fs::write(home.join("alice/old.txt"), b"old").unwrap();
    fs::write(volume.join("movie.mkv"), b"mkv").unwrap();

    let idx_path = d.join("selective.zfn");
    let roots = vec![outer.clone(), home.clone(), volume.clone()];
    let initial_stats = build_index_with_logging(&roots, Some(&idx_path), false).unwrap();
    assert_eq!(initial_stats.root_count, 3);
    assert_eq!(initial_stats.scanned_roots, 3);
    assert_eq!(initial_stats.reused_roots, 0);

    // Backdate `scanned_unix_sec` on `outer` and `volume` by rebuilding from extracted roots
    // stamped at `1_700_000_000` so we can deterministically verify timestamp preservation.
    let old_ts = 1_700_000_000i64;
    {
        let m0 = MmapIndex::open(&idx_path).unwrap();
        let mut extracted: Vec<ScannedRoot> = (0..m0.roots.len())
            .map(|i| {
                let mut sr = m0.extract_scanned_root(i).unwrap();
                sr.meta.scanned_unix_sec = old_ts;
                sr.started_unix_sec = old_ts;
                sr
            })
            .collect();
        assert_eq!(extracted.len(), 3);
        let _ = build_and_write_index(std::mem::take(&mut extracted), &idx_path).unwrap();
    }

    let canon_outer = crate::paths::canonicalize(&outer).unwrap();
    let canon_home = crate::paths::canonicalize(&home).unwrap();
    let canon_volume = crate::paths::canonicalize(&volume).unwrap();

    let live = LiveIndex::new(MmapIndex::open(&idx_path).unwrap());
    assert!(live.dirty_roots(&[]).is_empty());

    // Edits and dirty subtrees inside `outer/home/alice` MUST mark ONLY `home` dirty — NEVER `outer`!
    let new_home_file = home.join("alice/new.txt");
    fs::write(&new_home_file, b"new").unwrap();
    fs::remove_file(home.join("alice/old.txt")).unwrap();
    live.remove_path(&home.join("alice/old.txt"));
    live.upsert_path(&new_home_file);
    let dirty = live.dirty_roots(&[home.join("alice/giant_unwalked")]);
    assert_eq!(dirty, vec![canon_home.clone()]);

    // Verify literal `/` vs `/home` deepest-root matching directly as well.
    let fake_roots = vec![
        RootMeta {
            path: "/".into(),
            fstype: "btrfs".into(),
            dev_id: 1,
            entry_id: 0,
            btrfs_subvol_id: 0,
            btrfs_transid: 0,
            scan_backend: "test".into(),
            skipped_paths: Vec::new(),
            scanned_unix_sec: old_ts,
        },
        RootMeta {
            path: "/home".into(),
            fstype: "btrfs".into(),
            dev_id: 2,
            entry_id: 100,
            btrfs_subvol_id: 0,
            btrfs_transid: 0,
            scan_backend: "test".into(),
            skipped_paths: Vec::new(),
            scanned_unix_sec: old_ts,
        },
    ];
    assert_eq!(
        deepest_root_idx_for_str(&fake_roots, "/home/alice/foo"),
        Some(1)
    );
    assert_eq!(deepest_root_idx_for_str(&fake_roots, "/etc/hosts"), Some(0));
    assert_eq!(deepest_root_idx_for_str(&fake_roots, "/"), Some(0));

    // Drop an unindexed file onto `volume` WITHOUT telling `LiveIndex`, then run selective build
    // scanning ONLY `home`: `volume` and `outer` must be reused in RAM with ZERO disk crawl!
    fs::write(volume.join("sneaky_uncrawled.bin"), b"skip").unwrap();
    let sel_stats = build_index_selective(
        &roots,
        Some(&idx_path),
        Some(std::slice::from_ref(&canon_home)),
        false,
    )
    .unwrap();
    assert_eq!(sel_stats.scanned_roots, 1);
    assert_eq!(sel_stats.reused_roots, 2);
    assert!(sel_stats.built_unix_sec >= old_ts);

    let rebuilt = MmapIndex::open(&idx_path).unwrap();
    let by_path: std::collections::HashMap<String, i64> = rebuilt
        .roots
        .iter()
        .map(|r| (r.path.clone(), r.scanned_unix_sec))
        .collect();
    assert_eq!(
        by_path.get(&canon_outer.to_string_lossy().to_string()),
        Some(&old_ts)
    );
    assert_eq!(
        by_path.get(&canon_volume.to_string_lossy().to_string()),
        Some(&old_ts)
    );
    assert!(
        *by_path
            .get(&canon_home.to_string_lossy().to_string())
            .unwrap()
            > old_ts
    );

    // `home/alice/new.txt` was scanned; `volume/sneaky_uncrawled.bin` was NOT crawled!
    let hits_new = execute_mmap_search(
        &rebuilt,
        &ParsedQuery::parse("new.txt"),
        &SearchOptions::default(),
    );
    assert_eq!(hits_new.hits.len(), 1);
    let hits_sneaky = execute_mmap_search(
        &rebuilt,
        &ParsedQuery::parse("sneaky_uncrawled.bin"),
        &SearchOptions::default(),
    );
    assert!(hits_sneaky.hits.is_empty());

    let _ = fs::remove_dir_all(&d);
}

#[test]
fn finish_rebuild_preserving_offline_delta_and_journal_delete_then_upsert_dedup() {
    let d = scratch_dir("preserve_offline");
    let online = d.join("online");
    let usb = d.join("usb_drive");
    fs::create_dir_all(online.join("swap_dir")).unwrap();
    fs::create_dir_all(&usb).unwrap();
    fs::write(online.join("swap_dir/stale.txt"), b"stale").unwrap();
    fs::write(online.join("hot.log"), b"v0").unwrap();
    fs::write(usb.join("gone.txt"), b"gone").unwrap();
    fs::write(usb.join("stay.txt"), b"stay").unwrap();

    let idx_path = d.join("preserve.zfn");
    let roots = vec![online.clone(), usb.clone()];
    build_index_with_logging(&roots, Some(&idx_path), false).unwrap();
    let canon_online = crate::paths::canonicalize(&online).unwrap();
    let canon_usb = crate::paths::canonicalize(&usb).unwrap();

    let live = LiveIndex::new(MmapIndex::open(&idx_path).unwrap());

    // Live mutations on `usb` arrive BEFORE the drive disconnects.
    fs::remove_file(usb.join("gone.txt")).unwrap();
    live.remove_path(&canon_usb.join("gone.txt"));
    let added_usb = usb.join("added_before_unplug.txt");
    fs::write(&added_usb, b"precious").unwrap();
    live.upsert_path(&canon_usb.join("added_before_unplug.txt"));

    // Disconnect `usb` completely from disk!
    fs::remove_dir_all(&usb).unwrap();

    // Start rebuild of `online` while preserving `usb` snapshot in `.zfn`.
    live.begin_rebuild();
    build_index_selective(
        &[canon_online.clone(), canon_usb.clone()],
        Some(&idx_path),
        Some(std::slice::from_ref(&canon_online)),
        false,
    )
    .unwrap();
    let new_base = MmapIndex::open(&idx_path).unwrap();

    // During rebuild:
    // 1) 10,000 writes to `hot.log` coalesce to a single Upsert preserving the latest PreStattedMeta.
    let hot = canon_online.join("hot.log");
    fs::write(&hot, b"v10000").unwrap();
    let hot_pm = PreStattedMeta::from_metadata(&fs::symlink_metadata(&hot).unwrap());
    let raw_journal_pm: Vec<JournalEntry> = (0..10_000)
        .map(|i| {
            let mut m = hot_pm;
            m.size = i as u64;
            (hot.clone(), true, Some(m))
        })
        .collect();
    let mut expected_pm = hot_pm;
    expected_pm.size = 9_999;
    assert_eq!(
        coalesce_rebuild_journal(raw_journal_pm),
        vec![(hot.clone(), true, Some(expected_pm))]
    );

    let mut raw_journal: Vec<(PathBuf, bool)> = (0..10_000).map(|_| (hot.clone(), true)).collect();

    // 2) `swap_dir` is deleted and recreated with `fresh.txt` (`DeleteThenUpsert`).
    let swap_dir = canon_online.join("swap_dir");
    let fresh_child = swap_dir.join("fresh.txt");
    fs::remove_dir_all(&swap_dir).unwrap();
    fs::create_dir_all(&swap_dir).unwrap();
    fs::write(&fresh_child, b"fresh").unwrap();
    raw_journal.push((swap_dir.clone(), false));
    raw_journal.push((swap_dir.clone(), true));
    raw_journal.push((fresh_child.clone(), true));
    live.apply_event_batch(&raw_journal);

    live.finish_rebuild_preserving(new_base, std::slice::from_ref(&canon_usb));

    let find_names = |q: &str| -> Vec<String> {
        execute_live_search(&live, &ParsedQuery::parse(q), &SearchOptions::default())
            .hits
            .into_iter()
            .map(|h| h.name)
            .collect()
    };
    assert_eq!(find_names("stay.txt"), vec!["stay.txt"]);
    assert_eq!(
        find_names("added_before_unplug.txt"),
        vec!["added_before_unplug.txt"]
    );
    assert!(find_names("gone.txt").is_empty());
    assert!(find_names("stale.txt").is_empty());
    assert_eq!(find_names("fresh.txt"), vec!["fresh.txt"]);
    assert_eq!(find_names("hot.log"), vec!["hot.log"]);

    let _ = fs::remove_dir_all(&d);
}

#[test]
fn delta_overlay_absorbs_single_deletes_and_clamps_out_of_range_mtime() {
    let d = scratch_dir("delta_clamp");
    let root = d.join("root");
    let sub = root.join("sub");
    fs::create_dir_all(&sub).unwrap();
    for f in ["a.txt", "b.txt", "c.txt"] {
        fs::write(sub.join(f), b"x").unwrap();
    }
    let ancient = root.join("ancient_1960.txt");
    let future = root.join("future_2200.txt");
    fs::write(&ancient, b"old").unwrap();
    fs::write(&future, b"fut").unwrap();

    crate::set_test_mtime(&ancient, -315_619_200); // 1960 (< 0)
    crate::set_test_mtime(&future, 7_258_118_400); // 2200 (> u32::MAX)

    let idx_path = d.join("clamp.zfn");
    build_index_with_logging(std::slice::from_ref(&root), Some(&idx_path), false).unwrap();
    let canon_root = crate::paths::canonicalize(&root).unwrap();
    let live = LiveIndex::new(MmapIndex::open(&idx_path).unwrap());

    // B17: Unchanged files with pre-1970 or post-2106 timestamps must NOT churn into `DeltaOverlay`!
    live.upsert_path(&canon_root.join("ancient_1960.txt"));
    live.upsert_path(&canon_root.join("future_2200.txt"));
    assert_eq!(live.delta_dirty_count(), 0);
    assert_eq!(live.snapshot_state().1.alive_count, 0);

    // Absorbed single_deletes: deleting 3 files individually and then deleting parent `sub`
    // must subtract all 3 absorbed single deletes from `single_deletes`!
    for f in ["sub/a.txt", "sub/b.txt", "sub/c.txt"] {
        live.remove_path(&canon_root.join(f));
    }
    assert_eq!(live.snapshot_state().1.single_deletes, 3);
    live.remove_path(&canon_root.join("sub"));
    let (_, delta) = live.snapshot_state();
    assert_eq!(delta.single_deletes, 0);
    assert_eq!(delta.deleted_exact, 4);

    let _ = fs::remove_dir_all(&d);
}

#[cfg(unix)]
#[test]
fn delta_snapshot_base_header_mismatch_falls_back_to_disk_and_skips_orphan_children() {
    use std::os::unix::fs::symlink;

    let d = scratch_dir("delta_base_guard");
    let root = d.join("root");
    fs::create_dir_all(root.join("releases/v2")).unwrap();
    fs::write(root.join("a_first.rs"), b"a").unwrap();
    fs::write(root.join("m_keep.rs"), b"keep-me").unwrap();
    fs::write(root.join("z_last.rs"), b"z").unwrap();
    fs::write(root.join("releases/v2/app.rs"), b"app").unwrap();
    symlink("releases/v2", root.join("current")).unwrap();
    let canon = crate::paths::canonicalize(&root).unwrap();
    let roots = vec![canon.clone()];

    let idx_path = d.join("idx.zfn");
    build_index_with_logging(&roots, Some(&idx_path), false).unwrap();
    let base_v1 = MmapIndex::open(&idx_path).unwrap();

    // Capture a delta snapshot bound to `base_v1` that deletes `m_keep.rs` by v1 row ID.
    let live_v1 = LiveIndex::new(base_v1);
    live_v1.apply_event_batch(&[(canon.join("m_keep.rs"), false)]);
    let stale_delta_path = d.join("stale.delta");
    live_v1.write_delta_snapshot(&stale_delta_path).unwrap();
    let stale_snap = DeltaSnapshot::read_from_file(&stale_delta_path).unwrap();
    assert!(stale_snap.matches_base(&live_v1.snapshot_base()));

    // Advance on-disk `.zfn` to a newer base `v2` whose shifted row IDs would place another
    // file at `m_keep.rs`'s old row ID if `stale_snap` were ever applied!
    fs::write(canon.join("00_shift_a.rs"), b"s0").unwrap();
    fs::write(canon.join("01_shift_b.rs"), b"s1").unwrap();
    build_index_with_logging(&roots, Some(&idx_path), false).unwrap();
    let base_v2 = MmapIndex::open(&idx_path).unwrap();
    assert!(!stale_snap.matches_base(&base_v2));

    let pres_path = d.join("idx.preserved");
    let report = build_index_selective_with_delta_and_manifest(
        &roots,
        Some(&idx_path),
        Some(&[]),
        Some(&stale_snap),
        Some(&pres_path),
        false,
    )
    .unwrap();
    assert_eq!(
        report.stats.scanned_roots, 1,
        "mismatched DeltaSnapshot must force a clean disk crawl instead of folding stale row deletes"
    );
    assert_eq!(
        read_preserved_manifest(&pres_path),
        Some((Vec::new(), Vec::new())),
        "pre-publish manifest must be written before atomic index rename"
    );

    let recovered = MmapIndex::open(&idx_path).unwrap();
    let fresh_path = d.join("fresh.zfn");
    build_index_with_logging(&roots, Some(&fresh_path), false).unwrap();
    let fresh = MmapIndex::open(&fresh_path).unwrap();

    let opts = SearchOptions {
        sort: SortBy::PathAsc,
        limit: 500,
        include_hidden: true,
        skip_ignored: false,
        ..Default::default()
    };
    let rec_hits: Vec<_> = execute_mmap_search(&recovered, &ParsedQuery::parse(""), &opts)
        .hits
        .into_iter()
        .map(|h| (h.path, h.is_dir, h.is_symlink))
        .collect();
    let fresh_hits: Vec<_> = execute_mmap_search(&fresh, &ParsedQuery::parse(""), &opts)
        .hits
        .into_iter()
        .map(|h| (h.path, h.is_dir, h.is_symlink))
        .collect();
    assert_eq!(rec_hits, fresh_hits, "zero wrong deletions allowed");

    // Defense in depth in `extract_scanned_root_with_delta`: orphaned live child rows under a
    // symlink (`current`) or nonexistent parent (`vanished_dir`) must NOT invent directories!
    let live_v2 = LiveIndex::new(recovered);
    let valid_delta_path = d.join("valid_v2.delta");
    live_v2.write_delta_snapshot(&valid_delta_path).unwrap();
    let mut forged_snap = DeltaSnapshot::read_from_file(&valid_delta_path).unwrap();
    forged_snap.live_entries.push(DeltaLiveRecord {
        path: canon
            .join("current/ghost_under_symlink.rs")
            .to_string_lossy()
            .into_owned(),
        size: 12,
        mtime_sec: 1_700_000_000,
        is_dir: false,
        is_symlink: false,
    });
    forged_snap.live_entries.push(DeltaLiveRecord {
        path: canon
            .join("vanished_dir/deep/orphan.rs")
            .to_string_lossy()
            .into_owned(),
        size: 34,
        mtime_sec: 1_700_000_000,
        is_dir: false,
        is_symlink: false,
    });
    let folded_path = d.join("folded.zfn");
    fs::copy(&idx_path, &folded_path).unwrap();
    build_index_selective_with_delta(
        &roots,
        Some(&folded_path),
        Some(&[]),
        Some(&forged_snap),
        false,
    )
    .unwrap();
    let folded = MmapIndex::open(&folded_path).unwrap();
    let folded_hits: Vec<_> = execute_mmap_search(&folded, &ParsedQuery::parse(""), &opts)
        .hits
        .into_iter()
        .map(|h| (h.path, h.is_dir, h.is_symlink))
        .collect();
    assert_eq!(
        folded_hits, fresh_hits,
        "orphaned live child records must be skipped without inventing parent dirs or clobbering symlinks"
    );

    // Corrupt `n_live = u64::MAX / 2` in a `.delta` file must return `InvalidData` without OOM.
    let mut bad_bytes = fs::read(&valid_delta_path).unwrap();
    let huge = (u64::MAX / 2).to_le_bytes();
    // Header layout: magic(8) + built(8) + entries(4) + csum(8) + del_ranges(8) + single_dels(8) + n_live(8) => offset 44..52.
    bad_bytes[44..52].copy_from_slice(&huge);
    let bad_delta_path = d.join("corrupt_oom.delta");
    fs::write(&bad_delta_path, &bad_bytes).unwrap();
    assert!(DeltaSnapshot::read_from_file(&bad_delta_path).is_err());

    let _ = fs::remove_dir_all(&d);
}

#[test]
fn zfnidx04_header_version_rejection_and_bitset_trigrams() {
    use crate::format::{INDEX_MAGIC, INDEX_VERSION, TRIGRAM_FLAG_BITSET, TRIGRAM_FLAG_ELIDED};

    let d = scratch_dir("zfnidx04_bitset");
    let root = d.join("root");
    let sub_a = root.join("sub_a");
    let sub_b = root.join("sub_b");
    fs::create_dir_all(&sub_a).unwrap();
    fs::create_dir_all(&sub_b).unwrap();

    // 2,496 unique `zqvx_NNNN.rs` + 64 unique `alpha_NN.txt` + 2 copies of `dup_name.txt`
    // => 2,563+ unique names (> 80 name blocks), triggering `TRIGRAM_FLAG_BITSET` (`df >= 64`)
    // for `"zqv"` / `"qvx"` while keeping `"alp"` as a delta-varint posting!
    // (`zqvx` avoids colliding with `"test"` in Windows/Unix scratch root paths.)
    for i in 0..2_496u32 {
        fs::write(sub_a.join(format!("zqvx_{i:04}.rs")), b"").unwrap();
    }
    for i in 0..64u32 {
        fs::write(sub_b.join(format!("alpha_{i:02}.txt")), b"").unwrap();
    }
    fs::write(sub_a.join("dup_name.txt"), b"1").unwrap();
    fs::write(sub_b.join("dup_name.txt"), b"2").unwrap();

    let idx_path = d.join("index.zfn");
    let scanned = crate::scanner::scan_roots(std::slice::from_ref(&root), &[], None).unwrap();
    let idx = build_and_write_index(scanned, &idx_path).unwrap();
    assert_eq!(idx.header().magic, INDEX_MAGIC);
    assert_eq!(idx.header().version, INDEX_VERSION);
    assert_eq!(
        INDEX_MAGIC,
        if cfg!(target_endian = "big") {
            *b"ZFNIDB04"
        } else {
            *b"ZFNIDX04"
        }
    );
    assert_eq!(INDEX_VERSION, 4);

    // Verify NameOffBlock spans and O(1) `name_base_count` across every unique name.
    let unc = idx.unique_name_count();
    assert!(unc >= 2_560);
    let mut saw_dup_name = false;
    let mut saw_singleton = false;
    for nid in 0..unc {
        let b = idx.name_bytes_by_id(nid);
        assert_eq!(b.len(), idx.name_len_by_id(nid));
        let s = idx.name_start_off(nid as usize);
        let e = idx.name_end_off(nid as usize);
        assert_eq!(&idx.name_arena()[s..e], b);
        if b == b"dup_name.txt" {
            assert_eq!(idx.name_base_count(nid), 2);
            saw_dup_name = true;
        } else if b == b"zqvx_0000.rs" {
            assert_eq!(idx.name_base_count(nid), 1);
            saw_singleton = true;
        }
    }
    assert!(saw_dup_name && saw_singleton);
    assert_eq!(idx.name_base_count(unc + 10), 0);

    // Verify dense bitset trigram encoding for `"zqv"` / `"qvx"` and varint encoding for `"alp"`.
    let tri = |s: &[u8; 3]| ((s[0] as u32) << 16) | ((s[1] as u32) << 8) | (s[2] as u32);
    let s_tes = idx.lookup_trigram(tri(b"zqv")).expect("zqv trigram");
    let s_est = idx.lookup_trigram(tri(b"qvx")).expect("qvx trigram");
    let s_alp = idx.lookup_trigram(tri(b"alp")).expect("alp trigram");
    assert_eq!(s_tes.key_and_flags & TRIGRAM_FLAG_ELIDED, 0);
    assert_eq!(s_est.key_and_flags & TRIGRAM_FLAG_ELIDED, 0);
    assert_ne!(
        s_tes.key_and_flags & TRIGRAM_FLAG_BITSET,
        0,
        "dense trigram `zqv` must use TRIGRAM_FLAG_BITSET"
    );
    assert_ne!(
        s_est.key_and_flags & TRIGRAM_FLAG_BITSET,
        0,
        "dense trigram `qvx` must use TRIGRAM_FLAG_BITSET"
    );
    assert_eq!(
        s_alp.key_and_flags & TRIGRAM_FLAG_BITSET,
        0,
        "sparse trigram `alp` should stay delta-varint"
    );

    // Verify bitset + bitset (`regex:zqvx`) and bitset + varint (`zqvx_12`) query parity!
    let opts = SearchOptions {
        limit: 5_000,
        ..Default::default()
    };
    for (q_fast, q_ref, expected) in [
        ("regex:zqvx", "depth:>=0 regex:zqvx", 2_496u64),
        ("zqvx_12", "depth:>=0 zqvx_12", 100),
        ("alpha_0", "depth:>=0 alpha_0", 10),
    ] {
        let r_fast = execute_mmap_search(&idx, &ParsedQuery::parse(q_fast), &opts);
        let r_ref = execute_mmap_search(&idx, &ParsedQuery::parse(q_ref), &opts);
        assert_eq!(r_fast.total_matches, expected, "query `{q_fast}`");
        assert_eq!(
            r_fast.total_matches, r_ref.total_matches,
            "query `{q_fast}`"
        );
        let p_fast: Vec<_> = r_fast.hits.into_iter().map(|h| h.path).collect();
        let p_ref: Vec<_> = r_ref.hits.into_iter().map(|h| h.path).collect();
        assert_eq!(p_fast, p_ref, "paths parity for `{q_fast}`");
    }

    // Verify clean InvalidData rejection on magic mismatch (`ZFNIDX03`) and version mismatch (`3`).
    let orig = fs::read(&idx_path).unwrap();
    let mut bad_magic = orig.clone();
    bad_magic[..8].copy_from_slice(b"ZFNIDX03");
    let bad_magic_path = d.join("bad_magic.zfn");
    fs::write(&bad_magic_path, &bad_magic).unwrap();
    let err_m = MmapIndex::open(&bad_magic_path)
        .err()
        .expect("ZFNIDX03 magic must be rejected");
    assert_eq!(err_m.kind(), io::ErrorKind::InvalidData);

    let mut bad_ver = orig;
    bad_ver[8..12].copy_from_slice(&3u32.to_le_bytes());
    let bad_ver_path = d.join("bad_ver.zfn");
    fs::write(&bad_ver_path, &bad_ver).unwrap();
    let err_v = MmapIndex::open(&bad_ver_path)
        .err()
        .expect("v3 header version must be rejected");
    assert_eq!(err_v.kind(), io::ErrorKind::InvalidData);

    let _ = fs::remove_dir_all(&d);
}

#[test]
fn par_intern_lazy_4mib_slabs_never_straddle_boundary_and_scale_with_unique_names() {
    assert_eq!(SLAB_SIZE, 1 << 22);
    let intern = ParIntern::new(100_000);
    assert_eq!(intern.allocated_slab_count(), 0);

    // 1) Intern 200,000 repeated copies of 8 names (> 40 MiB of repeated bytes): must allocate ONLY 1 slab!
    (0..200_000usize).into_par_iter().for_each_init(
        || (0usize, 0usize),
        |blk, i| {
            let name = format!(
                "repeated_package_json_node_modules_filename_variant_{:02}.json",
                i & 7
            );
            intern.intern(name.as_bytes(), blk).unwrap();
        },
    );
    assert_eq!(
        intern.allocated_slab_count(),
        1,
        "repeated names must reuse existing slots without allocating extra 4 MiB slabs"
    );

    // 2) Intern enough 251-byte prime-length unique names (> 5 MiB) across multiple threads to cross the
    //    4 MiB slab boundary and prove ZERO spans straddle `(off >> 22) != ((off + len - 1) >> 22)`!
    let unique_total = 22_000usize;
    let ids: Vec<u32> = (0..unique_total)
        .into_par_iter()
        .map_init(
            || (0usize, 0usize),
            |blk, i| {
                let mut s = format!("u_{i:06}_");
                while s.len() < 251 {
                    s.push(b"abcdef0123456789"[i.wrapping_add(s.len()) & 15] as char);
                }
                intern.intern(s.as_bytes(), blk).unwrap()
            },
        )
        .collect();
    assert!(
        intern.allocated_slab_count() >= 2,
        "expected > 4 MiB of unique names to allocate a second 4 MiB slab"
    );

    let (spans, count) = intern.collect_spans();
    assert_eq!(count as usize, 1 + 8 + unique_total);
    for (nid, &(off, len)) in spans.iter().enumerate() {
        if nid == 0 {
            assert_eq!((off, len), (0, 0));
            continue;
        }
        assert!(len > 0);
        let start_slab = (off as usize) >> 22;
        let end_slab = ((off as usize) + (len as usize) - 1) >> 22;
        assert_eq!(
            start_slab, end_slab,
            "name_id {nid} straddled 4 MiB slab boundary: off={off}, len={len}"
        );
    }
    for (i, &nid) in ids.iter().enumerate() {
        let (off, len) = spans[nid as usize];
        let got = intern.span_bytes(off, len);
        assert_eq!(got.len(), 251);
        assert!(got.starts_with(format!("u_{i:06}_").as_bytes()));
    }
}

#[test]
fn iterative_linearize_and_drop_handle_10000_deep_tree_on_512k_stack() {
    let d = scratch_dir("deep_10k");
    let idx_path = d.join("deep.zfn");
    let idx_path_bg = idx_path.clone();

    // Build and index a 10,000-deep directory tree inside a 512 KiB stack thread:
    // recursive `linearize_dirs` or recursive `RawDirNode` drop would immediately segfault here!
    let handle = std::thread::Builder::new()
        .name("zf-small-stack".into())
        .stack_size(512 * 1024)
        .spawn(move || {
            let mut cur = RawDirNode {
                name: b"leaf".to_vec(),
                mtime_sec: 1_700_000_000,
                names: b"bottom.rs".to_vec(),
                files: vec![RawEntry {
                    size: 42,
                    mtime_u32: 1_700_000_000,
                    name_off: 0,
                    name_len: 9,
                    is_symlink: false,
                }],
                subdirs: Vec::new(),
            };
            for depth in (0..10_000usize).rev() {
                let name = if depth == 0 {
                    b"/deep_root".to_vec()
                } else {
                    format!("d{depth}").into_bytes()
                };
                cur = RawDirNode {
                    name,
                    mtime_sec: 1_700_000_000,
                    names: Vec::new(),
                    files: Vec::new(),
                    subdirs: vec![cur],
                };
            }
            let sr = ScannedRoot {
                meta: RootMeta {
                    path: "/deep_root".into(),
                    fstype: "ext4".into(),
                    dev_id: 7,
                    entry_id: 0,
                    btrfs_subvol_id: 0,
                    btrfs_transid: 0,
                    scan_backend: "synthetic".into(),
                    skipped_paths: Vec::new(),
                    scanned_unix_sec: 1_700_000_000,
                },
                tree: cur,
                started_unix_sec: 1_700_000_000,
            };
            let built = build_and_write_index(vec![sr], &idx_path_bg).unwrap();
            assert_eq!(built.entry_count(), 10_002);
            assert_eq!(built.header().dir_count, 10_001);
        })
        .unwrap();
    handle.join().unwrap();

    let idx = MmapIndex::open(&idx_path).unwrap();
    let r = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("bottom.rs"),
        &SearchOptions::default(),
    );
    assert_eq!(r.total_matches, 1);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn live_cow_outside_read_lock_prestatted_journal_and_abort_lock_order() {
    let d = scratch_dir("live_cow_prestatted");
    let root = d.join("root");
    fs::create_dir_all(root.join("relisted_dir")).unwrap();
    fs::write(root.join("seed.txt"), b"seed").unwrap();

    let idx_path = d.join("idx.zfn");
    build_index_with_logging(std::slice::from_ref(&root), Some(&idx_path), false).unwrap();
    let canon = crate::paths::canonicalize(&root).unwrap();
    let live = Arc::new(LiveIndex::new(MmapIndex::open(&idx_path).unwrap()));

    // Hold a reader snapshot (`Arc::strong_count(&st.delta) > 1`) while concurrent writers mutate
    // and abort rebuilds with `note_listed` entries populated.
    let held_snap = live.snapshot_state();
    live.begin_rebuild();
    live.note_listed(&canon.join("relisted_dir"));

    // Verify `apply_event_batch_hinted` carries `Some(PreStattedMeta)` into `rebuild_journal`
    // so final tail replay under `rebuild_journal.lock()` needs zero `lstat` syscalls!
    let live_file = canon.join("prestatted_in_journal.rs");
    fs::write(&live_file, vec![b'x'; 777]).unwrap();
    live.apply_event_batch_hinted(None, &[(live_file.clone(), true, None)]);
    assert_eq!(held_snap.1.alive_count, 0);
    {
        let j = live.rebuild_journal.lock().unwrap();
        let entries = j.as_ref().expect("rebuild journal active");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].2.expect("PreStattedMeta carried").size, 777);
    }

    let new_base = MmapIndex::open(&idx_path).unwrap();
    live.finish_rebuild(new_base);
    drop(held_snap);

    let hits = execute_live_search(
        &live,
        &ParsedQuery::parse("prestatted_in_journal.rs"),
        &SearchOptions::default(),
    );
    assert_eq!(hits.hits.len(), 1);
    assert_eq!(hits.hits[0].size, 777);

    // Exercise `abort_rebuild()` with both dead slots and `relisted` populated while a snapshot is held.
    fs::remove_file(&live_file).unwrap();
    live.remove_path(&live_file);
    let held2 = live.snapshot_state();
    live.begin_rebuild();
    live.note_listed(&canon.join("relisted_dir"));
    live.abort_rebuild();
    drop(held2);
    assert_eq!(live.snapshot_state().1.added.len(), 0);

    let _ = fs::remove_dir_all(&d);
}

#[test]
fn regex_required_literals_case_sensitivity_posix_glob_classes_and_transient_mounts() {
    use crate::query::{extract_regex_required_literals_min, glob_match_fnmatch};
    use crate::scanner::is_transient_mount_path;
    use crate::search::{Encoding, Listing};

    // Case-sensitive `[fF]oo` must NOT collapse `[fF]` to `'f'`, while `[F]oo` keeps `'F'`.
    assert_eq!(
        extract_regex_required_literals_min("[fF]oo", true, 2),
        vec!["oo"]
    );
    assert_eq!(
        extract_regex_required_literals_min("[F]oo", true, 2),
        vec!["Foo"]
    );
    assert_eq!(
        extract_regex_required_literals_min("[fF]oo", false, 2),
        vec!["foo"]
    );

    // POSIX character classes inside `glob_match_fnmatch` (`[:digit:]`, `[:alpha:]`, `[:upper:]`).
    assert!(glob_match_fnmatch(b"[[:digit:]]*.rs", b"7_mod.rs", true));
    assert!(!glob_match_fnmatch(b"[[:digit:]]*.rs", b"a_mod.rs", true));
    assert!(glob_match_fnmatch(b"[![:digit:]]*.rs", b"a_mod.rs", true));
    assert!(!glob_match_fnmatch(b"[[:upper:]]*", b"abc", true));
    assert!(glob_match_fnmatch(b"[[:upper:]]*", b"abc", false));
    assert!(glob_match_fnmatch(b"[[:xdigit:]][[:punct:]]", b"f-", true));

    // `split_glob_literals` / `GlobMatcher` must NOT treat `:]` inside `[:class:]` as closing `]`.
    let q_cls = ParsedQuery::parse("glob:[[:alpha:][:digit:]]*");
    assert_eq!(q_cls.branches.len(), 1);
    let q_grp = ParsedQuery::parse("<case: content:Foo>");
    assert_eq!(q_grp.content_pattern.as_deref(), Some("Foo"));
    assert!(q_grp.modes.match_case);
    let q_dupe = ParsedQuery::parse("<case: dupe:>");
    assert!(q_dupe.modes.match_case);

    // Transient loop/scratch mounts vs legitimate external drives.
    assert!(is_transient_mount_path(
        "/home/user/.cache/scratch/fastdup/drives/wd_black"
    ));
    assert!(is_transient_mount_path("/var/tmp/loop_mnt"));
    assert!(!is_transient_mount_path("/run/media/user/WD_BLACK"));

    // Owned-index streaming `Listing::of_owned_index` yields identical paths lazily.
    let d = scratch_dir("owned_index_listing");
    let root = d.join("root");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("alpha.rs"), b"a").unwrap();
    fs::write(root.join("beta.rs"), b"b").unwrap();
    let idx_path = d.join("idx.zfn");
    build_index_with_logging(std::slice::from_ref(&root), Some(&idx_path), false).unwrap();
    let arc_idx = Arc::new(MmapIndex::open(&idx_path).unwrap());
    let mut listing = Listing::of_owned_index(
        Arc::clone(&arc_idx),
        ParsedQuery::parse("ext:rs"),
        &SearchOptions::default(),
        Encoding::Paths { dir_slash: false },
    );
    let mut bytes = Vec::new();
    for chunk in listing.by_ref() {
        bytes.extend_from_slice(&chunk);
    }
    assert_eq!(listing.total_matches, 2);
    assert!(bytes.windows(8).any(|w| w == b"alpha.rs"));
    assert!(bytes.windows(7).any(|w| w == b"beta.rs"));

    // Root path > 255 bytes must reconstruct full untruncated paths cleanly.
    let long_root = d
        .join("a".repeat(120))
        .join("b".repeat(120))
        .join("c".repeat(60));
    fs::create_dir_all(&long_root).unwrap();
    assert!(long_root.as_os_str().len() > 260);
    fs::write(long_root.join("deep_leaf.rs"), b"fn ok() {}\n").unwrap();
    let long_idx_path = d.join("long.zfn");
    build_index_with_logging(
        std::slice::from_ref(&long_root),
        Some(&long_idx_path),
        false,
    )
    .unwrap();
    let long_idx = MmapIndex::open(&long_idx_path).unwrap();
    let mut rec_path = String::new();
    long_idx.reconstruct_path(1, &mut rec_path);
    assert!(
        rec_path.ends_with("/deep_leaf.rs") && Path::new(&rec_path).is_file(),
        "reconstructed path truncated or missing: {rec_path}"
    );
    let _ = fs::remove_dir_all(&d);
}
