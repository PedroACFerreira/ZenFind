//! Core search engine unit & integration tests.

use super::listing::STREAM_CHUNK;
use super::rank::cand_live_idx;
use super::*;
use crate::format::RootMeta;
use crate::index::build_and_write_index;
use crate::scanner::{RawDirNode, RawEntry, ScannedRoot};
use std::path::{Path, PathBuf};

/// All that take an order from the entries alone; path order is [2].
pub(super) const ALL_SORTS: [SortBy; 8] = [
    SortBy::NameAsc,
    SortBy::NameDesc,
    SortBy::PathAsc,
    SortBy::SizeDesc,
    SortBy::ModifiedAsc,
    SortBy::PathDesc,
    SortBy::SizeAsc,
    SortBy::ModifiedDesc,
];

pub(super) fn listing(live: &LiveIndex, q: &ParsedQuery, sort: SortBy) -> Vec<SearchHit> {
    let opts = SearchOptions {
        sort,
        limit: 200_000,
        include_hidden: true,
        ..Default::default()
    };
    execute_live_search(live, q, &opts).hits
}

pub(super) fn mk_dir(
    name: &str,
    mtime: i64,
    files_in: &[(&str, u64, i64)],
    subdirs: Vec<RawDirNode>,
) -> RawDirNode {
    let mut names = Vec::new();
    let mut files = Vec::with_capacity(files_in.len());
    for &(fname, size, fmtime) in files_in {
        let off = names.len() as u32;
        names.extend_from_slice(fname.as_bytes());
        files.push(RawEntry {
            size,
            mtime_u32: fmtime.clamp(0, u32::MAX as i64) as u32,
            name_off: off,
            name_len: fname.len() as u16,
            is_symlink: false,
        });
    }
    RawDirNode {
        name: name.as_bytes().to_vec(),
        mtime_sec: mtime,
        names,
        files,
        subdirs,
    }
}

pub(super) fn build_root_live(
    tag: &str,
    root_path: &str,
    tree: RawDirNode,
) -> (LiveIndex, PathBuf) {
    let dir = crate::test_scratch_dir("zenfind-test", tag);
    let idx_path = dir.join("test.zfn");
    let scanned = vec![ScannedRoot {
        meta: RootMeta {
            path: root_path.into(),
            fstype: "btrfs".into(),
            dev_id: 1,
            entry_id: 0,
            btrfs_subvol_id: 0,
            btrfs_transid: 0,
            scan_backend: "test".into(),
            skipped_paths: Vec::new(),
            scanned_unix_sec: 0,
        },
        tree,
        started_unix_sec: 0,
    }];
    let mmap = build_and_write_index(scanned, &idx_path).expect("build test index");
    (LiveIndex::new(mmap), dir)
}

/// 40 folders of 1,200 files with tied, zero, 4 GiB and larger sizes, plus pending live changes.
pub(super) fn many_files_live_index(tag: &str) -> (LiveIndex, PathBuf) {
    let mut seed = 7u64;
    let mut next = || crate::simd::test_util::next_u32(&mut seed);
    let mut subdirs = Vec::new();
    for d in 0..40i64 {
        let names: Vec<String> = (0..1_200)
            .map(|f| format!("{}f{d}_{f}.{}", ["", "."][f / 1_150], ["rs", "txt"][f % 2]))
            .collect();
        let files: Vec<(&str, u64, i64)> = names
            .iter()
            .map(|n| {
                let size = match next() % 400 {
                    0 => u32::MAX as u64 - 1 + (next() % 3) as u64,
                    1 => 5_000_000_000 + (next() % 4) as u64,
                    2..60 => 0,
                    _ => (next() % 700) as u64 * (d as u64 + 1),
                };
                let mtime = 1_600_000_000 + d * 10_000_000 + (next() % 500) as i64;
                (n.as_str(), size, mtime)
            })
            .collect();
        let name = ["", ".", "node_modules_"][d as usize % 3].to_string() + &format!("d{d:02}");
        subdirs.push(mk_dir(&name, 1_600_000_000 + d, &files, vec![]));
    }
    subdirs.push(mk_dir(
        "target",
        1,
        &[("built.rs", 6_000_000_000, 9)],
        vec![],
    ));
    let (live, dir) = build_root_live(tag, "/many", mk_dir("/many", 5, &[], subdirs));
    let base = live.snapshot_base();
    let largest = execute_mmap_paths_raw(
        &base,
        &ParsedQuery::parse("file:"),
        &SearchOptions {
            sort: SortBy::SizeDesc,
            limit: 60,
            ..Default::default()
        },
    );
    // Remove some of the best entries, so that a block's header promises more than is left in it.
    for p in largest.iter().step_by(3) {
        live.remove_path(Path::new(p));
    }
    live.remove_path(Path::new("/many/d00"));
    let added: Vec<(PathBuf, crate::index::PreStattedMeta)> = (0..300u64)
        .map(|i| {
            let meta = crate::index::PreStattedMeta {
                is_dir: false,
                is_symlink: false,
                size: if i % 40 == 0 { 5_000_000_001 } else { i * 37 },
                mtime_sec: 1_990_000_000 + i as i64 % 7,
            };
            (PathBuf::from(format!("/many/.d01/new{i}.rs")), meta)
        })
        .collect();
    live.apply_prestatted_upserts(&added);
    (live, dir)
}

#[test]
fn pruned_top_k_equals_the_full_listing() {
    let (live, dir) = many_files_live_index("topk");
    let bare = LiveIndex::new(MmapIndex::open(&dir.join("test.zfn")).unwrap());
    for live in [&live, &bare] {
        for q in [
            "",
            "file:",
            "folder:",
            "size:>3kb",
            "size:<2kb dm:>2020-12-01",
            "size:<1",
            "size:>=4gb",
            "in:/many/.d01",
            "ext:rs",
            "!f3",
            "!folder:d0",
        ] {
            let query = ParsedQuery::parse(q);
            for sort in [
                SortBy::SizeDesc,
                SortBy::SizeAsc,
                SortBy::ModifiedDesc,
                SortBy::ModifiedAsc,
            ] {
                for (include_hidden, skip_ignored) in [(true, false), (false, true)] {
                    let list = |limit, offset| {
                        let opts = SearchOptions {
                            sort,
                            limit,
                            offset,
                            include_hidden,
                            skip_ignored,
                        };
                        let r = execute_live_search(live, &query, &opts);
                        let paths: Vec<String> = r.hits.into_iter().map(|h| h.path).collect();
                        (r.total_matches, paths)
                    };
                    // An unbounded listing takes no cutoff.
                    let (total, all) = list(usize::MAX / 2, 0);
                    assert_eq!(total as usize, all.len());
                    // The smallest size is 0 and thousands share it, so there the lowest ids win.
                    for (limit, offset) in [(1, 0), (50, 0), (90, 130), (2_500, 0)] {
                        let want: Vec<_> = all.iter().skip(offset).take(limit).cloned().collect();
                        assert_eq!(
                            list(limit, offset),
                            (total, want),
                            "{q:?} {sort:?} {limit}+{offset} hidden={include_hidden}"
                        );
                    }
                }
            }
        }
    }
    drop((live, bare));
    std::fs::remove_dir_all(dir).unwrap();
}

/// Everything a listing sends, after checking how it is cut.
fn list_in_pieces(
    base: &MmapIndex,
    delta: &DeltaOverlay,
    query: &ParsedQuery,
    opts: &SearchOptions,
    encoding: Encoding,
    count: usize,
) -> Vec<u8> {
    let mut listing = Listing::new(base, delta, query, opts, encoding);
    assert_eq!(listing.count, count);
    let mut got = Vec::new();
    for part in &mut listing {
        let mut rest = &part[..];
        while !rest.is_empty() {
            let (piece, tail) = rest.split_at(encoding.piece_len(rest));
            assert!(!piece.is_empty() && piece.len() <= STREAM_CHUNK);
            got.extend_from_slice(piece);
            rest = tail;
        }
    }
    assert!(listing.is_finished());
    got
}

#[test]
fn every_way_to_list_gives_the_same_entries_in_every_order() {
    let (live, dir) = many_files_live_index("list");
    let (base, delta) = live.snapshot_state();
    let own_path = |id: u32| {
        let mut path = Vec::new();
        base.reconstruct_path_bytes(id, &mut path);
        path
    };
    for sort in ALL_SORTS.into_iter().chain([SortBy::Relevance]) {
        for q in ["", "f1"] {
            let query = ParsedQuery::parse(q);
            let opts = SearchOptions {
                sort,
                limit: 30_000,
                offset: 7,
                ..Default::default()
            };
            // The order, with every path built on its own.
            let sel = select_candidates(&base, &delta, &query, &opts);
            let want: Vec<u8> = sel.cands[7..sel.take_end]
                .iter()
                .flat_map(|&c| {
                    let mut path = match cand_is_live(c) {
                        true => delta.added[cand_live_idx(c)].full_path.as_bytes().to_vec(),
                        false => own_path(c),
                    };
                    path.push(0);
                    path
                })
                .collect();
            let raw = execute_paths_raw_with_delta(&base, &delta, &query, &opts);
            assert!(raw.data == want, "{q:?} {sort:?}");
            let hits = execute_live_search(&live, &query, &opts).hits;
            let encoding = Encoding::Hits;
            let sent = list_in_pieces(&base, &delta, &query, &opts, encoding, hits.len());
            let mut got = read_hits(&sent);
            for h in &hits {
                assert_eq!(got.next().unwrap().unwrap(), HitRef::from(h), "{sort:?}");
            }
            assert!(got.next().is_none());
            let paths = hits.iter().map(|h| h.path.as_bytes());
            assert!(paths.eq(raw.iter_bytes()));
        }
    }
    drop((live, base));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_hit_survives_encoding_and_damage_is_noticed() {
    let plain = HitRef {
        path: "/a/b c",
        parent: "/a",
        name: "b c",
        size: u64::MAX,
        mtime_sec: -5,
        is_dir: false,
        is_symlink: true,
        match_start: Some(1),
        match_end: Some(3),
    };
    let root = HitRef {
        path: "/",
        parent: "/",
        name: "/",
        size: 0,
        is_dir: true,
        is_symlink: false,
        match_start: None,
        match_end: None,
        ..plain
    };
    let mut buf = Vec::new();
    push_hit(&mut buf, &plain);
    let first = buf.len();
    push_hit(&mut buf, &root);
    let got: Vec<HitRef> = read_hits(&buf).map(Result::unwrap).collect();
    assert_eq!(got, [plain, root]);
    // Cut short anywhere, or with a length or byte that cannot be right.
    for end in (1..buf.len()).filter(|&end| end != first) {
        let whole = usize::from(end > first);
        let got: Vec<_> = read_hits(&buf[..end]).collect();
        assert_eq!(got.len(), whole + 1);
        assert!(got[whole].is_err(), "{end}");
    }
    for (at, bad) in [(24, 7), (28, 7), (35, 0xff), (first - 1, 0xff)] {
        let mut buf = buf.clone();
        buf[at] = bad;
        assert!(read_hits(&buf).any(|h| h.is_err()), "{at}");
    }
}

#[test]
fn streamed_and_raw_paths_equal_one_by_one_paths() {
    let (live, dir) = many_files_live_index("stream");
    let (base, delta) = live.snapshot_state();
    for (q, limit) in [
        ("", usize::MAX / 2),
        ("", 8_192),
        ("folder:", 100),
        ("none", 5),
    ] {
        let query = ParsedQuery::parse(q);
        let opts = SearchOptions {
            sort: SortBy::PathAsc,
            limit,
            ..Default::default()
        };
        let hits = execute_live_search(&live, &query, &opts).hits;
        for slash in [false, true] {
            let want: Vec<u8> = hits
                .iter()
                .flat_map(|h| {
                    let end = if slash && h.is_dir { "/\0" } else { "\0" };
                    [h.path.as_str(), end].concat().into_bytes()
                })
                .collect();
            let encoding = Encoding::Paths { dir_slash: slash };
            let got = list_in_pieces(&base, &delta, &query, &opts, encoding, hits.len());
            assert!(got == want, "{q:?} {limit} slash={slash}");
            if !slash {
                let raw = execute_paths_raw_with_delta(&base, &delta, &query, &opts);
                assert!(raw.data == want && raw.count == hits.len());
            }
        }
    }
    drop((live, base));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn path_filters_see_folders_over_256_levels_up() {
    let t = 1_700_000_000;
    // Enough files down there for parallel tasks to start below the 256th level.
    let filler: Vec<String> = (0..70_000).map(|i| format!("f{i}.txt")).collect();
    let mut files: Vec<(&str, u64, i64)> = filler.iter().map(|n| (n.as_str(), 1, t)).collect();
    files.push(("deep.rs", 1, t));
    let mut tree = mk_dir("leaf", t, &files, vec![]);
    for _ in 0..320 {
        tree = mk_dir("d", t, &[], vec![tree]);
    }
    let top = mk_dir("top", t, &[("near.rs", 1, t)], vec![tree]);
    let other = mk_dir("other", t, &[("away.rs", 1, t)], vec![]);
    let (live, dir) = build_root_live("deep", "/r", mk_dir("/r", t, &[], vec![top, other]));
    let names = |q: &str| {
        let r = execute_live_search(&live, &ParsedQuery::parse(q), &Default::default());
        let mut names: Vec<String> = r.hits.into_iter().map(|h| h.name).collect();
        names.sort();
        assert_eq!(r.total_matches as usize, names.len());
        names
    };
    let total = |q: &str| {
        let opts = SearchOptions::default();
        execute_live_search(&live, &ParsedQuery::parse(q), &opts).total_matches
    };
    assert_eq!(total("file: path:top"), 70_002);
    assert_eq!(names("file: !path:top"), ["away.rs"]);
    assert_eq!(total("ext:txt path:top"), 70_000);
    assert_eq!(total("ext:txt !path:top"), 0);
    assert_eq!(names("ext:rs path:top"), ["deep.rs", "near.rs"]);
    assert_eq!(names("ext:rs !path:top"), ["away.rs"]);
    drop(live);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn negated_folder_term_excludes_only_matching_folders() {
    let t = 1_700_000_000;
    let tree = mk_dir(
        "/k",
        t,
        &[("bar.txt", 1, t), ("foo.txt", 1, t)],
        vec![
            mk_dir("bar.d", t, &[("in.txt", 1, t)], vec![]),
            mk_dir("foo.d", t, &[], vec![]),
        ],
    );
    let (live, dir) = build_root_live("negdir", "/k", tree);
    let names = |q: &str| {
        let r = execute_live_search(&live, &ParsedQuery::parse(q), &Default::default());
        let mut names: Vec<String> = r.hits.into_iter().map(|h| h.name).collect();
        names.sort();
        names
    };
    for round in 0..2 {
        let files = ["bar.txt", "foo.txt", "in.txt"];
        assert_eq!(names("in:/k file: !dir:bar"), files, "{round}");
        assert_eq!(names("in:/k !folder:bar file:"), files);
        assert_eq!(names("in:/k folder: !dir:bar"), ["foo.d"]);
        assert_eq!(names("in:/k !dir:bar folder:"), ["foo.d"]);
        assert_eq!(
            names("in:/k !dir:bar"),
            ["bar.txt", "foo.d", "foo.txt", "in.txt"]
        );
        assert_eq!(names("in:/k !dir:*.d"), files);
        assert_eq!(
            names("in:/k !file:bar"),
            ["bar.d", "foo.d", "foo.txt", "in.txt"]
        );
        assert_eq!(names("in:/k !folder:"), files);
        // The same rows again, now from the live overlay.
        let row = |p: &str, is_dir| {
            let meta = crate::index::PreStattedMeta {
                is_dir,
                is_symlink: false,
                size: 2,
                mtime_sec: t + 1,
            };
            (PathBuf::from(p), meta)
        };
        live.apply_prestatted_upserts(&[
            row("/k/bar.txt", false),
            row("/k/bar.d", true),
            row("/k/foo.d", true),
        ]);
    }
    drop(live);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn corrupt_entry_ids_never_panic() {
    let (_, dir) = sample_live_index("corrupt");
    let good = std::fs::read(dir.join("test.zfn")).unwrap();
    let header = *MmapIndex::open(&dir.join("test.zfn")).unwrap().header();
    let mut opened = 0;
    for (sec, step) in [(header.entries_sec, 8), (header.dirs_sec, 4)] {
        for at in (sec.offset..sec.offset + sec.len).step_by(step) {
            for bad in [u32::MAX, u32::MAX - 1, 1 << 20, 100, 0] {
                let mut bytes = good.clone();
                bytes[at as usize..at as usize + 4].copy_from_slice(&bad.to_le_bytes());
                let path = dir.join("bad.zfn");
                std::fs::write(&path, bytes).unwrap();
                let Ok(base) = MmapIndex::open(&path) else {
                    continue;
                };
                opened += 1;
                for q in [
                    "",
                    "r",
                    "main",
                    "!main",
                    "folder:",
                    "folder: s",
                    "dupe:",
                    "sizedupe:",
                    "child:rs",
                    "path:src",
                    "!path:src",
                    "ext:rs",
                    "empty:",
                    "in:/proj/src",
                ] {
                    for sort in [SortBy::Relevance, SortBy::SizeDesc, SortBy::NameAsc] {
                        for (include_hidden, skip_ignored) in [(true, false), (false, true)] {
                            let opts = SearchOptions {
                                sort,
                                include_hidden,
                                skip_ignored,
                                ..Default::default()
                            };
                            execute_mmap_search(&base, &ParsedQuery::parse(q), &opts);
                        }
                    }
                }
            }
        }
    }
    assert!(opened > 0, "every corruption was refused on open");
    std::fs::remove_dir_all(dir).unwrap();
}

pub(super) fn sample_live_index(tag: &str) -> (LiveIndex, PathBuf) {
    let t = 1_700_000_000;
    let tree = mk_dir(
        "/proj",
        t,
        &[("README.md", 1200, t + 100)],
        vec![
            mk_dir(
                "src",
                t,
                &[("main.rs", 5000, t + 500), ("lib.rs", 3000, t + 400)],
                vec![],
            ),
            mk_dir("target", t, &[("generated.rs", 99_000, t + 900)], vec![]),
            mk_dir(".hidden_dir", t, &[("secret.rs", 2500, t + 200)], vec![]),
        ],
    );
    build_root_live(tag, "/proj", tree)
}

pub(super) fn q_paths(live: &LiveIndex, q: &str) -> Vec<String> {
    execute_live_paths(live, &ParsedQuery::parse(q), &SearchOptions::default()).paths
}

pub(super) fn q_paths_sort(live: &LiveIndex, q: &str, sort: SortBy) -> PathsResponse {
    execute_live_paths(
        live,
        &ParsedQuery::parse(q),
        &SearchOptions {
            sort,
            limit: 100,
            ..Default::default()
        },
    )
}

pub(super) fn q_sorted(live: &LiveIndex, q: &str) -> Vec<String> {
    let mut v = q_paths(live, q);
    v.sort();
    v
}

#[test]
fn case_sensitive_dupe_is_not_affected_by_an_earlier_case_insensitive_one() {
    let case = crate::query::QueryModes {
        match_case: true,
        ..Default::default()
    };
    for order in [["alpha.rs", "ALPHA.RS"], ["ALPHA.RS", "alpha.rs"]] {
        let root = crate::test_scratch_dir("zenfind-test", "dupe_case_root");
        let r = root.to_string_lossy().into_owned();
        let tree = mk_dir(&r, 1, &[("alpha.rs", 1, 1), ("zzz.txt", 1, 1)], vec![]);
        let (live, dir) = build_root_live("dupe_case", &r, tree);
        std::fs::create_dir(root.join("n")).unwrap();
        live.upsert_path(&root.join("n"));
        for n in order {
            std::fs::write(root.join("n").join(n), "x").unwrap();
            live.upsert_path(&root.join("n").join(n));
        }
        assert_eq!(q_paths(&live, "dupe:").len(), 3, "{order:?}");
        let pq = ParsedQuery::parse_with_modes("dupe:", case);
        let mut got = execute_live_paths(&live, &pq, &SearchOptions::default()).paths;
        got.sort();
        assert_eq!(got, [format!("{r}/alpha.rs"), format!("{r}/n/alpha.rs")]);
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(root);
    }
}

#[test]
fn live_folder_replaced_by_a_file_drops_its_children() {
    let root = crate::test_scratch_dir("zenfind-test", "live_dir_file_root");
    let r = root.to_string_lossy().into_owned();
    let (live, dir) = build_root_live("live_dir_file", &r, mk_dir(&r, 1, &[], vec![]));
    let d = root.join("newdir");
    std::fs::create_dir(&d).unwrap();
    std::fs::write(d.join("child_live.rs"), "x").unwrap();
    live.upsert_path(&d);
    live.upsert_path(&d.join("child_live.rs"));
    assert_eq!(q_paths(&live, "child_live").len(), 1);
    std::fs::remove_dir_all(&d).unwrap();
    std::fs::write(&d, "now a file").unwrap();
    live.upsert_path(&d);
    assert!(q_paths(&live, "child_live").is_empty());
    assert_eq!(q_paths(&live, "file: newdir").len(), 1);
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn regex_still_finds_unicode_spellings_of_s_and_k() {
    let tree = mk_dir(
        "/proj",
        1,
        &[
            ("TASK_two.txt", 1, 1),
            ("ta\u{17F}\u{212A}_one.txt", 1, 1),
            ("ze\u{17F}k.log", 1, 1),
            ("other.txt", 1, 1),
        ],
        vec![mk_dir("ma\u{17F}k", 1, &[("f.txt", 1, 1)], vec![])],
    );
    let (live, dir) = build_root_live("regex_sk", "/proj", tree);
    let base = live.snapshot_base();
    assert_eq!(base.unicode_sk_name_ids().len(), 3);
    assert_eq!(q_paths(&live, "regex:^task_").len(), 2);
    assert_eq!(q_paths(&live, "regex:^task_two"), ["/proj/TASK_two.txt"]);
    assert_eq!(
        q_paths(&live, "regex:^zesk\\.log$"),
        ["/proj/ze\u{17F}k.log"]
    );
    assert_eq!(
        q_paths(&live, "pathregex:/mask/f"),
        ["/proj/ma\u{17F}k/f.txt"]
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn separately_mounted_root_is_a_child_of_its_parent_folder() {
    let dir = crate::test_scratch_dir("zenfind-test", "nested_root_child");
    let scanned = vec![
        scanned_root(
            "/",
            mk_dir("/", 1, &[], vec![mk_dir("etc", 1, &[], vec![])]),
        ),
        scanned_root(
            "/home",
            mk_dir("/home", 1, &[], vec![mk_dir("alice", 1, &[], vec![])]),
        ),
    ];
    let live = LiveIndex::new(build_and_write_index(scanned, &dir.join("n.zfn")).unwrap());
    assert_eq!(q_paths(&live, "childcount:2"), ["/"]);
    assert_eq!(q_paths(&live, "child:home"), ["/"]);
    assert_eq!(q_paths(&live, "child:alice"), ["/home"]);
    assert_eq!(
        q_sorted(&live, "!child:home folder:"),
        ["/etc", "/home", "/home/alice"]
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn empty_filter_joins_its_file_and_folder_halves() {
    let tree = mk_dir(
        "/proj",
        1,
        &[("b_zero", 0, 5), ("full", 9, 6)],
        vec![
            mk_dir("a_empty", 7, &[], vec![]),
            mk_dir("used", 8, &[("c_zero", 0, 9)], vec![]),
        ],
    );
    let (live, dir) = build_root_live("empty_halves", "/proj", tree);
    let r = q_paths_sort(&live, "empty:", SortBy::PathAsc);
    assert_eq!(r.total_matches, 3);
    assert_eq!(
        r.paths,
        ["/proj/b_zero", "/proj/a_empty", "/proj/used/c_zero"]
    );
    assert_eq!(
        r.paths,
        q_paths_sort(&live, "empty: path:proj", SortBy::PathAsc).paths
    );
    let top = execute_live_paths(
        &live,
        &ParsedQuery::parse("empty:"),
        &SearchOptions {
            sort: SortBy::ModifiedDesc,
            limit: 2,
            ..Default::default()
        },
    );
    assert_eq!(top.total_matches, 3);
    assert_eq!(top.paths, ["/proj/used/c_zero", "/proj/a_empty"]);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn slash_paths_with_short_segments_match_across_folders_and_the_root() {
    let (live, tmp_dir) = sample_live_index("slash_short");
    for (query, want) in [
        ("path:rc/ma", 1),
        ("path:RC/Li", 1),
        ("path:oj/sr", 3),
        ("path:oj/re", 1),
        ("path:oj/src/ma", 1),
        ("path:rc/ge", 0),
        ("in:/proj/src path:rc/li", 1),
        ("in:/proj/src path:oj/sr", 2),
        ("path:/src/", 2),
        ("path:RC/", 2),
        ("path:/rc/", 0),
        ("in:/proj/src path:src/", 2),
    ] {
        let got = execute_live_paths(&live, &ParsedQuery::parse(query), &SearchOptions::default());
        assert_eq!(got.total_matches, want, "{query}");
    }
    let _ = std::fs::remove_dir_all(tmp_dir);
}

#[test]
fn scoped_filters_agree_for_scanned_and_live_files() {
    let (_, dir) = sample_live_index("scoped");
    let [one, two] = ["one", "two"].map(|r| dir.join(r));
    for sub in ["one/src", "one/target", "one/.hid", "two"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
        std::fs::write(dir.join(sub).join("scanned.rs"), "x").unwrap();
    }
    let scanned = crate::scanner::scan_roots(&[one.clone(), two.clone()], &[], None).unwrap();
    let live = LiveIndex::new(build_and_write_index(scanned, &dir.join("s.zfn")).unwrap());
    let one = crate::paths::index_string(&one);
    let top = dir.ancestors().last().unwrap().display().to_string();
    let cases = [
        (format!("ext:rs parent:{one}/target in:{one}/src"), false, 0),
        (format!("ext:rs parent:{one}/target in:{one}"), false, 1),
        (format!("ext:rs parent:{one}/target"), true, 1),
        (format!("ext:rs parent:{one}/.hid"), true, 1),
        (format!("ext:rs !in:{top}"), false, 0),
        (format!("ext:rs in:{one} !in:{one}/src"), false, 2),
    ];
    for round in 1..=2 {
        for (query, visible, per_round) in &cases {
            let opts = SearchOptions {
                include_hidden: !visible,
                skip_ignored: *visible,
                ..Default::default()
            };
            let got = execute_live_paths(&live, &ParsedQuery::parse(query), &opts);
            assert_eq!(
                got.total_matches,
                per_round * round,
                "{query}, round {round}"
            );
        }
        for sub in ["one/src", "one/target", "one/.hid", "two"] {
            let file = dir.join(sub).join("live.rs");
            std::fs::write(&file, "x").unwrap();
            live.upsert_path(&file);
        }
    }
    let list = |q: &ParsedQuery| -> Vec<String> {
        let hits = listing(&live, q, SortBy::PathAsc);
        hits.into_iter().map(|h| h.path).collect()
    };
    let all = list(&ParsedQuery::parse(""));
    for folder in [one.clone(), format!("{one}/src"), top.clone()] {
        let inside = list(&ParsedQuery::parse(&format!("in:{folder}")));
        let outside = list(&ParsedQuery::parse(&format!("!in:{folder}")));
        assert!(!inside.is_empty() && !inside.contains(&folder));
        assert_eq!(outside.contains(&folder), folder != top, "{folder}");
        assert!(inside.iter().all(|p| !outside.contains(p)));
        assert_eq!(inside.len() + outside.len(), all.len(), "{folder}");
    }
    let mut skipping = ParsedQuery::parse("");
    skipping.apply_watched_scopes(&[], &[format!("{one}/src")]);
    let inside = list(&ParsedQuery::parse(&format!("in:{one}/src")));
    assert_eq!(list(&skipping).len(), all.len() - inside.len() - 1);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn dfs_skip_pure_size_stats_and_live_dir_delete() {
    let (live, tmp_dir) = sample_live_index("v07");

    let q_rs = ParsedQuery::parse("in:/proj *.rs");
    let vis_opts = SearchOptions {
        sort: SortBy::PathAsc,
        limit: 50,
        offset: 0,
        include_hidden: false,
        skip_ignored: true,
    };
    let p = execute_live_paths(&live, &q_rs, &vis_opts);
    assert_eq!(p.paths, vec!["/proj/src/lib.rs", "/proj/src/main.rs"]);

    assert_eq!(
        q_paths_sort(&live, "size:>4000", SortBy::SizeDesc).paths,
        vec!["/proj/target/generated.rs", "/proj/src/main.rs"]
    );

    assert!(q_paths(&live, "regex:[unclosed").is_empty());
    assert_eq!(q_paths(&live, "in:/ README.md"), vec!["/proj/README.md"]);

    let st = compute_live_dir_stats(&live, "/proj", false, true, 10).expect("stats");
    assert_eq!(st.total_files, 3);
    assert_eq!(st.total_dirs, 1);
    assert_eq!(st.total_bytes, 1200 + 5000 + 3000);
    assert_eq!(st.top_subdirs[0].name, "src");
    assert_eq!(st.top_subdirs[0].bytes, 8000);
    assert_eq!(st.top_extensions[0].ext, "rs");
    assert_eq!(st.top_extensions[0].files, 2);

    live.remove_path(Path::new("/proj/src"));
    assert!(execute_live_paths(&live, &q_rs, &vis_opts).paths.is_empty());

    let (tree_out, dirs, files, _) =
        render_live_tree(&live, "/proj", 3, false, true, false, false, 100).expect("live tree");
    assert_eq!(dirs, 0);
    assert_eq!(files, 1);
    assert!(!tree_out.contains("src/"));
    assert!(tree_out.contains("README.md"));

    assert!(render_live_tree(&live, "/proj/src", 2, true, false, false, false, 50).is_err());
    assert!(compute_live_dir_stats(&live, "/proj/src", true, false, 10).is_err());

    let _ = std::fs::remove_dir_all(tmp_dir);
}

#[test]
fn sort_regex_slash_path_glob_and_rebuild_replay() {
    let (live, tmp_dir) = sample_live_index("r4");

    assert_eq!(q_paths(&live, "src/main.rs"), vec!["/proj/src/main.rs"]);
    assert_eq!(
        q_paths(&live, "in:/proj/src src/main.rs"),
        vec!["/proj/src/main.rs"]
    );

    assert_eq!(
        q_paths(&live, r"regex:^main\.rs$"),
        vec!["/proj/src/main.rs"]
    );
    assert_eq!(
        q_paths_sort(&live, r#"regex:"^(lib|main)\.rs$""#, SortBy::PathAsc).paths,
        vec!["/proj/src/lib.rs", "/proj/src/main.rs"]
    );

    assert_eq!(
        q_paths_sort(
            &live,
            r#"in:/proj glob:"*.rs" !glob:"*gen*" !glob:"*sec*""#,
            SortBy::PathAsc
        )
        .paths,
        vec!["/proj/src/lib.rs", "/proj/src/main.rs"]
    );

    let live_dir = tmp_dir.join("live_fs");
    let _ = std::fs::create_dir_all(&live_dir);
    for (name, body) in [("aaa_live.rs", "fn a() {}"), ("zzz_live.rs", "fn z() {}")] {
        let f = live_dir.join(name);
        std::fs::write(&f, body).unwrap();
        live.upsert_path(&f);
    }
    let r_asc = q_paths_sort(&live, "*.rs", SortBy::PathAsc);
    assert_eq!(r_asc.paths.len(), 6);
    let mut expected_asc = r_asc.paths.clone();
    expected_asc.sort_by(|a, b| {
        let outside = |p: &str| !p.starts_with("/proj");
        (outside(a).cmp(&outside(b))).then_with(|| cmp_bytes_ci(a.as_bytes(), b.as_bytes()))
    });
    assert_eq!(r_asc.paths, expected_asc);

    live.begin_rebuild();
    let f_ephemeral = live_dir.join("ephemeral.rs");
    std::fs::write(&f_ephemeral, "fn e() {}").unwrap();
    live.upsert_path(&f_ephemeral);
    std::fs::remove_file(&f_ephemeral).unwrap();
    live.remove_path(&f_ephemeral);
    let (_, tmp_dir2) = sample_live_index("r4_new");
    live.finish_rebuild(MmapIndex::open(&tmp_dir2.join("test.zfn")).unwrap());
    assert!(q_paths(&live, "ephemeral.rs").is_empty());

    let _ = std::fs::remove_dir_all(tmp_dir);
    let _ = std::fs::remove_dir_all(tmp_dir2);
}

#[test]
fn diacritic_slash_or_groups_and_relative_globs() {
    let t = 1_700_000_000;
    let mk = |name: &str, files_in: &[(&str, u64)]| {
        let fs: Vec<(&str, u64, i64)> = files_in.iter().map(|&(n, s)| (n, s, t)).collect();
        mk_dir(name, t, &fs, vec![])
    };
    let tree = mk_dir(
        "/r5",
        t,
        &[],
        vec![
            mk("café", &[("menu.txt", 100)]),
            mk("cafe", &[("menu.txt", 100)]),
            mk("sub", &[("alpha.rs", 200), ("beta.iso", 500)]),
            mk("other", &[("alpha.rs", 200), ("beta.iso", 500)]),
        ],
    );
    let (live, dir) = build_root_live("r5", "/r5", tree);

    assert_eq!(
        q_paths_sort(&live, "cafe/menu.txt", SortBy::PathAsc).paths,
        vec!["/r5/cafe/menu.txt", "/r5/café/menu.txt"]
    );

    for q in [
        "<alpha.rs OR beta.iso> in:/r5/sub",
        "<size:<300 | *.iso> in:/r5/sub",
    ] {
        assert_eq!(
            q_paths_sort(&live, q, SortBy::PathAsc).paths,
            vec!["/r5/sub/alpha.rs", "/r5/sub/beta.iso"]
        );
    }

    assert_eq!(q_paths(&live, "sub/*.rs"), vec!["/r5/sub/alpha.rs"]);

    let pq_12 = ParsedQuery::parse(
        "<a1 | a2 | a3 | a4 | a5 | a6 | a7 | a8 | a9 | a10 | a11 | a12> in:/r5/sub",
    );
    assert_eq!(pq_12.branches.len(), 12);

    assert_eq!(q_paths(&live, "indir:sub *.rs"), vec!["/r5/sub/alpha.rs"]);

    let r_mtime_files = q_paths_sort(&live, "file: dm:>=2023-01-01", SortBy::ModifiedDesc);
    assert_eq!(r_mtime_files.total_matches, 6);
    assert!(!r_mtime_files.paths.iter().any(|p| p == "/r5/sub"));

    assert!(q_paths(&live, "folder: size:>1b dm:>=2020-01-01").is_empty());

    for unsat_q in [
        "file: folder:",
        "empty: !empty:",
        "symlink: !symlink:",
        "file: child:alpha.rs",
        "file: childcount:>0",
    ] {
        assert!(
            q_paths(&live, unsat_q).is_empty(),
            "contradictory query {unsat_q:?} returned hits"
        );
    }

    assert_eq!(
        q_paths_sort(&live, "!child:alpha.rs in:/r5", SortBy::PathAsc).paths,
        vec!["/r5/cafe", "/r5/café"]
    );
    assert_eq!(
        q_paths_sort(&live, "childcount:>=2 in:/r5", SortBy::PathAsc).paths,
        vec!["/r5/other", "/r5/sub"]
    );

    assert_eq!(
        q_paths_sort(&live, "file: dm:>=@1700000000", SortBy::PathAsc)
            .paths
            .len(),
        6
    );
    assert!(q_paths(&live, "file: dm:>@1700000000").is_empty());
    assert_eq!(
        q_paths_sort(&live, "file: dm:>=2023-11-14T22:13:20", SortBy::PathAsc)
            .paths
            .len(),
        6
    );
    assert!(q_paths(&live, "file: dm:>2023-11-14T22:13:20").is_empty());

    let live_sub = crate::paths::index_path(&dir.join("live_dupes")).into_owned();
    std::fs::create_dir_all(&live_sub).unwrap();
    let f_unique = live_sub.join("unique_live_only.rs");
    let f_dup = live_sub.join("alpha.rs");
    std::fs::write(&f_unique, "fn u() {}").unwrap();
    std::fs::write(&f_dup, "fn a() {}").unwrap();
    live.upsert_path(&f_unique);
    live.upsert_path(&f_dup);
    let dupes = q_paths_sort(&live, "dupe: ext:rs", SortBy::PathAsc).paths;
    assert_eq!(dupes.len(), 3);
    assert!(
        dupes.contains(
            &crate::paths::index_path(&f_dup)
                .to_string_lossy()
                .into_owned()
        )
    );
    assert!(!dupes.contains(&f_unique.to_string_lossy().into_owned()));
    assert_eq!(
        q_paths_sort(&live, "dupe: ext:rs", SortBy::PathAsc).paths,
        dupes
    );

    assert_eq!(
        q_paths_sort(&live, "!child:alpha.rs cafe in:/r5", SortBy::PathAsc).paths,
        vec!["/r5/cafe", "/r5/café"]
    );
    assert_eq!(
        q_paths_sort(
            &live,
            "!child:alpha.rs diacritics:!path:café in:/r5",
            SortBy::PathAsc
        )
        .paths,
        vec!["/r5/cafe"]
    );

    for unsat_inline in ["folder: file:alpha.rs", "file: dir:sub"] {
        assert!(
            q_paths(&live, unsat_inline).is_empty(),
            "inline kind contradiction {unsat_inline:?} returned hits"
        );
    }

    let pq_compound = ParsedQuery::parse("dm:past1h30m");
    assert!(pq_compound.error.is_none());
    let pq_before_today = ParsedQuery::parse("dm:beforetoday");
    assert!(pq_before_today.error.is_none());

    let f_ci = live_sub.join("ALPHA.RS");
    let f_short = live_sub.join("x");
    std::fs::write(&f_ci, "fn ci() {}").unwrap();
    std::fs::write(&f_short, "s").unwrap();
    live.upsert_path(&f_ci);
    live.upsert_path(&f_short);
    let dupes_ci = q_paths_sort(&live, "dupe: ext:rs", SortBy::PathAsc).paths;
    assert_eq!(dupes_ci.len(), 4);
    assert!(
        dupes_ci.contains(
            &crate::paths::index_path(&f_ci)
                .to_string_lossy()
                .into_owned()
        )
    );
    let cs_modes = crate::query::QueryModes {
        match_case: true,
        ..Default::default()
    };
    let pq_cs = ParsedQuery::parse_with_modes("dupe: ext:rs", cs_modes);
    let res_cs = execute_live_search(
        &live,
        &pq_cs,
        &SearchOptions {
            sort: SortBy::PathAsc,
            limit: 50,
            ..Default::default()
        },
    );
    let cs_paths: Vec<String> = res_cs.hits.into_iter().map(|h| h.path).collect();
    assert_eq!(cs_paths.len(), 3);
    assert!(
        !cs_paths.contains(
            &crate::paths::index_path(&f_ci)
                .to_string_lossy()
                .into_owned()
        )
    );

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn neg_child_filters_empty_size_and_accented_regex_char_classes() {
    let dir = crate::test_scratch_dir("zenfind-r1-search", "filters");
    let root = crate::paths::index_path(&dir.join("ws")).into_owned();
    std::fs::create_dir_all(root.join("crate_ok.d/src")).unwrap();
    std::fs::write(root.join("crate_ok.d/Cargo.toml"), "[package]\nname=\"x\"").unwrap();
    std::fs::write(root.join("crate_ok.d/src/lib.rs"), "").unwrap();

    std::fs::create_dir_all(root.join("plugin_a.d")).unwrap();
    std::fs::write(root.join("plugin_a.d/init.lua"), "return {}").unwrap();

    std::fs::create_dir_all(root.join("empty_mod.d")).unwrap();
    std::fs::create_dir_all(root.join("nested/deep_mod.d")).unwrap();
    std::fs::write(root.join("nested/deep_mod.d/mod.txt"), "hi").unwrap();
    std::fs::write(root.join("notes.d"), "not a folder").unwrap();

    std::fs::write(root.join("zero_len.dat"), b"").unwrap();
    std::fs::write(root.join("tiny_42b.dat"), [b'a'; 42]).unwrap();

    std::fs::write(root.join("café_latte.log"), "1").unwrap();
    std::fs::write(root.join("Über_mensch.log"), "2").unwrap();
    std::fs::write(root.join("plain_ascii.log"), "3").unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(root.join("plugin_a.d"), root.join("sym_link.d")).unwrap();

    let zfn = dir.join("r1.zfn");
    crate::index::build_index_with_logging(std::slice::from_ref(&root), Some(&zfn), false).unwrap();
    let canon_root = std::fs::canonicalize(&root).unwrap();
    let root_depth =
        crate::paths::slash_depth(&crate::paths::index_path(&canon_root).to_string_lossy());
    let live = LiveIndex::new(MmapIndex::open(&zfn).unwrap());

    let names_for = |q: &str| -> Vec<String> {
        let pq = ParsedQuery::parse(q);
        assert!(pq.error.is_none(), "parse error on {q}: {:?}", pq.error);
        let mut v: Vec<String> = execute_live_search(
            &live,
            &pq,
            &SearchOptions {
                sort: SortBy::PathAsc,
                limit: 200,
                include_hidden: true,
                skip_ignored: false,
                ..Default::default()
            },
        )
        .hits
        .into_iter()
        .map(|h| h.name)
        .collect();
        v.sort();
        v
    };

    let dot_d = names_for("*.d !child:Cargo.toml");
    assert_eq!(dot_d, vec!["deep_mod.d", "empty_mod.d", "plugin_a.d"]);

    assert_eq!(names_for("!child:Cargo.toml plugin"), vec!["plugin_a.d"]);
    assert_eq!(
        names_for("!child:Cargo.toml empty: *.d"),
        vec!["empty_mod.d"]
    );
    let max_top_d = root_depth + 1;
    assert_eq!(
        names_for(&format!("*.d !child:Cargo.toml depth:<={max_top_d}")),
        vec!["empty_mod.d", "plugin_a.d"]
    );
    assert!(names_for("!child:Cargo.toml symlink:").is_empty());

    for filt in ["", "*.d", "plugin", "empty:"] {
        let neg = names_for(&format!("{filt} !child:Cargo.toml")).len();
        let pos = names_for(&format!("{filt} child:Cargo.toml")).len();
        let all = names_for(&format!("folder: {filt}")).len();
        assert_eq!(neg + pos, all, "complement failed for filter {filt:?}");
    }

    for unsat in [
        "file: attrib:d",
        "folder: !attrib:d",
        "regular: attrib:d",
        "regular: attrib:l",
        "symlink: !attrib:l",
    ] {
        let pq = ParsedQuery::parse(unsat);
        assert!(
            pq.branches[0].unsatisfiable,
            "{unsat} should be unsatisfiable"
        );
        assert!(names_for(unsat).is_empty());
    }

    assert_eq!(
        names_for("file: empty: size:<1kb ext:dat"),
        vec!["zero_len.dat"]
    );

    assert_eq!(
        names_for("ext:log regex:[À-ÿ]"),
        vec!["café_latte.log", "Über_mensch.log"]
    );
    let rx_modes = crate::query::QueryModes {
        regex_mode: true,
        ..Default::default()
    };
    let pq_rx = ParsedQuery::parse_with_modes("[À-ÿ].*\\.log$", rx_modes);
    let rx_hits: Vec<String> = execute_live_search(&live, &pq_rx, &SearchOptions::default())
        .hits
        .into_iter()
        .map(|h| h.name)
        .collect();
    assert_eq!(rx_hits.len(), 2);
    assert!(!rx_hits.iter().any(|n| n == "plain_ascii.log"));

    let _ = std::fs::remove_dir_all(dir);
}

pub(super) fn scanned_root(path: &str, tree: RawDirNode) -> ScannedRoot {
    ScannedRoot {
        meta: RootMeta {
            path: path.into(),
            fstype: "btrfs".into(),
            dev_id: 1,
            entry_id: 0,
            btrfs_subvol_id: 0,
            btrfs_transid: 0,
            scan_backend: "test".into(),
            skipped_paths: Vec::new(),
            scanned_unix_sec: 0,
        },
        tree,
        started_unix_sec: 0,
    }
}

#[test]
fn suffix_search_finds_accented_spellings_of_an_extension() {
    let files = [
        ("main.rs", 1, 1),
        ("naïve.rš", 1, 1),
        ("only.čz", 1, 1),
        ("rs", 1, 1),
        ("x.txt", 1, 1),
    ];
    let tree = mk_dir("/proj", 1, &[], vec![mk_dir("src", 1, &files, vec![])]);
    let (live, dir) = build_root_live("accent_ext", "/proj", tree);
    let base = live.snapshot_base();
    assert!(base.has_folded_ascii_ext("rs") && base.has_folded_ascii_ext("cz"));
    assert!(!base.has_folded_ascii_ext("txt"));
    for include_hidden in [true, false] {
        let opts = SearchOptions {
            include_hidden,
            ..Default::default()
        };
        for (term, want) in [
            ("endwith:.rs", 2),
            ("glob:*.rs", 2),
            ("case:*.rs", 2),
            ("glob:src/*.rs", 2),
            ("endwith:.cz", 1),
            ("endwith:.txt", 1),
            ("diacritics:endwith:.rs", 1),
            ("diacritics:endwith:.cz", 0),
            ("diacritics:endwith:.rš", 1),
        ] {
            for q in [term.to_string(), format!("file: {term}")] {
                let got = execute_live_paths(&live, &ParsedQuery::parse(&q), &opts);
                assert_eq!(got.total_matches, want, "{q} hidden={include_hidden}");
            }
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn folder_holding_a_mounted_root_is_not_empty() {
    let dir = crate::test_scratch_dir("zenfind-test", "nested_root_empty");
    let top = vec![
        mk_dir("bare", 1, &[], vec![]),
        mk_dir("mnt", 1, &[("gone", 1, 1)], vec![]),
        mk_dir("box", 1, &[], vec![mk_dir("mnt2", 1, &[], vec![])]),
    ];
    let scanned = vec![
        scanned_root("/", mk_dir("/", 1, &[], top)),
        scanned_root("/mnt/a", mk_dir("/mnt/a", 1, &[("f", 1, 1)], vec![])),
        scanned_root(
            "/box/mnt2/b",
            mk_dir("/box/mnt2/b", 1, &[("f", 1, 1)], vec![]),
        ),
    ];
    let live = LiveIndex::new(build_and_write_index(scanned, &dir.join("n.zfn")).unwrap());
    let check = |want: &[&str]| {
        for q in [
            "empty:",
            "empty: folder:",
            "empty: len:>0",
            "empty: folder: len:>0",
        ] {
            assert_eq!(q_sorted(&live, q), want, "{q}");
        }
    };
    check(&["/bare"]);
    live.remove_path(Path::new("/mnt/gone"));
    check(&["/bare"]);
    live.remove_path(Path::new("/mnt/a"));
    check(&["/bare"]);
    let rebuilt = vec![
        scanned_root(
            "/",
            mk_dir(
                "/",
                1,
                &[],
                vec![
                    mk_dir("bare", 1, &[], vec![]),
                    mk_dir("mnt", 1, &[], vec![]),
                    mk_dir("box", 1, &[], vec![mk_dir("mnt2", 1, &[], vec![])]),
                ],
            ),
        ),
        scanned_root(
            "/box/mnt2/b",
            mk_dir("/box/mnt2/b", 1, &[("f", 1, 1)], vec![]),
        ),
    ];
    live.begin_rebuild();
    live.finish_rebuild(build_and_write_index(rebuilt, &dir.join("n2.zfn")).unwrap());
    check(&["/bare", "/mnt"]);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn dupe_compares_a_touched_root_by_its_own_name() {
    let dir = crate::test_scratch_dir("zenfind-test", "dupe_root");
    let root = crate::paths::index_path(&dir.join("sameproj")).into_owned();
    std::fs::create_dir_all(&root).unwrap();
    let r = root.to_string_lossy().into_owned();
    let twin = mk_dir("sameproj", 1, &[], vec![]);
    let scanned = vec![
        scanned_root(&r, mk_dir(&r, 1, &[], vec![])),
        scanned_root("/other", mk_dir("/other", 1, &[], vec![twin])),
    ];
    let idx_path = dir.join("d.zfn");
    let live = LiveIndex::new(build_and_write_index(scanned, &idx_path).unwrap());
    live.upsert_path(&root);
    let mut want = vec!["/other/sameproj".to_string(), r];
    want.sort();
    assert_eq!(q_sorted(&live, "dupe:"), want);
    live.begin_rebuild();
    live.finish_rebuild_preserving(
        crate::index::MmapIndex::open(&idx_path).unwrap(),
        std::slice::from_ref(&root),
    );
    assert_eq!(q_sorted(&live, "dupe:"), want);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn sizedupe_path_asc_exact_total_early_exit_and_bounded_live_dups() {
    let dir = crate::test_scratch_dir("zenfind-test", "sizedupe_exact_fs");
    let root = crate::paths::index_path(&dir.join("ws")).into_owned();
    std::fs::create_dir_all(&root).unwrap();
    let r = root.to_string_lossy().into_owned();
    let big_dup = (1u64 << 24) + 777;
    let big_uniq = (1u64 << 24) + 999;
    let mut base_files: Vec<(String, u64, i64)> = Vec::new();
    for i in 0..40u32 {
        let sz = 1_000 + (i / 2) as u64;
        base_files.push((format!("f_{i:03}.dat"), sz, 100 + i as i64));
    }
    base_files.push(("singleton_small.dat".into(), 99_999, 50));
    base_files.push(("zero_a.dat".into(), 0, 50));
    base_files.push(("zero_b.dat".into(), 0, 50));
    base_files.push(("big_a.bin".into(), big_dup, 60));
    base_files.push(("big_b.bin".into(), big_dup, 61));
    base_files.push(("big_uniq.bin".into(), big_uniq, 62));
    base_files.push(("cross_base.dat".into(), 7_777, 70));
    let refs: Vec<(&str, u64, i64)> = base_files
        .iter()
        .map(|(n, s, m)| (n.as_str(), *s, *m))
        .collect();
    let (live, idx_dir) = build_root_live("sizedupe_exact", &r, mk_dir(&r, 1, &refs, vec![]));

    live.remove_path(&root.join("f_000.dat"));

    let live_specs = [
        ("live_cross.dat", 7_777usize),
        ("live_dup_1.dat", 555),
        ("live_dup_2.dat", 555),
        ("live_uniq.dat", 888),
    ];
    for (name, len) in live_specs {
        let p = root.join(name);
        std::fs::write(&p, vec![b'x'; len]).unwrap();
        live.upsert_path(&p);
    }

    let pq = ParsedQuery::parse("sizedupe:");
    let full = execute_live_paths(
        &live,
        &pq,
        &SearchOptions {
            sort: SortBy::PathAsc,
            limit: 200,
            ..Default::default()
        },
    );
    assert_eq!(full.total_matches, 44);
    assert_eq!(full.paths.len(), 44);

    let top5 = execute_live_paths(
        &live,
        &pq,
        &SearchOptions {
            sort: SortBy::PathAsc,
            limit: 5,
            ..Default::default()
        },
    );
    assert_eq!(top5.total_matches, 44);
    assert_eq!(top5.paths, full.paths[..5]);

    let count_only = execute_live_paths(
        &live,
        &pq,
        &SearchOptions {
            sort: SortBy::PathAsc,
            limit: 0,
            ..Default::default()
        },
    );
    assert_eq!(count_only.total_matches, 44);
    assert!(count_only.paths.is_empty());

    let _ = std::fs::remove_dir_all(idx_dir);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn bitmap_or_best_branch_relevance_brace_globs_multi_dot_ext_and_cee_diacritics() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let t_recent = now - 600; // 10 minutes ago (`<1h`, `<=7d`)
    let t_old = now - 10 * 86_400; // 10 days ago (`>7d`)

    let tree = mk_dir(
        "/or_root",
        t_recent,
        &[
            // Branch 0 partial (`zzz_alpha_tail.rs`) vs Branch 1 exact (`beta`)!
            ("zzz_alpha_tail.rs", 100, t_recent),
            ("beta", 100, t_recent),
            ("alpha_beta_overlap.rs", 100, t_recent),
            // Brace globs `*{zq,qz}*`
            ("pre_zq_mid.txt", 50, t_recent),
            ("pre_qz_mid.txt", 50, t_recent),
            ("no_brace_hit.txt", 50, t_recent),
            // Angle group with paren `<main.rs( | lib.rs>`
            ("main.rs(backup)", 20, t_recent),
            ("lib.rs", 20, t_recent),
            // Case-lifted negated group `!<case: Foo>`
            ("Foo_exact.txt", 10, t_recent),
            ("foo_lower.txt", 10, t_recent),
            // Multi-dot `ext:tar.gz` vs plain `.gz`
            ("release-1.0.tar.gz", 500, t_old),
            ("plain-data.gz", 500, t_old),
            // Central/Eastern-European accents (`ą ę ě ř ů ğ ş ă ő ű đ`)
            ("mąka_gęś.txt", 12, t_recent),
            ("město_řeka_dům.txt", 12, t_recent),
            ("dağ_şeker_măr.txt", 12, t_recent),
            ("fő_tűz_đakovo.txt", 12, t_recent),
        ],
        vec![mk_dir("sub_folder.rs", t_recent, &[], vec![])],
    );
    let (live, dir) = build_root_live("or_best_branch", "/or_root", tree);

    // Also add a live overlay `.tar.gz` and `.gz` to verify live multi-dot `ext:tar.gz` parity!
    live.apply_prestatted_upserts(&[
        (
            PathBuf::from("/or_root/live_pkg.TAR.GZ"),
            crate::index::PreStattedMeta {
                is_dir: false,
                is_symlink: false,
                size: 777,
                mtime_sec: t_recent,
            },
        ),
        (
            PathBuf::from("/or_root/live_only.gz"),
            crate::index::PreStattedMeta {
                is_dir: false,
                is_symlink: false,
                size: 777,
                mtime_sec: t_recent,
            },
        ),
    ]);

    // 1. Multi-branch OR bitmap deduplicates overlapping hits AND ranks exact match on branch 1
    //    (`beta`) ABOVE substring match on branch 0 (`zzz_alpha_tail.rs`)!
    let or_res = execute_live_search(
        &live,
        &ParsedQuery::parse("alpha | beta"),
        &SearchOptions {
            sort: SortBy::Relevance,
            limit: 10,
            ..Default::default()
        },
    );
    assert_eq!(or_res.total_matches, 3);
    let or_names: Vec<&str> = or_res.hits.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(
        or_names[0], "beta",
        "exact match on branch 1 must outrank partial match on branch 0: {or_names:?}"
    );

    // 2. Pre-expanded brace glob `*{zq,qz}*`
    assert_eq!(
        q_sorted(&live, "*{zq,qz}*"),
        vec!["/or_root/pre_qz_mid.txt", "/or_root/pre_zq_mid.txt"]
    );

    // 3. `<main.rs( | lib.rs>` splits on `|` despite literal `(` inside `<...>`
    assert_eq!(
        q_sorted(&live, "<main.rs( | lib.rs>"),
        vec!["/or_root/lib.rs", "/or_root/main.rs(backup)"]
    );

    // 4. `!<case: Foo>` excludes `Foo_exact.txt` while keeping `foo_lower.txt`
    let neg_case = q_sorted(&live, "!<case: Foo> foo");
    assert_eq!(neg_case, vec!["/or_root/foo_lower.txt"]);

    // 5. Space-after-`!` (`! zzz_alpha`) excludes matching token
    let bang_space = q_sorted(&live, "alpha ! zzz_alpha");
    assert_eq!(bang_space, vec!["/or_root/alpha_beta_overlap.rs"]);

    // 6. `!folder:ext:rs` is a no-op on files AND keeps folders (since folders never match `ext:rs`)!
    let all_rs_and_dir = q_sorted(&live, "!folder:ext:rs rs");
    assert!(all_rs_and_dir.contains(&"/or_root/lib.rs".to_string()));
    assert!(all_rs_and_dir.contains(&"/or_root/sub_folder.rs".to_string()));
    // Whereas `!file:ext:rs` excludes `.rs` files while keeping `main.rs(backup)` (ext `rs(backup)`) and `sub_folder.rs`!
    let not_file_rs = q_sorted(&live, "!file:ext:rs rs");
    assert_eq!(
        not_file_rs,
        vec!["/or_root/main.rs(backup)", "/or_root/sub_folder.rs"]
    );
    // And `!file:size:>500` exercises `kind_branch_must_not` across base + live entries!
    let not_big_file = q_sorted(&live, "!file:size:>500 live_pkg");
    assert!(not_big_file.is_empty());

    // 7. Multi-dot `ext:tar.gz` matches both base `release-1.0.tar.gz` and live `live_pkg.TAR.GZ`,
    //    while rejecting `plain-data.gz` and `live_only.gz`!
    assert_eq!(
        q_sorted(&live, "ext:tar.gz"),
        vec!["/or_root/live_pkg.TAR.GZ", "/or_root/release-1.0.tar.gz"]
    );

    // 8. Relative `dm:>7d` (older than 7d), `dm:<1h` (within last hour), and `dm:yesterday..today`
    assert_eq!(
        q_sorted(&live, "file: dm:>7d"),
        vec!["/or_root/plain-data.gz", "/or_root/release-1.0.tar.gz"]
    );
    let recent_hits = q_sorted(&live, "file: dm:<1h");
    assert!(recent_hits.contains(&"/or_root/beta".to_string()));
    assert!(!recent_hits.contains(&"/or_root/release-1.0.tar.gz".to_string()));
    let yday_today = q_sorted(&live, "file: dm:yesterday..today");
    assert!(yday_today.contains(&"/or_root/beta".to_string()));
    assert!(!yday_today.contains(&"/or_root/release-1.0.tar.gz".to_string()));

    // 9. Central/Eastern-European diacritic folding (`ą ę ě ř ů ğ ş ă ő ű đ`)
    assert_eq!(q_paths(&live, "maka_ges"), vec!["/or_root/mąka_gęś.txt"]);
    assert_eq!(
        q_paths(&live, "mesto_reka_dum"),
        vec!["/or_root/město_řeka_dům.txt"]
    );
    assert_eq!(
        q_paths(&live, "dag_seker_mar"),
        vec!["/or_root/dağ_şeker_măr.txt"]
    );
    assert_eq!(
        q_paths(&live, "fo_tuz_dakovo"),
        vec!["/or_root/fő_tűz_đakovo.txt"]
    );

    let _ = std::fs::remove_dir_all(dir);
}
