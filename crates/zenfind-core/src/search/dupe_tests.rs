//! Duplicate-detection (`dupe:`, `sizedupe:`, `dmdupe:`) and `ZFNCFLD2` name/column table parity tests.

use super::dupes::eval_zero_scan_name_dupe;
use super::rank::cand_live_idx;
use super::tests::{
    ALL_SORTS, build_root_live, listing, many_files_live_index, mk_dir, scanned_root,
};
use super::*;
use crate::index::build_and_write_index;
use crate::scanner::RawDirNode;
use std::path::{Path, PathBuf};

#[test]
fn zero_scan_name_dupe_exact_parity_across_deletes_aliases_and_live() {
    let dir = crate::test_scratch_dir("zenfind-test", "zero_scan_name_dupe");
    let root = crate::paths::index_path(&dir.join("root")).into_owned();
    let sub_a = root.join("sub_a");
    let sub_b = root.join("sub_b");
    let sub_c = root.join("sub_c");
    std::fs::create_dir_all(&sub_a).unwrap();
    std::fs::create_dir_all(&sub_b).unwrap();
    std::fs::create_dir_all(&sub_c).unwrap();
    let r = root.to_string_lossy().to_string();

    let tree = mk_dir(
        &r,
        1,
        &[("solo_1.txt", 10, 10), ("solo_2.txt", 11, 10), ("a", 1, 10)],
        vec![
            mk_dir(
                "sub_a",
                1,
                &[
                    ("dup_a.txt", 10, 10),
                    ("dup_b.txt", 10, 10),
                    ("zzz_dup.txt", 10, 10),
                    ("Readme.md", 10, 10),
                    ("Mixed.txt", 10, 10),
                    ("del_to_solo.txt", 10, 10),
                    ("del_still_dup.txt", 10, 10),
                    ("DelCase.txt", 10, 10),
                    ("del_base_live_dup.txt", 10, 10),
                    ("xy", 2, 10),
                ],
                vec![],
            ),
            mk_dir(
                "sub_b",
                1,
                &[
                    ("dup_a.txt", 10, 10),
                    ("dup_b.txt", 10, 10),
                    ("zzz_dup.txt", 10, 10),
                    ("readme.md", 10, 10),
                    ("mixed.txt", 10, 10),
                    ("del_to_solo.txt", 10, 10),
                    ("del_still_dup.txt", 10, 10),
                    ("delcase.txt", 10, 10),
                ],
                vec![],
            ),
            mk_dir(
                "sub_c",
                1,
                &[
                    ("dup_a.txt", 10, 10),
                    ("zzz_dup.txt", 10, 10),
                    ("Mixed.txt", 10, 10),
                    ("del_still_dup.txt", 10, 10),
                ],
                vec![mk_dir("sub_d", 1, &[("mixed.txt", 10, 10)], vec![])],
            ),
        ],
    );
    let (live, idx_dir) = build_root_live("zero_scan_name_dupe_idx", &r, tree);

    live.remove_path(&sub_a.join("del_to_solo.txt"));
    live.remove_path(&sub_a.join("del_still_dup.txt"));
    live.remove_path(&sub_a.join("DelCase.txt"));
    live.remove_path(&sub_a.join("del_base_live_dup.txt"));

    let live_files = [
        sub_c.join("solo_1.txt"),
        sub_c.join("SOLO_2.TXT"),
        sub_c.join("a"),
        sub_a.join("brand_new_live.rs"),
        sub_b.join("brand_new_live.rs"),
        sub_a.join("LiveCase.rs"),
        sub_b.join("livecase.rs"),
        sub_b.join("del_base_live_dup.txt"),
        sub_c.join("del_base_live_dup.txt"),
        sub_a.join("!000_live_first.txt"),
        sub_b.join("!000_live_first.txt"),
        sub_a.join("~~~_live_last.txt"),
        sub_b.join("~~~_live_last.txt"),
        sub_c.join("pure_live_solo.txt"),
    ];
    for p in &live_files {
        std::fs::write(p, b"live").unwrap();
        live.upsert_path(p);
    }

    for match_case in [false, true] {
        let modes = crate::query::QueryModes {
            match_case,
            ..Default::default()
        };
        let pf = ParsedQuery::parse_with_modes("dupe:", modes);
        let pr = ParsedQuery::parse_with_modes("depth:>=0 dupe:", modes);
        for sort in ALL_SORTS {
            for &(offset, limit) in &[
                (0usize, 0usize),
                (0, 1),
                (0, 2),
                (0, 3),
                (0, 5),
                (0, 10),
                (0, 50),
                (2, 4),
                (5, 6),
            ] {
                let opts = SearchOptions {
                    sort,
                    offset,
                    limit,
                    include_hidden: true,
                    ..Default::default()
                };
                let rf = execute_live_paths(&live, &pf, &opts);
                let rr = execute_live_paths(&live, &pr, &opts);
                assert_eq!(
                    rf.total_matches, rr.total_matches,
                    "total_matches mismatch match_case={match_case} sort={sort:?} offset={offset} limit={limit}"
                );
                assert_eq!(
                    rf.paths, rr.paths,
                    "paths mismatch match_case={match_case} sort={sort:?} offset={offset} limit={limit}"
                );
            }
        }
    }

    let _ = std::fs::remove_dir_all(idx_dir);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn size_dupe_single_pass_big_and_local_small_parity() {
    let dir = crate::test_scratch_dir("zenfind-test", "size_dupe_single_pass");
    let root = crate::paths::index_path(&dir.join("root")).into_owned();
    std::fs::create_dir_all(&root).unwrap();
    let r = root.to_string_lossy().to_string();

    const MB: u64 = 1024 * 1024;
    let files = vec![
        ("s100_a.dat", 100u64, 10i64),
        ("s100_b.dat", 100, 10),
        ("s4k_a.dat", 4_096, 10),
        ("s4k_b.dat", 4_096, 10),
        ("s32k_m1_a.dat", 32_767, 10),
        ("s32k_m1_b.dat", 32_767, 10),
        ("s_solo.dat", 101, 10),
        ("m32k_a.dat", 32_768, 10),
        ("m32k_b.dat", 32_768, 10),
        ("m100k_a.dat", 100_000, 10),
        ("m100k_b.dat", 100_000, 10),
        ("m100k_c.dat", 100_000, 10),
        ("m_solo.dat", 65_536, 10),
        ("b18_a.bin", 18 * MB, 10),
        ("b18_b.bin", 18 * MB, 10),
        ("b20_a.bin", 20 * MB, 10),
        ("b20_b.bin", 20 * MB, 10),
        ("b20_c.bin", 20 * MB, 10),
        ("b25_base_solo.bin", 25 * MB, 10),
    ];
    let (live, idx_dir) = build_root_live(
        "size_dupe_single_pass_idx",
        &r,
        mk_dir(&r, 1, &files, vec![]),
    );

    live.remove_path(&root.join("b18_a.bin"));
    live.remove_path(&root.join("b20_b.bin"));

    for (name, len) in [
        ("live_b25_pair.bin", 25 * MB),
        ("live_b22_a.bin", 22 * MB),
        ("live_b22_b.bin", 22 * MB),
        ("live_b30_solo.bin", 30 * MB),
        ("live_s100_c.dat", 100),
    ] {
        let p = root.join(name);
        let f = std::fs::File::create(&p).unwrap();
        f.set_len(len).unwrap();
        drop(f);
        live.upsert_path(&p);
    }

    let all_files = execute_live_search(
        &live,
        &ParsedQuery::parse("file:"),
        &SearchOptions {
            sort: SortBy::SizeDesc,
            limit: 500,
            include_hidden: true,
            ..Default::default()
        },
    );
    let mut counts: rustc_hash::FxHashMap<u64, usize> = rustc_hash::FxHashMap::default();
    for h in &all_files.hits {
        if h.size > 0 {
            *counts.entry(h.size).or_insert(0) += 1;
        }
    }
    let expected_size_desc: Vec<String> = all_files
        .hits
        .iter()
        .filter(|h| h.size > 0 && counts.get(&h.size).copied().unwrap_or(0) >= 2)
        .map(|h| h.path.clone())
        .collect();
    let expected_total = expected_size_desc.len() as u64;
    assert_eq!(expected_total, 18);

    let pf = ParsedQuery::parse("sizedupe:");
    let pr = ParsedQuery::parse("depth:>=0 sizedupe:");
    for sort in [SortBy::SizeDesc, SortBy::SizeAsc, SortBy::PathAsc] {
        for &(offset, limit) in &[
            (0usize, 0usize),
            (0, 1),
            (0, 2),
            (0, 3),
            (0, 4),
            (0, 6),
            (0, 8),
            (0, 50),
            (1, 3),
            (3, 5),
        ] {
            let opts = SearchOptions {
                sort,
                offset,
                limit,
                include_hidden: true,
                ..Default::default()
            };
            let rf = execute_live_paths(&live, &pf, &opts);
            let rr = execute_live_paths(&live, &pr, &opts);
            assert_eq!(rf.total_matches, expected_total);
            assert_eq!(
                rf.total_matches, rr.total_matches,
                "sizedupe total_matches mismatch sort={sort:?} offset={offset} limit={limit}"
            );
            assert_eq!(
                rf.paths, rr.paths,
                "sizedupe paths mismatch sort={sort:?} offset={offset} limit={limit}"
            );
            if sort == SortBy::SizeDesc {
                let end = (offset + limit).min(expected_size_desc.len());
                let slice = if limit == 0 || offset >= expected_size_desc.len() {
                    &[][..]
                } else {
                    &expected_size_desc[offset..end]
                };
                assert_eq!(
                    rf.paths, slice,
                    "sizedupe SizeDesc ground-truth mismatch offset={offset} limit={limit}"
                );
            }
        }
    }

    let _ = std::fs::remove_dir_all(idx_dir);
    let _ = std::fs::remove_dir_all(dir);
}

/// Check `query` page by page against the entries of the full listing whose `key` occurs twice,
/// counted here so that a mistake shared by both engine paths still shows. Returns the total.
fn check_dupes_by_counting(
    live: &LiveIndex,
    query: &str,
    modes: crate::query::QueryModes,
    sort: SortBy,
    pages: &[(usize, usize)],
    key: impl Fn(&SearchHit) -> Option<String>,
) -> usize {
    let all = listing(
        live,
        &ParsedQuery::parse_with_modes("depth:>=0", modes),
        sort,
    );
    let mut counts = std::collections::HashMap::<String, usize>::new();
    for k in all.iter().filter_map(&key) {
        *counts.entry(k).or_default() += 1;
    }
    let negated = query.starts_with('!');
    let want: Vec<&str> = all
        .iter()
        .filter(|h| key(h).is_some_and(|k| counts[&k] >= 2) != negated)
        .map(|h| h.path.as_str())
        .collect();
    let pq = ParsedQuery::parse_with_modes(query, modes);
    for &(offset, limit) in pages {
        let opts = SearchOptions {
            sort,
            offset,
            limit,
            include_hidden: true,
            ..Default::default()
        };
        let got = execute_live_paths(live, &pq, &opts);
        let ctx = format!("{query} {sort:?} offset={offset} limit={limit}");
        assert_eq!(got.total_matches, want.len() as u64, "{ctx}");
        let lo = offset.min(want.len());
        let hi = (offset + limit).min(want.len());
        assert_eq!(got.paths, want[lo..hi], "{ctx}");
        if query == "dupe:" && matches!(sort, SortBy::NameAsc | SortBy::NameDesc) {
            let (base, delta) = live.snapshot_state();
            let added: Vec<u32> = (0..delta.added.len())
                .filter(|&i| delta.added[i].alive)
                .map(cand_make_live)
                .collect();
            let everything = QueryBranch::default();
            let (case, cap) = (modes.match_case, offset + limit);
            let (total, mut found) = eval_zero_scan_name_dupe(
                &base,
                &everything,
                &delta,
                &added,
                (!case).then(|| base.case_fold_aliases()),
                sort,
                cap,
            );
            sort_cands(
                &base,
                &delta.added,
                &mut found,
                sort,
                std::slice::from_ref(&everything),
                true,
            );
            let paths = found.iter().take(cap).skip(offset);
            let path_of = |&c: &u32| {
                let mut path = String::new();
                if cand_is_live(c) {
                    path.push_str(&delta.added[cand_live_idx(c)].full_path);
                } else {
                    base.reconstruct_path(c, &mut path);
                }
                path
            };
            let paths: Vec<String> = paths.map(path_of).collect();
            assert_eq!((total, paths), (got.total_matches, got.paths), "{ctx}");
        }
    }
    want.len()
}

#[test]
fn dupes_match_an_independent_count_on_random_overlays() {
    const NAMES: [&str; 14] = [
        "Foo.rs",
        "foo.rs",
        "FOO.rs",
        "bar.rs",
        "Bar.rs",
        "a",
        "A",
        "xy",
        "Zed",
        "zed",
        "\u{e9}.txt",
        "\u{c9}.txt",
        "sub",
        "~last",
    ];
    const BIG: u64 = 16 << 20;
    const SIZES: [u64; 11] = [
        0,
        1,
        32_767,
        32_768,
        BIG - 1,
        BIG,
        BIG + 1,
        30 * BIG,
        u32::MAX as u64 - 1,
        u32::MAX as u64,
        u32::MAX as u64 + 1,
    ];
    const TIMES: [i64; 9] = [
        -5,
        0,
        1,
        10,
        32_767,
        32_768,
        1 << 24,
        1_800_000_000,
        1 << 31,
    ];
    const PAST_2106: [i64; 3] = [u32::MAX as i64 - 1, u32::MAX as i64, 1 << 32];
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut rnd = |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 33) as usize % n
    };
    for round in 0..16 {
        let mut dirs: Vec<RawDirNode> = Vec::new();
        let mut base_files: Vec<PathBuf> = Vec::new();
        for d in 0..5 {
            let mut sub = Vec::new();
            for (rel, keep_in) in [("sub", 3), ("", 2)] {
                let mut files = Vec::new();
                for n in NAMES {
                    if rnd(keep_in) == 0 && !(rel.is_empty() && n == "sub") {
                        files.push((n, SIZES[rnd(SIZES.len())], TIMES[rnd(TIMES.len())]));
                        base_files.push(Path::new(&format!("/vroot/d{d}")).join(rel).join(n));
                    }
                }
                if rel.is_empty() {
                    dirs.push(mk_dir(
                        &format!("d{d}"),
                        1,
                        &files,
                        std::mem::take(&mut sub),
                    ));
                } else {
                    sub.push(mk_dir(rel, 1, &files, vec![]));
                }
            }
        }
        let (live, idx_dir) =
            build_root_live("dupe_random", "/vroot", mk_dir("/vroot", 1, &[], dirs));

        for p in &base_files {
            if rnd(4) == 0 {
                live.remove_path(p);
            }
        }
        if round % 2 == 0 {
            live.remove_path(Path::new(&format!("/vroot/d{}", rnd(5))));
        }
        let added: Vec<(PathBuf, crate::index::PreStattedMeta)> = (0..rnd(30))
            .map(|_| {
                let dir = ["", "sub/"][rnd(2)];
                let name = NAMES[rnd(12)];
                let meta = crate::index::PreStattedMeta {
                    is_dir: false,
                    is_symlink: false,
                    size: SIZES[rnd(SIZES.len())],
                    mtime_sec: [&TIMES[..], &PAST_2106].concat()[rnd(12)],
                };
                (format!("/vroot/d{}/{dir}{name}", rnd(5)).into(), meta)
            })
            .collect();
        live.apply_prestatted_upserts(&added);

        let mut pages: Vec<(usize, usize)> = (0..24).map(|n| (0, n)).collect();
        pages.extend([
            (0, 40),
            (0, 500),
            (rnd(9), 1 + rnd(9)),
            (rnd(40), 1 + rnd(40)),
        ]);
        for match_case in [false, true] {
            let modes = crate::query::QueryModes {
                match_case,
                ..Default::default()
            };
            for (query, sorts) in [("dupe:", &ALL_SORTS[..]), ("!dupe:", &ALL_SORTS[2..5])] {
                for &sort in sorts {
                    check_dupes_by_counting(&live, query, modes, sort, &pages, |h| {
                        Some(if match_case {
                            h.name.clone()
                        } else {
                            h.name.to_ascii_lowercase()
                        })
                    });
                }
            }
        }
        let pages = &pages[round % 4..]
            .iter()
            .step_by(4)
            .copied()
            .collect::<Vec<_>>();
        for sort in ALL_SORTS {
            let modes = crate::query::QueryModes::default();
            for query in ["sizedupe:", "!sizedupe:"] {
                check_dupes_by_counting(&live, query, modes, sort, pages, |h| {
                    (!h.is_dir && h.size > 0).then(|| h.size.to_string())
                });
            }
            for query in ["dmdupe:", "!dmdupe:"] {
                check_dupes_by_counting(&live, query, modes, sort, pages, |h| {
                    (h.mtime_sec > 0).then(|| h.mtime_sec.to_string())
                });
            }
        }
        let _ = std::fs::remove_dir_all(idx_dir);
    }
}

#[test]
fn repeated_and_unique_entries_split_every_search_in_two() {
    let (live, idx_dir) = many_files_live_index("dupe_split");
    let list = |q: &str| -> Vec<String> {
        let mut paths: Vec<String> = listing(&live, &ParsedQuery::parse(q), SortBy::PathAsc)
            .into_iter()
            .map(|h| h.path)
            .collect();
        paths.sort_unstable();
        paths
    };
    for rest in [
        "",
        "f",
        "ext:rs",
        "folder:",
        "size:>10",
        "in:/many/.d01",
        "!f1",
        "ext:rs | 1",
    ] {
        let all = list(&format!("depth:>=0 <{rest}>"));
        for term in ["dupe:", "dup:", "sizedupe:", "dmdupe:"] {
            let repeated = list(&format!("{term} {rest}"));
            let unique = list(&format!("!{term} {rest}"));
            assert_eq!(repeated, list(&format!("!!{term} {rest}")));
            let mut both = [repeated, unique].concat();
            both.sort_unstable();
            assert_eq!(both, all, "{term} {rest}");
        }
    }
    let _ = std::fs::remove_dir_all(idx_dir);
}

#[test]
fn dupes_stay_exact_after_heavy_deletion() {
    const PER_DIR: usize = 20_000;
    let names: Vec<String> = (0..PER_DIR).map(|i| format!("n{i:05}.dat")).collect();
    let files: Vec<(&str, u64, i64)> = names
        .iter()
        .enumerate()
        .map(|(i, n)| (n.as_str(), (32 << 20) + i as u64, 10))
        .collect();
    let dirs = (0..4)
        .map(|d| mk_dir(&format!("d{d}"), 1, &files, vec![]))
        .collect();
    let (live, idx_dir) = build_root_live("dupe_bitmap", "/vroot", mk_dir("/vroot", 1, &[], dirs));

    let mut gone: Vec<(PathBuf, bool)> = Vec::new();
    for (d, keep_every) in [(0, usize::MAX), (1, 100), (2, 50), (3, 4)] {
        for (i, n) in names.iter().enumerate() {
            if d == 0 || i % keep_every != 0 {
                gone.push((format!("/vroot/d{d}/{n}").into(), false));
            }
        }
    }
    live.apply_event_batch(&gone);
    assert!(live.snapshot_state().1.deleted_approx_count() > 65_536);

    let modes = crate::query::QueryModes::default();
    let pages = [(0, 0), (0, 1), (0, 2), (0, 4), (0, 601), (298, 5), (597, 9)];
    for sort in [SortBy::NameAsc, SortBy::NameDesc, SortBy::PathAsc] {
        let n = check_dupes_by_counting(&live, "dupe:", modes, sort, &pages, |h| {
            Some(h.name.to_ascii_lowercase())
        });
        assert_eq!(n, 600);
    }
    for sort in [SortBy::SizeDesc, SortBy::SizeAsc] {
        let n = check_dupes_by_counting(&live, "sizedupe:", modes, sort, &pages, |h| {
            (!h.is_dir && h.size > 0).then(|| h.size.to_string())
        });
        assert_eq!(n, 600);
    }
    let _ = std::fs::remove_dir_all(idx_dir);
}

#[test]
fn relevance_order_does_not_depend_on_how_many_files_match() {
    let names: Vec<String> = (0..8_192).map(|i| format!("f{i:05}.rs")).collect();
    let files: Vec<(&str, u64, i64)> = names.iter().map(|n| (n.as_str(), 1, 0)).collect();
    let (live, idx_dir) = build_root_live(
        "relevance_mtime",
        "/vroot",
        mk_dir("/vroot", 1, &files, vec![]),
    );
    let past = u32::MAX as i64;
    let added: Vec<(PathBuf, crate::index::PreStattedMeta)> = [-10, -5, 0, past + 5, past + 10]
        .iter()
        .enumerate()
        .map(|(i, &mtime_sec)| {
            let meta = crate::index::PreStattedMeta {
                is_dir: false,
                is_symlink: false,
                size: 1,
                mtime_sec,
            };
            (format!("/vroot/f9999{i}.rs").into(), meta)
        })
        .collect();
    live.apply_prestatted_upserts(&added);

    let pq = ParsedQuery::parse("rs");
    let all = listing(&live, &pq, SortBy::Relevance);
    assert_eq!(all.len(), 8_197);
    let few = listing(
        &live,
        &ParsedQuery::parse("f9999 | f0000"),
        SortBy::Relevance,
    );
    let order = |hits: &[SearchHit]| -> Vec<String> {
        let live_only = hits.iter().filter(|h| h.name.starts_with("f9999"));
        live_only.map(|h| h.name.clone()).collect()
    };
    assert_eq!(order(&all), order(&few));
    let _ = std::fs::remove_dir_all(idx_dir);
}

#[test]
fn hidden_dot_only_ext_and_depth255_child_and_unicode_sk() {
    let (live, idx_dir) = build_root_live(
        "hidden_dot_rs",
        "/vroot",
        mk_dir("/vroot", 1, &[(".rs", 10, 1), ("main.rs", 20, 1)], vec![]),
    );
    for q_str in ["file: hidden: endwith:.rs", "file: hidden: glob:\"*.rs\""] {
        let pq = ParsedQuery::parse(q_str);
        let res = execute_live_search(
            &live,
            &pq,
            &SearchOptions {
                limit: 50,
                include_hidden: false,
                ..Default::default()
            },
        );
        let names: Vec<&str> = res.hits.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(names, vec![".rs"], "query `{q_str}` dropped `.rs`");
    }
    let _ = std::fs::remove_dir_all(idx_dir);

    let filler: Vec<String> = (0..530).map(|i| format!("fill_{i:04}.dat")).collect();
    let filler_refs: Vec<(&str, u64, i64)> = filler.iter().map(|s| (s.as_str(), 1, 1)).collect();
    let mut cur = mk_dir("d256", 1, &[("needle_deep.txt", 1, 1)], vec![]);
    let mut d255_files = filler_refs.clone();
    d255_files.push(("\u{017F}ignal_ok.txt", 1, 1));
    cur = mk_dir("d255", 1, &d255_files, vec![cur]);
    for d in (1..255).rev() {
        cur = mk_dir(&format!("d{d}"), 1, &[], vec![cur]);
    }
    let (live_d, idx_d) = build_root_live(
        "depth255_child",
        "/vroot",
        mk_dir("/vroot", 1, &[], vec![cur]),
    );

    for q_str in ["child:needle_deep.txt", "d255 child:needle_deep.txt"] {
        let pq = ParsedQuery::parse(q_str);
        let res = execute_live_search(
            &live_d,
            &pq,
            &SearchOptions {
                limit: 50,
                include_hidden: true,
                ..Default::default()
            },
        );
        let names: Vec<&str> = res.hits.iter().map(|h| h.name.as_str()).collect();
        if q_str.starts_with("d255") {
            assert!(
                names.is_empty(),
                "depth-255 ancestor falsely matched grandchild via saturated depth: {names:?}"
            );
        } else {
            assert_eq!(names, vec!["d256"]);
        }
    }

    let re_child = ParsedQuery::parse("regex:signal_ok").branches[0].name_must[0].clone();
    let filler_child = ParsedQuery::parse("child:fill_0000.dat").branches[0].child_must[0].clone();
    for child_must in [vec![re_child.clone()], vec![filler_child, re_child]] {
        let mut pq = ParsedQuery::parse("folder:");
        pq.branches[0].child_must = child_must;
        let res = execute_live_search(
            &live_d,
            &pq,
            &SearchOptions {
                limit: 50,
                include_hidden: true,
                ..Default::default()
            },
        );
        let names: Vec<&str> = res.hits.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["d255"],
            "unicode_sk `child:` missed `d255` (child_must_len={})",
            pq.branches[0].child_must.len()
        );
    }
    let _ = std::fs::remove_dir_all(idx_d);
}

fn check_running_dupes(live: &LiveIndex, sorts: &[SortBy], pages: &[(usize, usize)]) {
    for match_case in [false, true] {
        let modes = crate::query::QueryModes {
            match_case,
            ..Default::default()
        };
        let (base, delta) = live.snapshot_state();
        let dupes = ParsedQuery::parse_with_modes("dupe:", modes);
        let key = |h: &SearchHit| {
            Some(if match_case {
                h.name.clone()
            } else {
                h.name.to_ascii_lowercase()
            })
        };
        let mut n = 0;
        for &sort in sorts {
            let flags = VerifyFlags::unrestricted();
            let fast = try_eval_unfiltered_name_dupe(&base, &dupes, &delta, flags, sort, 9);
            n = check_dupes_by_counting(live, "dupe:", modes, sort, pages, key);
            assert_eq!(fast.map(|(total, _)| total), Some(n as u64), "{sort:?}");
        }
        let rest = check_dupes_by_counting(live, "!dupe:", modes, SortBy::PathAsc, &[(0, 40)], key);
        let all = base.entry_count() as u64 + delta.alive_count - delta.deleted_approx_count();
        assert_eq!((n + rest) as u64, all);
    }
}

fn put(live: &LiveIndex, path: &str, size: u64) {
    let meta = crate::index::PreStattedMeta {
        is_dir: false,
        is_symlink: false,
        size,
        mtime_sec: 1_000 + size as i64,
    };
    live.apply_prestatted_upserts(&[(path.into(), meta)]);
}

fn dupe_names(live: &LiveIndex, match_case: bool) -> Vec<String> {
    let modes = crate::query::QueryModes {
        match_case,
        ..Default::default()
    };
    let pq = ParsedQuery::parse_with_modes("dupe:", modes);
    let opts = SearchOptions {
        limit: 100,
        ..Default::default()
    };
    let mut names: Vec<String> = execute_live_search(live, &pq, &opts)
        .hits
        .into_iter()
        .map(|h| h.path.trim_start_matches("/vroot/").to_string())
        .collect();
    names.sort_unstable();
    names
}

#[test]
fn dupes_follow_each_live_change() {
    let sub = |name, files: &[(&str, u64, i64)]| mk_dir(name, 1, files, vec![]);
    let tree = mk_dir(
        "/vroot",
        1,
        &[],
        vec![
            sub(
                "a",
                &[("one.txt", 1, 1), ("two.txt", 2, 2), ("Foo.rs", 3, 3)],
            ),
            sub("b", &[("two.txt", 4, 4), ("\u{212a}elvin", 5, 5)]),
        ],
    );
    let (live, idx_dir) = build_root_live("dupe_follow", "/vroot", tree);
    let gone = |p: &str| live.remove_path(Path::new(p));
    let expect = |any_case: &[&str], exact: &[&str]| {
        assert_eq!(dupe_names(&live, false), any_case);
        assert_eq!(dupe_names(&live, true), exact);
        check_running_dupes(&live, &ALL_SORTS, &[(0, 0), (0, 1), (1, 2), (0, 50)]);
    };
    let two = ["a/two.txt", "b/two.txt"];
    expect(&two, &two);

    put(&live, "/vroot/b/one.txt", 9);
    let with_one = ["a/one.txt", "a/two.txt", "b/one.txt", "b/two.txt"];
    expect(&with_one, &with_one);
    put(&live, "/vroot/b/one.txt", 7_000);
    expect(&with_one, &with_one);
    gone("/vroot/b/one.txt");
    expect(&two, &two);

    gone("/vroot/a/two.txt");
    expect(&[], &[]);
    put(&live, "/vroot/c/two.txt", 1);
    expect(&["b/two.txt", "c/two.txt"], &["b/two.txt", "c/two.txt"]);
    put(&live, "/vroot/a/two.txt", 2);
    let three = ["a/two.txt", "b/two.txt", "c/two.txt"];
    expect(&three, &three);
    gone("/vroot/b");
    expect(&["a/two.txt", "c/two.txt"], &["a/two.txt", "c/two.txt"]);
    gone("/vroot/c/two.txt");
    expect(&[], &[]);

    put(&live, "/vroot/a/new.bin", 1);
    expect(&[], &[]);
    put(&live, "/vroot/c/new.bin", 1);
    expect(&["a/new.bin", "c/new.bin"], &["a/new.bin", "c/new.bin"]);
    gone("/vroot/c/new.bin");
    put(&live, "/vroot/c/newer.bin", 1);
    expect(&[], &[]);
    gone("/vroot/a/new.bin");
    put(&live, "/vroot/a/newer.bin", 1);
    expect(
        &["a/newer.bin", "c/newer.bin"],
        &["a/newer.bin", "c/newer.bin"],
    );
    gone("/vroot/a/newer.bin");

    put(&live, "/vroot/c/foo.rs", 1);
    expect(&["a/Foo.rs", "c/foo.rs"], &[]);
    put(&live, "/vroot/d/FOO.rs", 1);
    put(&live, "/vroot/d/Bar", 1);
    put(&live, "/vroot/c/bAR", 1);
    expect(&["a/Foo.rs", "c/bAR", "c/foo.rs", "d/Bar", "d/FOO.rs"], &[]);
    put(&live, "/vroot/e/foo.rs", 1);
    gone("/vroot/a/Foo.rs");
    gone("/vroot/d/Bar");
    expect(
        &["c/foo.rs", "d/FOO.rs", "e/foo.rs"],
        &["c/foo.rs", "e/foo.rs"],
    );
    for name in ["kelvin", "\u{17f}ide", "side"] {
        put(&live, &format!("/vroot/f/{name}"), 1);
    }
    expect(
        &["c/foo.rs", "d/FOO.rs", "e/foo.rs"],
        &["c/foo.rs", "e/foo.rs"],
    );
    put(&live, "/vroot/g/\u{17f}IDE", 1);
    expect(
        &[
            "c/foo.rs",
            "d/FOO.rs",
            "e/foo.rs",
            "f/\u{17f}ide",
            "g/\u{17f}IDE",
        ],
        &["c/foo.rs", "e/foo.rs"],
    );
    let _ = std::fs::remove_dir_all(idx_dir);
}

#[test]
fn dupes_stay_exact_through_random_changes_between_searches() {
    const NAMES: [&str; 14] = [
        "a",
        "A",
        "b.txt",
        "B.TXT",
        "Foo.rs",
        "foo.rs",
        "FOO.rs",
        "index.js",
        "INDEX.js",
        "\u{17f}x.md",
        "\u{212a}.md",
        "k.md",
        "readme-first.md",
        "README-first.md",
    ];
    let mut seed = 0x5EED_u64;
    let mut rnd = |n: usize| crate::simd::test_util::next_u32(&mut seed) as usize % n;
    for round in 0..10 {
        let mut dirs = Vec::new();
        for d in 0..6 {
            let mut files = Vec::new();
            for name in NAMES {
                if rnd(4) == 0 {
                    files.push((name, rnd(5) as u64, 1 + rnd(5) as i64));
                }
            }
            let deep = mk_dir("deep", 1, &files[files.len() / 2..], vec![]);
            dirs.push(mk_dir(&format!("d{d}"), 1, &files, vec![deep]));
        }
        let tree = mk_dir("/vroot", 1, &[], dirs);
        let (live, idx_dir) = build_root_live("dupe_running", "/vroot", tree);
        put(&live, "/vroot/d0/early", 1);
        let mut held = None;
        for step in 0..40 {
            for _ in 0..rnd(6) {
                let dir = format!("/vroot/d{}{}", rnd(8), ["", "/deep"][rnd(2)]);
                let path = match rnd(12) {
                    0 => dir,
                    1 => format!("{dir}/only-{round}-{step}"),
                    _ => format!("{dir}/{}", NAMES[rnd(NAMES.len())]),
                };
                match rnd(5) {
                    0 | 1 => live.remove_path(Path::new(&path)),
                    2 => live.apply_event_batch(&[(path.into(), false)]),
                    _ => put(&live, &path, rnd(5) as u64),
                }
            }
            match rnd(8) {
                0 => held = Some(live.snapshot_state()),
                1 => held = None,
                _ => {}
            }
            let sorts = [ALL_SORTS[rnd(8)], ALL_SORTS[rnd(2)]];
            let pages = [(0, 0), (0, 1 + rnd(6)), (rnd(9), 1 + rnd(9)), (0, 2_000)];
            check_running_dupes(&live, &sorts, &pages);
        }
        drop(held);
        let _ = std::fs::remove_dir_all(idx_dir);
    }
}

#[test]
fn dupes_stay_exact_while_searches_and_changes_overlap() {
    let (live, idx_dir) = many_files_live_index("dupe_overlap");
    let writing = std::sync::atomic::AtomicBool::new(true);
    std::thread::scope(|scope| {
        for t in 0..3 {
            let (live, writing) = (&live, &writing);
            scope.spawn(move || {
                while writing.load(std::sync::atomic::Ordering::Relaxed) {
                    dupe_names(live, t == 0);
                }
            });
        }
        for i in 0..3_000usize {
            let path = format!("/many/live{}/f{}_{}.rs", i % 7, i % 40, i % 90);
            if i % 3 == 2 {
                live.remove_path(Path::new(&path));
            } else {
                put(&live, &path, i as u64);
            }
            if i % 200 == 0 {
                live.remove_path(Path::new(&format!("/many/d{:02}", i / 200)));
            }
        }
        writing.store(false, std::sync::atomic::Ordering::Relaxed);
    });
    check_running_dupes(&live, &ALL_SORTS, &[(0, 0), (0, 100), (300, 7)]);
    let _ = std::fs::remove_dir_all(idx_dir);
}

fn large_index(tag: &str) -> (MmapIndex, PathBuf) {
    let mut seed = 99u64;
    let mut rnd = |n: u32| crate::simd::test_util::next_u32(&mut seed) % n;
    let dirs = (0..20)
        .map(|d| {
            let mut names: Vec<String> = (0..3_000)
                .map(|i| match i % 50 {
                    0 if d % 2 == 0 => format!("SHARED_{i:04}.RS"),
                    _ => format!("shared_{i:04}.rs"),
                })
                .collect();
            names.extend((0..700).map(|i| format!("only_{d}_{i}.txt")));
            if d == 3 {
                names.extend(["na\u{ef}ve.r\u{161}".into(), "\u{17f}olo".into()]);
            }
            let files: Vec<(&str, u64, i64)> = names
                .iter()
                .map(|n| {
                    let size = match rnd(50) {
                        0 => 5_000_000_000 + rnd(3) as u64,
                        1..9 => 0,
                        _ => rnd(9_000) as u64,
                    };
                    (n.as_str(), size, 1_600_000_000 + rnd(9_000) as i64)
                })
                .collect();
            mk_dir(&format!("d{d:02}"), 1_500_000_000, &files, vec![])
        })
        .collect();
    let dir = crate::test_scratch_dir("zenfind-test", tag);
    let tree = mk_dir("/vroot", 1, &[], dirs);
    let idx = build_and_write_index(vec![scanned_root("/vroot", tree)], &dir.join("i.zfn"));
    (idx.unwrap(), dir)
}

fn without_name_tables(path: &Path) -> Vec<u8> {
    let mut bytes = std::fs::read(path).unwrap();
    let foot = bytes.len() - 16;
    assert_eq!(bytes[foot + 8..], crate::format::NAME_TABLES_FOOTER_MAGIC);
    let start = u64::from_le_bytes(bytes[foot..foot + 8].try_into().unwrap());
    assert_eq!(start % 8, 0);
    bytes.truncate(start as usize);
    bytes
}

fn check_name_tables(idx: &MmapIndex) {
    let name = |id: u32| String::from_utf8(idx.name_bytes(id).to_vec()).unwrap();
    let everything = QueryBranch::default();
    for match_case in [false, true] {
        let key = |id: u32| {
            let n = name(id);
            if match_case {
                n
            } else {
                n.to_ascii_lowercase()
            }
        };
        let mut counts = std::collections::HashMap::<String, u32>::new();
        let ids = 0..idx.entry_count() as u32;
        for id in ids.clone() {
            *counts.entry(key(id)).or_default() += 1;
        }
        let repeated: Vec<u32> = ids.filter(|&id| counts[&key(id)] >= 2).collect();
        for sort in ALL_SORTS {
            let mut want = repeated.clone();
            want.sort_unstable_by(|&a, &b| rank::cmp_base(idx, a, b, sort, &everything));
            want.truncate(2_048);
            let top = dupes::name_dupe_top(idx, sort, match_case);
            assert_eq!(top.total, repeated.len() as u64);
            assert_eq!(top.first[..], want, "{sort:?} match_case={match_case}");
        }
    }
    let aliases = idx.case_fold_aliases();
    let unc = idx.unique_name_count();
    let mut canon = std::collections::HashMap::<Vec<u8>, Vec<u32>>::new();
    for nid in 0..unc {
        let folded = idx.name_bytes_by_id(nid).to_ascii_lowercase();
        canon.entry(folded).or_default().push(nid);
    }
    let mut pairs = Vec::new();
    for same in canon.values() {
        for &nid in same {
            assert_eq!(aliases.canonical_of(nid), same[0]);
            assert_eq!(aliases.has_alias_bit(nid), same.len() > 1);
        }
        assert_eq!(aliases.aliases_of(same[0]).collect::<Vec<_>>(), same[1..]);
        pairs.extend(same[1..].iter().map(|&nid| (nid, same[0])));
    }
    pairs.sort_unstable();
    assert_eq!(aliases.iter_canon_pairs().collect::<Vec<_>>(), pairs);
    let sk: Vec<u32> = (0..unc)
        .filter(|&n| crate::query::has_unicode_sk(idx.name_bytes_by_id(n)))
        .collect();
    assert_eq!(idx.unicode_sk_name_ids(), sk);
    assert!(idx.has_folded_ascii_ext("rs") && !idx.has_folded_ascii_ext("txt"));
}

#[test]
fn a_new_index_file_holds_its_name_tables() {
    let (idx, dir) = large_index("tables_embedded");
    assert!(idx.unique_name_count() > 16_384);
    for sort in ALL_SORTS {
        assert!(idx.known_name_dupe_top(sort, false).is_some());
    }
    check_name_tables(&idx);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

    let bare = dir.join("bare.zfn");
    std::fs::write(&bare, without_name_tables(&idx.path)).unwrap();
    let bare = MmapIndex::open(&bare).unwrap();
    assert!(bare.known_name_dupe_top(SortBy::NameAsc, false).is_none());
    check_name_tables(&bare);

    idx.release_cold_pages();
    idx.release_pages();
    check_name_tables(&idx);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_small_index_without_name_tables_gets_no_extra_file() {
    let files = [("a.rs", 1, 1), ("A.rs", 2, 2), ("b.rs", 3, 3)];
    let tree = mk_dir("/vroot", 1, &files, vec![]);
    let (live, dir) = build_root_live("tables_small", "/vroot", tree);
    let bare = dir.join("bare.zfn");
    std::fs::write(&bare, without_name_tables(&live.snapshot_base().path)).unwrap();
    let bare = MmapIndex::open(&bare).unwrap();
    bare.warm_case_fold_aliases();
    let opts = SearchOptions::default();
    for _ in 0..3 {
        let found = execute_mmap_search(&bare, &ParsedQuery::parse("dupe:"), &opts);
        assert_eq!(found.total_matches, 2);
    }
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn name_tables_beside_an_older_index_file_are_written_checked_and_replaced() {
    let (idx, dir) = large_index("tables_sidecar");
    let path = dir.join("old.zfn");
    std::fs::write(&path, without_name_tables(&idx.path)).unwrap();
    let sidecar = dir.join("old.zfn.cfold");
    let pq = ParsedQuery::parse("dupe:");
    let opts = SearchOptions::default();
    let want = execute_mmap_search(&idx, &pq, &opts);
    let search = || {
        let old = MmapIndex::open(&path).unwrap();
        let had_tables = old.known_name_dupe_top(SortBy::NameAsc, false).is_some();
        let got = execute_mmap_search(&old, &pq, &opts);
        assert_eq!(got.total_matches, want.total_matches);
        let paths =
            |r: &SearchResponse| -> Vec<String> { r.hits.iter().map(|h| h.path.clone()).collect() };
        assert_eq!(paths(&got), paths(&want));
        (old, had_tables)
    };
    let files = || std::fs::read_dir(&dir).unwrap().count();

    execute_mmap_search(
        &MmapIndex::open(&path).unwrap(),
        &ParsedQuery::parse("only"),
        &opts,
    );
    assert!(!sidecar.exists());
    assert!(!search().1);
    assert_eq!(files(), 3);
    let good = std::fs::read(&sidecar).unwrap();
    let (old, had_tables) = search();
    assert!(had_tables);
    check_name_tables(&old);
    drop(old);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&sidecar).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let hdr_len = std::mem::size_of::<crate::format::NameTablesHeader>();
    let mut bad_header: Vec<Vec<u8>> = [0, 1, 8, 79, 80, good.len() / 2, good.len() - 8]
        .into_iter()
        .map(|n| good[..n].to_vec())
        .collect();
    for at in (0..hdr_len).step_by(7) {
        let mut b = good.clone();
        b[at] ^= 0x41;
        bad_header.push(b);
    }
    bad_header.push([&good[..], &[0; 8]].concat());
    bad_header.push(vec![0xFF; good.len()]);
    for bytes in bad_header {
        std::fs::remove_file(&sidecar).unwrap();
        std::fs::write(&sidecar, &bytes).unwrap();
        assert!(!search().1);
        assert!(std::fs::read(&sidecar).unwrap() == good);
    }
    for at in (hdr_len..good.len()).step_by((good.len() - hdr_len).max(1) / 20 + 1) {
        let mut b = good.clone();
        b[at] ^= 0x41;
        std::fs::remove_file(&sidecar).unwrap();
        std::fs::write(&sidecar, &b).unwrap();
        let opened = MmapIndex::open(&path).unwrap();
        assert!(!opened.verify_body_checksum());
        drop(opened);
    }
    std::fs::remove_file(&sidecar).unwrap();
    std::fs::write(&sidecar, &good).unwrap();
    assert!(MmapIndex::open(&path).unwrap().verify_body_checksum());
    assert_eq!(files(), 3);

    std::fs::remove_file(&sidecar).unwrap();
    let shared = std::sync::Arc::new(MmapIndex::open(&path).unwrap());
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(6));
    let handles: Vec<_> = (0..6)
        .map(|_| {
            let s = std::sync::Arc::clone(&shared);
            let b = std::sync::Arc::clone(&barrier);
            std::thread::spawn(move || {
                b.wait();
                let _ = s.case_fold_aliases();
                s.known_name_dupe_top(SortBy::NameAsc, false).is_some()
            })
        })
        .collect();
    for h in handles {
        assert!(h.join().unwrap());
    }
    assert!(sidecar.exists());
    drop(shared);

    let tree = mk_dir("/vroot", 1, &[("x", 1, 1)], vec![]);
    build_and_write_index(vec![scanned_root("/vroot", tree)], &path).unwrap();
    assert!(!sidecar.exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn damaged_name_tables_in_an_index_file_are_ignored() {
    let (idx, dir) = large_index("tables_damaged");
    let good = std::fs::read(&idx.path).unwrap();
    let start = without_name_tables(&idx.path).len();
    let hdr_end = start + std::mem::size_of::<crate::format::NameTablesHeader>();
    let foot_start = good.len() - 16;
    let pq = ParsedQuery::parse("dupe:");
    let opts = SearchOptions::default();
    let want = execute_mmap_search(&idx, &pq, &opts).total_matches;
    let path = dir.join("bad.zfn");
    let check = |bytes: &[u8]| {
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(dir.join("bad.zfn.cfold"));
        std::fs::write(&path, bytes).unwrap();
        let bad = MmapIndex::open(&path).unwrap();
        assert!(!bad.has_embedded_name_tables());
        assert!(bad.known_name_dupe_top(SortBy::SizeDesc, true).is_none());
        assert_eq!(execute_mmap_search(&bad, &pq, &opts).total_matches, want);
    };
    for at in (start..hdr_end).step_by(7).chain(foot_start..good.len()) {
        let mut b = good.clone();
        b[at] ^= 0x10;
        check(&b);
    }
    for at in (hdr_end..foot_start).step_by((foot_start - hdr_end).max(1) / 20 + 1) {
        let mut b = good.clone();
        b[at] ^= 0x10;
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, &b).unwrap();
        let bad = MmapIndex::open(&path).unwrap();
        assert!(!bad.verify_body_checksum());
    }
    for cut in [1, 8, 16, 17, 4_096] {
        check(&good[..good.len() - cut]);
    }
    for offset in [
        0,
        4,
        start as u64 + 8,
        good.len() as u64,
        u64::MAX,
        u64::MAX - 7,
    ] {
        let mut b = good.clone();
        let foot = b.len() - 16;
        b[foot..foot + 8].copy_from_slice(&offset.to_le_bytes());
        check(&b);
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn dupes_work_where_the_name_tables_cannot_be_written() {
    use std::os::unix::fs::PermissionsExt;
    let (idx, dir) = large_index("tables_readonly");
    let locked = dir.join("locked");
    std::fs::create_dir(&locked).unwrap();
    let path = locked.join("old.zfn");
    std::fs::write(&path, without_name_tables(&idx.path)).unwrap();
    let mode = |m| std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(m));
    mode(0o500).unwrap();
    let old = MmapIndex::open(&path).unwrap();
    for _ in 0..3 {
        let (pq, opts) = (ParsedQuery::parse("dupe:"), SearchOptions::default());
        let want = execute_mmap_search(&idx, &pq, &opts).total_matches;
        assert_eq!(execute_mmap_search(&old, &pq, &opts).total_matches, want);
    }
    if unsafe { libc::geteuid() } != 0 {
        assert_eq!(std::fs::read_dir(&locked).unwrap().count(), 1);
    }
    check_name_tables(&old);
    mode(0o700).unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn zfncfld2_sizedupe_and_dmdupe_exact_parity_across_sorts_and_live_delta() {
    let dir = crate::TestScratchDir::new("zf-cfold2", "parity");
    let root = dir.join("root");
    std::fs::create_dir_all(root.join("grp")).unwrap();
    std::fs::create_dir_all(root.join("sub")).unwrap();

    let set_mtime = |p: &std::path::Path, sec: i64| {
        #[cfg(unix)]
        unsafe {
            let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).unwrap();
            let ts = [
                libc::timespec {
                    tv_sec: sec as _,
                    tv_nsec: 0,
                },
                libc::timespec {
                    tv_sec: sec as _,
                    tv_nsec: 0,
                },
            ];
            assert_eq!(
                libc::utimensat(libc::AT_FDCWD, c.as_ptr(), ts.as_ptr(), 0),
                0
            );
        }
        #[cfg(not(unix))]
        let _ = (p, sec);
    };

    let specs: &[(&str, usize, i64)] = &[
        ("singleton.bin", 111, 1_700_000_101),
        ("pair_a.log", 222, 1_700_000_202),
        ("pair_b.dat", 222, 1_700_000_202),
        ("triple_1.log", 333, 1_700_000_303),
        ("triple_2.log", 333, 1_700_000_303),
        ("grp/triple_3.bin", 333, 1_700_000_303),
        ("sub/drop_a.bin", 444, 1_700_000_404),
        ("sub/drop_b.bin", 444, 1_700_000_404),
        ("empty_1.txt", 0, 1_700_000_505),
        ("empty_2.txt", 0, 1_700_000_606),
    ];
    for &(rel, sz, mt) in specs {
        let p = root.join(rel);
        std::fs::write(&p, vec![b'x'; sz]).unwrap();
        set_mtime(&p, mt);
    }
    set_mtime(&root.join("grp"), 1_700_000_707);
    set_mtime(&root.join("sub"), 1_700_000_707);
    set_mtime(&root, 1_700_000_808);

    let idx_with = dir.join("with.zfn");
    let idx_raw = dir.join("raw.zfn");
    crate::index::build_index_with_logging(std::slice::from_ref(&root), Some(&idx_with), false)
        .unwrap();
    let mmap_with = MmapIndex::open(&idx_with).unwrap();
    std::fs::write(&idx_raw, without_name_tables(&idx_with)).unwrap();
    let mmap_raw = MmapIndex::open(&idx_raw).unwrap();
    mmap_raw.set_col_dupes_disabled(true);
    assert!(mmap_with.known_col_dupes(false).is_some());
    assert!(mmap_with.known_col_dupes(true).is_some());
    assert!(mmap_raw.known_col_dupes(false).is_none());
    assert!(mmap_raw.known_col_dupes(true).is_none());

    let all_sorts = [
        SortBy::Relevance,
        SortBy::NameAsc,
        SortBy::NameDesc,
        SortBy::PathAsc,
        SortBy::PathDesc,
        SortBy::SizeDesc,
        SortBy::SizeAsc,
        SortBy::ModifiedDesc,
        SortBy::ModifiedAsc,
    ];
    let queries = [
        "sizedupe:",
        "!sizedupe:",
        "dmdupe:",
        "!dmdupe:",
        "ext:log sizedupe:",
    ];

    let assert_all_match = |live_fast: &LiveIndex, live_oracle: &LiveIndex| {
        for q in queries {
            let pq = ParsedQuery::parse(q);
            for sort in all_sorts {
                for (limit, offset) in [(100, 0), (3, 0), (3, 2)] {
                    let opts = SearchOptions {
                        sort,
                        limit,
                        offset,
                        include_hidden: true,
                        ..Default::default()
                    };
                    let fast = execute_live_search(live_fast, &pq, &opts);
                    let want = execute_live_search(live_oracle, &pq, &opts);
                    assert!(
                        live_oracle.snapshot_base().known_col_dupes(false).is_none()
                            && live_oracle.snapshot_base().known_col_dupes(true).is_none(),
                        "oracle must stay on the slow non-table DupeScan path across all queries"
                    );
                    let norm = |r: &SearchResponse| -> Vec<(String, u64, i64, bool)> {
                        r.hits
                            .iter()
                            .map(|h| (h.path.clone(), h.size, h.mtime_sec, h.is_dir))
                            .collect()
                    };
                    assert_eq!(
                        (fast.total_matches, norm(&fast)),
                        (want.total_matches, norm(&want)),
                        "mismatch on query={q} sort={sort:?} limit={limit} offset={offset}"
                    );
                }
            }
        }
    };

    let live_fast = LiveIndex::new(mmap_with);
    let live_oracle = LiveIndex::new(mmap_raw);
    assert_all_match(&live_fast, &live_oracle);

    std::fs::remove_file(root.join("pair_b.dat")).unwrap();
    live_fast.remove_path(&root.join("pair_b.dat"));
    live_oracle.remove_path(&root.join("pair_b.dat"));
    assert_all_match(&live_fast, &live_oracle);

    std::fs::remove_file(root.join("triple_1.log")).unwrap();
    live_fast.remove_path(&root.join("triple_1.log"));
    live_oracle.remove_path(&root.join("triple_1.log"));
    assert_all_match(&live_fast, &live_oracle);

    std::fs::remove_file(root.join("triple_2.log")).unwrap();
    live_fast.remove_path(&root.join("triple_2.log"));
    live_oracle.remove_path(&root.join("triple_2.log"));
    assert_all_match(&live_fast, &live_oracle);

    let live_p = root.join("live_match.bin");
    std::fs::write(&live_p, vec![b'y'; 111]).unwrap();
    set_mtime(&live_p, 1_700_000_101);
    live_fast.upsert_path(&live_p);
    live_oracle.upsert_path(&live_p);
    assert_all_match(&live_fast, &live_oracle);

    std::fs::write(&live_p, vec![b'z'; 999]).unwrap();
    set_mtime(&live_p, 1_700_000_999);
    live_fast.upsert_path(&live_p);
    live_oracle.upsert_path(&live_p);
    assert_all_match(&live_fast, &live_oracle);

    std::fs::remove_dir_all(root.join("sub")).unwrap();
    live_fast.remove_path(&root.join("sub"));
    live_oracle.remove_path(&root.join("sub"));
    assert_all_match(&live_fast, &live_oracle);
}

#[test]
fn large_filtered_name_dupe_top_k_matches_oracle_across_sorts_and_delta() {
    let dir = crate::test_scratch_dir("zenfind-test", "large_ext_dupe");
    let root = crate::paths::index_path(&dir.join("ws")).into_owned();
    std::fs::create_dir_all(&root).unwrap();
    let r = root.to_string_lossy().to_string();

    // Generate >16,384 `.rs` files in memory via `mk_dir` so `filter_and_bound_dupes_by_name`
    // exercises the parallel `dup_canon_bits` top-K pushdown (`cands.len() >= 16_384`), including
    // case-fold aliases (`dup_NNN.rs` vs `DUP_NNN.rs`)!
    let mut sub_nodes = Vec::with_capacity(34);
    for sub in 0..34u32 {
        let mut files_owned: Vec<(String, u64, i64)> = Vec::with_capacity(520);
        for f in 0..520u32 {
            let fname = if f < 40 {
                if sub % 2 == 0 {
                    format!("dup_{f:03}.rs")
                } else {
                    format!("DUP_{f:03}.rs")
                }
            } else {
                format!("uniq_{sub:02}_{f:03}.rs")
            };
            files_owned.push((fname, 10, 100));
        }
        let refs: Vec<(&str, u64, i64)> = files_owned
            .iter()
            .map(|(n, sz, mt)| (n.as_str(), *sz, *mt))
            .collect();
        sub_nodes.push(mk_dir(&format!("crate_{sub:02}"), 1, &refs, vec![]));
    }
    let tree = mk_dir(&r, 1, &[], sub_nodes);
    let (live, _idx) = build_root_live("large_ext_dupe", &r, tree);

    // Add a live duplicate ahead of `dup_000.rs` (`00_live_dup.rs` x2).
    for k in ["a", "b"] {
        let kd = root.join(format!("live_{k}"));
        std::fs::create_dir_all(&kd).unwrap();
        let p = kd.join("00_live_dup.rs");
        std::fs::write(&p, b"// live\n").unwrap();
        live.upsert_path(&p);
    }

    let expected_dup_total: u64 = 40 * 34 + 2;
    let pq = ParsedQuery::parse("dupe: *.rs");
    for sort in [
        SortBy::Relevance,
        SortBy::NameAsc,
        SortBy::NameDesc,
        SortBy::PathAsc,
        SortBy::SizeDesc,
        SortBy::ModifiedDesc,
    ] {
        let bounded = execute_live_search(
            &live,
            &pq,
            &SearchOptions {
                limit: 20,
                offset: 0,
                sort,
                ..SearchOptions::default()
            },
        );
        let full = execute_live_search(
            &live,
            &pq,
            &SearchOptions {
                limit: 100_000,
                offset: 0,
                sort,
                ..SearchOptions::default()
            },
        );
        assert_eq!(bounded.total_matches, expected_dup_total);
        assert_eq!(full.total_matches, expected_dup_total);
        let b_paths: Vec<&str> = bounded.hits.iter().map(|h| h.path.as_str()).collect();
        let f_paths: Vec<&str> = full.hits.iter().take(20).map(|h| h.path.as_str()).collect();
        assert_eq!(b_paths, f_paths, "mismatch for sort={sort:?}");
    }

    for q_str in ["!dupe: *.rs", "sizedupe: *.rs", "!sizedupe: *.rs"] {
        let q = ParsedQuery::parse(q_str);
        let bounded = execute_live_search(
            &live,
            &q,
            &SearchOptions {
                limit: 20,
                sort: SortBy::SizeDesc,
                ..SearchOptions::default()
            },
        );
        let full = execute_live_search(
            &live,
            &q,
            &SearchOptions {
                limit: 100_000,
                sort: SortBy::SizeDesc,
                ..SearchOptions::default()
            },
        );
        assert_eq!(
            bounded.total_matches, full.total_matches,
            "total mismatch for {q_str}"
        );
        let b_paths: Vec<&str> = bounded.hits.iter().map(|h| h.path.as_str()).collect();
        let f_paths: Vec<&str> = full.hits.iter().take(20).map(|h| h.path.as_str()).collect();
        assert_eq!(b_paths, f_paths, "hits mismatch for {q_str}");
    }

    let count_only = execute_live_search(
        &live,
        &pq,
        &SearchOptions {
            limit: 0,
            ..SearchOptions::default()
        },
    );
    assert_eq!(count_only.total_matches, expected_dup_total);
    assert!(count_only.hits.is_empty());
}
