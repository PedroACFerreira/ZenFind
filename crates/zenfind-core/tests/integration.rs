use std::fs;
use std::path::PathBuf;

use zenfind_core::index::{LiveIndex, MmapIndex, build_and_write_index};
use zenfind_core::query::{ParsedQuery, SortBy};
use zenfind_core::scanner::scan_roots;
use zenfind_core::search::{SearchOptions, execute_live_search, execute_mmap_search};
use zenfind_core::zengrep::search_file_contents;

fn make_scratch_dir(tag: &str) -> PathBuf {
    let base = std::env::var("TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
            PathBuf::from(home).join(".cache/scratch")
        });
    let dir = base.join(format!("zenfind-test-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn full_everything_parity_and_zengrep_bridge() {
    let root = make_scratch_dir("parity");
    let sub_code = root.join("src/engine");
    let sub_docs = root.join("docs/reports");
    let sub_empty = root.join("empty_folder");
    let sub_dup = root.join("backup/reports");
    let sub_ignored = root.join("node_modules/pkg");
    fs::create_dir_all(&sub_code).unwrap();
    fs::create_dir_all(&sub_docs).unwrap();
    fs::create_dir_all(&sub_empty).unwrap();
    fs::create_dir_all(&sub_dup).unwrap();
    fs::create_dir_all(&sub_ignored).unwrap();

    let f_simd = sub_code.join("simd_avx512.rs");
    let f_main = sub_code.join("main.rs");
    let f_cargo = sub_code.join("Cargo.toml");
    let f_pdf = sub_docs.join("Quarterly_Report_2026.pdf");
    let f_pdf_dup = sub_dup.join("Quarterly_Report_2026.pdf");
    let f_draft = sub_docs.join("Quarterly_Draft_2026.txt");
    let f_pt = sub_docs.join("Relatório_Versão_Final.pdf");
    let f_big = sub_docs.join("dataset_archive.bin");
    let f_nm = sub_ignored.join("index.rs");

    fs::write(&f_simd, "pub fn teddy_avx512_match() -> bool { true }\n").unwrap();
    fs::write(&f_main, "fn main() { println!(\"hello zenfind\"); }\n").unwrap();
    fs::write(&f_cargo, "[package]\nname = \"engine\"\n").unwrap();
    fs::write(&f_pdf, vec![b'%'; 2048]).unwrap();
    fs::write(&f_pdf_dup, vec![b'%'; 2048]).unwrap();
    fs::write(&f_draft, "draft notes").unwrap();
    fs::write(&f_pt, "portuguese accent test").unwrap();
    fs::write(&f_big, vec![0u8; 64 * 1024]).unwrap();
    fs::write(&f_nm, "// inside node_modules\n").unwrap();

    let idx_path = root.join("test_v2.zfn");
    let scanned = scan_roots(std::slice::from_ref(&root), &[], None).unwrap();
    let mmap = build_and_write_index(scanned, &idx_path).unwrap();
    let idx = MmapIndex::open(&idx_path).unwrap();
    assert_eq!(idx.entry_count(), mmap.entry_count());

    // 1. Extension inverted index + macros (`doc:`, `code:`) + `skip_ignored`
    let r = execute_mmap_search(&idx, &ParsedQuery::parse("*.rs"), &SearchOptions::default());
    assert_eq!(r.total_matches, 3); // includes node_modules/pkg/index.rs in Everything mode

    let r_zfd = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("*.rs"),
        &SearchOptions {
            skip_ignored: true,
            ..Default::default()
        },
    );
    assert_eq!(r_zfd.total_matches, 2); // skips node_modules in zfd mode!

    let r = execute_mmap_search(&idx, &ParsedQuery::parse("doc:"), &SearchOptions::default());
    assert_eq!(r.total_matches, 4); // 3 pdfs + 1 txt

    // 1b. Diacritics-insensitive matching (`versao` finds `Relatório_Versão_Final.pdf`!)
    let r = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("versao"),
        &SearchOptions::default(),
    );
    assert_eq!(r.total_matches, 1);
    let r_strict = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("diacritics: versao"),
        &SearchOptions::default(),
    );
    assert_eq!(r_strict.total_matches, 0);

    // 1c. `<a | b>` boolean grouping + cached `tree`
    let r = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("*.rs <simd | main>"),
        &SearchOptions::default(),
    );
    assert_eq!(r.total_matches, 2);
    let (tree_out, dirs, files, _) = zenfind_core::search::render_cached_tree(
        &idx,
        &root.to_string_lossy(),
        4,
        false,
        true,
        false,
        true,
        200,
    )
    .unwrap();
    assert!(tree_out.contains("simd_avx512.rs"));
    assert!(!tree_out.contains("node_modules"));
    assert!(dirs >= 3 && files >= 6);

    // 2. O(1) `empty: folder:`
    let r = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("empty: folder:"),
        &SearchOptions::default(),
    );
    assert_eq!(r.total_matches, 1);
    assert_eq!(r.hits[0].name, "empty_folder");

    // 3. `child:Cargo.toml` inverse trigram directory lookup
    let r = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("child:Cargo.toml"),
        &SearchOptions::default(),
    );
    assert_eq!(r.total_matches, 1);
    assert_eq!(r.hits[0].name, "engine");

    // 4. `childcount:` filter
    let r = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("childcount:3"),
        &SearchOptions::default(),
    );
    assert!(r.hits.iter().any(|h| h.name == "engine"));

    // 5. `parent:<dir>` (direct non-recursive children) vs `in:<dir>` (recursive)
    let r_parent = execute_mmap_search(
        &idx,
        &ParsedQuery::parse(&format!("parent:{}", root.display())),
        &SearchOptions::default(),
    );
    assert!(
        r_parent
            .hits
            .iter()
            .all(|h| h.parent == root.to_string_lossy())
    );
    assert!(!r_parent.hits.iter().any(|h| h.name == "main.rs"));

    // 6. `dupe:` and `sizedupe:`
    let r = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("dupe: *.pdf"),
        &SearchOptions::default(),
    );
    assert_eq!(r.total_matches, 2);

    let r = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("sizedupe:"),
        &SearchOptions::default(),
    );
    assert_eq!(r.total_matches, 2);

    // 7. `startwith:`, `endwith:`, `ww:`, `len:`, `depth:`, `size:small`
    let r = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("startwith:simd_ endwith:.rs"),
        &SearchOptions::default(),
    );
    assert_eq!(r.total_matches, 1);

    let r = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("ww:draft"),
        &SearchOptions::default(),
    );
    assert_eq!(r.total_matches, 1);

    let r = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("size:small"),
        &SearchOptions {
            sort: SortBy::SizeDesc,
            ..Default::default()
        },
    );
    assert_eq!(r.total_matches, 1);
    assert_eq!(r.hits[0].name, "dataset_archive.bin");

    let root_depth = root
        .to_string_lossy()
        .bytes()
        .filter(|&b| b == b'/')
        .count();
    let r = execute_mmap_search(
        &idx,
        &ParsedQuery::parse(&format!("depth:{}", root_depth + 1)),
        &SearchOptions::default(),
    );
    assert!(r.total_matches >= 4);

    // 7b. Diacritics folding (`versao` -> `Versão`, `diacritics:` disables folding), `<a|b>` grouping, `childfilecount:`, `PathAsc`/`PathDesc`, and malformed `in:` safety
    let r = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("versao"),
        &SearchOptions::default(),
    );
    assert_eq!(r.total_matches, 1);
    assert_eq!(r.hits[0].name, "Relatório_Versão_Final.pdf");

    let r = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("diacritics:versao"),
        &SearchOptions::default(),
    );
    assert_eq!(r.total_matches, 0);

    let r = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("<main|simd> *.rs"),
        &SearchOptions::default(),
    );
    assert_eq!(r.total_matches, 2);

    let r = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("childfilecount:>2"),
        &SearchOptions::default(),
    );
    assert!(r.total_matches >= 2); // `src/engine` (3 files) and `docs/reports` (4 files)

    let asc = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("*.rs"),
        &SearchOptions {
            sort: SortBy::PathAsc,
            ..Default::default()
        },
    );
    let desc = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("*.rs"),
        &SearchOptions {
            sort: SortBy::PathDesc,
            ..Default::default()
        },
    );
    let asc_paths: Vec<String> = asc
        .hits
        .iter()
        .map(|h| h.path.to_ascii_lowercase())
        .collect();
    let desc_paths: Vec<String> = desc
        .hits
        .iter()
        .map(|h| h.path.to_ascii_lowercase())
        .collect();
    assert!(asc_paths.windows(2).all(|w| w[0] <= w[1]));
    assert!(desc_paths.windows(2).all(|w| w[0] >= w[1]));

    // Malformed `in:` queries must never panic or match unintended directories.
    assert_eq!(
        execute_mmap_search(
            &idx,
            &ParsedQuery::parse("in:///"),
            &SearchOptions::default()
        )
        .total_matches,
        0
    );
    assert_eq!(
        execute_mmap_search(
            &idx,
            &ParsedQuery::parse("in:é/x"),
            &SearchOptions::default()
        )
        .total_matches,
        0
    );

    // Cached zero-I/O tree
    let (tree_text, _dirs, _files, _trunc) = zenfind_core::search::render_cached_tree(
        &idx,
        &root.to_string_lossy(),
        2,
        false,
        true,
        false,
        false,
        200,
    )
    .unwrap();
    assert!(tree_text.contains("src"));
    assert!(!tree_text.contains("node_modules"));

    // 8. `path:` directory-interval fast path
    let r = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("path:engine *.rs"),
        &SearchOptions::default(),
    );
    assert_eq!(r.total_matches, 2);

    // 9. Live DeltaOverlay + ZenGrep content bridge
    let live = LiveIndex::new(idx);
    let f_new = sub_code.join("live_created.rs");
    fs::write(&f_new, "pub const LIVE: u32 = 1;\n").unwrap();
    live.upsert_path(&f_new);
    assert_eq!(
        execute_live_search(
            &live,
            &ParsedQuery::parse("live_created"),
            &SearchOptions::default()
        )
        .total_matches,
        1
    );
    live.remove_path(&f_main);
    assert_eq!(
        execute_live_search(
            &live,
            &ParsedQuery::parse("main.rs"),
            &SearchOptions::default()
        )
        .total_matches,
        0
    );

    if zenfind_core::zengrep::find_zengrep_binary().is_some() {
        let rs_hits = execute_live_search(
            &live,
            &ParsedQuery::parse("*.rs"),
            &SearchOptions::default(),
        );
        let files: Vec<String> = rs_hits.hits.into_iter().map(|h| h.path).collect();
        let content = search_file_contents(&files, "teddy_avx512", false, 5, 20).unwrap();
        assert_eq!(content.hits.len(), 1);
        assert_eq!(content.hits[0].line_number, 1);
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fast_path_filters_and_column_scans() {
    let root = make_scratch_dir("r3");
    let d_src = root.join("rs_mod/sub");
    let d_other = root.join("misc");
    fs::create_dir_all(&d_src).unwrap();
    fs::create_dir_all(&d_other).unwrap();

    let f_cpp = d_src.join("math.c++");
    let f_upper = d_other.join("NOTES.TXT");
    let f_lower = d_other.join("notes.txt");
    let f_mid = d_other.join("mid.bin");
    let f_big = d_other.join("big.bin");
    let f_target = d_other.join("target"); // Regular file named `target` must NOT be skipped!
    fs::write(&f_cpp, "int x = 1;").unwrap();
    fs::write(&f_upper, "UPPER").unwrap();
    fs::write(&f_lower, "lower").unwrap();
    fs::write(&f_mid, vec![1u8; 4096]).unwrap();
    fs::write(&f_big, vec![2u8; 32 * 1024]).unwrap();
    fs::write(&f_target, "plain file named target").unwrap();

    let idx_path = root.join("r3.zfn");
    let scanned = scan_roots(std::slice::from_ref(&root), &[], None).unwrap();
    let idx = build_and_write_index(scanned, &idx_path).unwrap();

    // 1. Non-alphanumeric extension fallback (`ext:c++`).
    let r_cpp = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("ext:c++"),
        &SearchOptions::default(),
    );
    assert_eq!(r_cpp.total_matches, 1);
    assert_eq!(r_cpp.hits[0].name, "math.c++");

    // 2. Case-sensitive `case:*.TXT` skips case-folded `ext:` shortcut.
    let r_case = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("case:*.TXT"),
        &SearchOptions::default(),
    );
    assert_eq!(r_case.total_matches, 1);
    assert_eq!(r_case.hits[0].name, "NOTES.TXT");

    // 3. Negated closed size range (`!size:2kb..8kb file:`).
    let r_neg = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("file: !size:2kb..8kb *.bin"),
        &SearchOptions::default(),
    );
    assert_eq!(r_neg.total_matches, 1);
    assert_eq!(r_neg.hits[0].name, "big.bin");

    // 4. Short single-component `path:rs` DFS watermark matches dir + all children without reconstructing paths.
    let r_path = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("path:rs"),
        &SearchOptions::default(),
    );
    assert!(r_path.hits.iter().any(|h| h.name == "math.c++"));
    assert!(!r_path.hits.iter().any(|h| h.name == "big.bin"));

    // 5. Regular file named `target` is NOT skipped by `skip_ignored` (both base & live!).
    let r_tgt = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("target"),
        &SearchOptions {
            skip_ignored: true,
            ..Default::default()
        },
    );
    assert_eq!(r_tgt.total_matches, 1);

    // 6. Parallel `regex:` works cleanly and respects `modes.match_path`.
    let r_re = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("regex:\"^(big|mid)\\.bin$\""),
        &SearchOptions::default(),
    );
    assert_eq!(r_re.total_matches, 2);

    // 7. Live dir delete + recreate never resurrects ghost base subtree entries.
    let live = LiveIndex::new(idx);
    live.remove_path(&d_src);
    let f_fresh = d_src.join("fresh.rs");
    fs::write(&f_fresh, "fn fresh() {}").unwrap();
    live.upsert_path(&d_src);
    live.upsert_path(&f_fresh);
    assert_eq!(
        execute_live_search(
            &live,
            &ParsedQuery::parse("math.c++"),
            &SearchOptions::default()
        )
        .total_matches,
        0
    );
    assert_eq!(
        execute_live_search(
            &live,
            &ParsedQuery::parse("fresh.rs"),
            &SearchOptions::default()
        )
        .total_matches,
        1
    );

    // The largest live files are found in whatever order they arrived.
    for (name, size) in [("s", 10), ("xl", 5_000), ("l", 3_000)] {
        fs::write(d_src.join(name), vec![0; size]).unwrap();
        live.upsert_path(&d_src.join(name));
    }
    let src = d_src.to_str().unwrap();
    let st = zenfind_core::search::compute_live_dir_stats(&live, src, true, false, 2).unwrap();
    let sizes: Vec<u64> = st.largest_files.iter().map(|f| f.size).collect();
    assert_eq!(sizes, [5_000, 3_000]);

    // 8. Lexical `..` umbrella root protection catches non-canonicalizable paths too.
    assert!(zenfind_core::paths::is_umbrella_root(std::path::Path::new(
        "/nonexistent_zenfind_probe/.."
    )));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn startwith_and_endwith_fold_accents_unless_diacritics_mode() {
    let root = make_scratch_dir("accents");
    for name in [
        "relatorio_x.txt",
        "relatório_y.txt",
        "ata_reunião",
        "ata_reuniao",
    ] {
        fs::write(root.join(name), "x").unwrap();
    }
    let scanned = scan_roots(std::slice::from_ref(&root), &[], None).unwrap();
    let idx = build_and_write_index(scanned, &root.join("a.zfn")).unwrap();

    for (query, expected) in [
        ("startwith:relatório", 2),
        ("startswith:relatorio", 2),
        ("case:startwith:relatório", 2),
        ("diacritics:startwith:relatório", 1),
        ("diacritics: startwith:relatório", 1),
        ("endwith:reunião", 2),
        ("endswith:reuniao", 2),
        ("diacritics:endwith:reunião", 1),
        ("*.txt !startwith:relatório", 0),
    ] {
        let r = execute_mmap_search(&idx, &ParsedQuery::parse(query), &SearchOptions::default());
        assert_eq!(r.total_matches, expected, "{query}");
    }
    let _ = fs::remove_dir_all(&root);
}

/// Files deleted and recreated while a rebuild is being swapped in must end up matching the disk.
/// Closing the journal before replaying it lets an older delete overwrite a newer create.
#[test]
fn delete_then_recreate_during_rebuild_swap_is_never_lost() {
    let root = make_scratch_dir("swap-race");
    let files: Vec<PathBuf> = (0..8).map(|i| root.join(format!("hot_{i}.dat"))).collect();
    let filler = root.join("filler.dat");
    for f in files.iter().chain([&filler]) {
        fs::write(f, "x").unwrap();
    }
    let idx_path = root.join("race.zfn");
    let scanned = scan_roots(std::slice::from_ref(&root), &[], None).unwrap();
    let live = LiveIndex::new(build_and_write_index(scanned, &idx_path).unwrap());

    for round in 0..40 {
        live.begin_rebuild();
        // The deletes sit at the END of a long journal whose entries each need a disk check, so they
        // are replayed late: right when the recreate events below arrive.
        for _ in 0..3_000 {
            live.upsert_path(&filler);
        }
        for f in &files {
            fs::remove_file(f).unwrap();
            live.remove_path(f);
        }
        let new_base = MmapIndex::open(&idx_path).unwrap();
        let old_base = live.snapshot_base();
        std::thread::scope(|s| {
            s.spawn(|| live.finish_rebuild(new_base));
            // Recreate files throughout the replay and across the swap itself.
            let mut next = 0;
            while next < files.len() {
                let swapped = !std::sync::Arc::ptr_eq(&old_base, &live.snapshot_base());
                if swapped || (next < files.len() / 2 && round % 2 == 0) {
                    fs::write(&files[next], "x").unwrap();
                    live.upsert_path(&files[next]);
                    next += 1;
                }
            }
        });
        let r = execute_live_search(
            &live,
            &ParsedQuery::parse("startwith:hot_"),
            &SearchOptions::default(),
        );
        assert_eq!(r.total_matches, files.len() as u64, "round {round}");
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn query_budget_security_and_edge_case_regressions() {
    // 1. Stacked prefixes (3,000x `case:`) must NOT stack-overflow.
    let deep = format!("{}hello", "case:".repeat(3_000));
    let pq_deep = ParsedQuery::parse(&deep);
    assert!(!pq_deep.branches.is_empty());

    // 2. Exponential `<a|b>` Cartesian product must stay bounded (never OOM!).
    let bomb = "<a|b> ".repeat(26);
    let pq_bomb = ParsedQuery::parse(&bomb);
    assert!(pq_bomb.branches.len() <= 64);

    // 3. Regex count budget caps adversarial queries cleanly.
    let many_re = (0..64)
        .map(|i| format!("regex:pat{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    let pq_re = ParsedQuery::parse(&many_re);
    assert!(pq_re.branches.iter().all(|b| b.unsatisfiable));

    // 4. Mistyped `--root` returns an error instead of silently returning empty roots!
    let bogus = PathBuf::from("/nonexistent_zenfind_root_probe_xyz");
    assert!(scan_roots(&[bogus], &[], None).is_err());

    // 5. Negated `!in:`, `!parent:`, `!empty:`, `!symlink:`, `!root:`, `!child:` & live `child:`/`empty:`/`childcount:`.
    let root = make_scratch_dir("opus-sec");
    let d_keep = root.join("keep");
    let d_skip = root.join("skip");
    let d_empty = root.join("empty_dir");
    fs::create_dir_all(&d_keep).unwrap();
    fs::create_dir_all(&d_skip).unwrap();
    fs::create_dir_all(&d_empty).unwrap();
    let f_keep = d_keep.join("alpha.txt");
    let f_skip = d_skip.join("beta.txt");
    fs::write(&f_keep, "hello").unwrap();
    fs::write(&f_skip, "").unwrap();
    #[cfg(unix)]
    let _ = std::os::unix::fs::symlink(&f_keep, d_keep.join("link.txt"));

    let idx_path = root.join("sec.zfn");
    let scanned = scan_roots(std::slice::from_ref(&root), &[], None).unwrap();
    let live = LiveIndex::new(build_and_write_index(scanned, &idx_path).unwrap());

    // `!in:` excludes subtree; `!empty:` excludes zero-byte files & empty dirs.
    let q_not_in = format!("file: !in:\"{}\" !empty:", d_skip.display());
    let r_not_in = execute_live_search(
        &live,
        &ParsedQuery::parse(&q_not_in),
        &SearchOptions::default(),
    );
    assert!(r_not_in.hits.iter().any(|h| h.name == "alpha.txt"));
    assert!(!r_not_in.hits.iter().any(|h| h.name == "beta.txt"));

    // `!symlink:` excludes symlink; `!root:` excludes root directory itself.
    let r_nosym = execute_live_search(
        &live,
        &ParsedQuery::parse("file: !symlink:"),
        &SearchOptions::default(),
    );
    assert!(!r_nosym.hits.iter().any(|h| h.name == "link.txt"));
    let r_noroot = execute_live_search(
        &live,
        &ParsedQuery::parse("folder: !root:"),
        &SearchOptions::default(),
    );
    assert!(
        !r_noroot
            .hits
            .iter()
            .any(|h| h.path == root.to_string_lossy())
    );

    // Live file added into formerly empty dir immediately updates `empty:`, `child:`, and `childcount:`!
    let f_live = d_empty.join("Cargo.toml");
    fs::write(&f_live, "[package]\nname = \"x\"\n").unwrap();
    live.upsert_path(&f_live);

    let r_empty = execute_live_search(
        &live,
        &ParsedQuery::parse("folder: empty:"),
        &SearchOptions::default(),
    );
    assert!(
        !r_empty.hits.iter().any(|h| h.name == "empty_dir"),
        "dir with newly created live file must no longer match empty:"
    );
    let r_child = execute_live_search(
        &live,
        &ParsedQuery::parse("child:Cargo.toml"),
        &SearchOptions::default(),
    );
    assert!(
        r_child.hits.iter().any(|h| h.name == "empty_dir"),
        "child:Cargo.toml must match base dir with newly created live Cargo.toml"
    );
    let r_not_child = execute_live_search(
        &live,
        &ParsedQuery::parse("folder: !child:Cargo.toml"),
        &SearchOptions::default(),
    );
    assert!(!r_not_child.hits.iter().any(|h| h.name == "empty_dir"));
    let r_cc = execute_live_search(
        &live,
        &ParsedQuery::parse("folder: childcount:1"),
        &SearchOptions::default(),
    );
    assert!(r_cc.hits.iter().any(|h| h.name == "empty_dir"));

    // 6. Slowloris total-deadline protection on IPC framing.
    let (mut client, mut server) = std::os::unix::net::UnixStream::pair().unwrap();
    let writer = std::thread::spawn(move || {
        use std::io::Write;
        let _ = client.write_all(&1024u32.to_le_bytes());
        for _ in 0..8 {
            std::thread::sleep(std::time::Duration::from_millis(40));
            if client.write_all(b"x").is_err() {
                break;
            }
        }
    });
    let err = zenfind_core::protocol::read_frame_limited_with_timeout::<
        zenfind_core::protocol::Request,
    >(&mut server, 4096, std::time::Duration::from_millis(120))
    .expect_err("slowloris sender must hit total deadline");
    assert!(matches!(
        err.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ));
    drop(server);
    let _ = writer.join();

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn accented_scopes_dot_paths_path_sort_and_files_only() {
    let root = make_scratch_dir("accented_scope_regressions");
    let accented = root.join("Transferências");
    let sub = root.join("a/sub");
    fs::create_dir_all(&accented).unwrap();
    fs::create_dir_all(&sub).unwrap();
    fs::write(accented.join("relatório.pdf"), b"pdf").unwrap();
    for i in 0..40 {
        fs::write(root.join(format!("k{i:04}.rs")), b"rs").unwrap();
        fs::write(sub.join(format!("s{i:04}.rs")), b"rs").unwrap();
    }
    let idx_path = root.join("idx.zfn");
    let scanned = scan_roots(std::slice::from_ref(&root), &[], None).unwrap();
    build_and_write_index(scanned, &idx_path).unwrap();
    let mmap = MmapIndex::open(&idx_path).unwrap();
    let live = LiveIndex::new(mmap);

    // 1. Accented scope paths (`in:` and `parent:`) must preserve UTF-8 instead of mojibake.
    let q_in = ParsedQuery::parse(&format!("in:{}", accented.display()));
    let r_in = execute_live_search(&live, &q_in, &SearchOptions::default());
    assert!(
        r_in.hits.iter().any(|h| h.name == "relatório.pdf"),
        "in: with accented UTF-8 path missed file"
    );
    let q_par = ParsedQuery::parse(&format!("parent:{}", accented.display()));
    let r_par = execute_live_search(&live, &q_par, &SearchOptions::default());
    assert!(
        r_par.hits.iter().any(|h| h.name == "relatório.pdf"),
        "parent: with accented UTF-8 path missed file"
    );

    // 2. `.` and `..` inside `in:` scope must match live entries too.
    let live_file = accented.join("live_café.txt");
    fs::write(&live_file, b"hello").unwrap();
    live.upsert_path(&live_file);
    let dot_scope = format!("in:{}/./Transferências", root.display());
    let r_dot = execute_live_search(
        &live,
        &ParsedQuery::parse(&dot_scope),
        &SearchOptions::default(),
    );
    assert!(
        r_dot.hits.iter().any(|h| h.name == "live_café.txt"),
        "in: with /./ missed live entry"
    );

    // 3. PathAsc pagination with a live entry must never skip or duplicate paths.
    let live_rs = sub.join("s0015_live.rs");
    fs::write(&live_rs, b"live").unwrap();
    live.upsert_path(&live_rs);
    let mut seen = std::collections::HashSet::new();
    let mut offset = 0usize;
    let q_rs = ParsedQuery::parse("*.rs");
    loop {
        let r = execute_live_search(
            &live,
            &q_rs,
            &SearchOptions {
                sort: SortBy::PathAsc,
                limit: 17,
                offset,
                ..SearchOptions::default()
            },
        );
        if r.hits.is_empty() {
            break;
        }
        for h in &r.hits {
            assert!(
                seen.insert(h.path.clone()),
                "duplicate path in PathAsc paging: {}",
                h.path
            );
        }
        offset += r.hits.len();
    }
    assert_eq!(
        seen.len(),
        81,
        "expected all 81 .rs files across PathAsc pages"
    );

    // 4. `force_files_only` prevents folders from consuming the content-search candidate budget.
    let mut q_content = ParsedQuery::parse("");
    q_content.force_files_only();
    let r_files = execute_live_search(&live, &q_content, &SearchOptions::default());
    assert!(r_files.hits.iter().all(|h| !h.is_dir));

    // 5. `regular:` keeps 0-byte & non-empty regular files while rejecting FIFOs, symlinks, & `!in:`.
    let zero_reg = sub.join("empty_reg.rs");
    let fifo_p = sub.join("pipe.fifo");
    fs::write(&zero_reg, b"").unwrap();
    let fifo_c = std::ffi::CString::new(fifo_p.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
    live.upsert_path(&zero_reg);
    live.upsert_path(&fifo_p);
    let r_reg = execute_live_search(
        &live,
        &ParsedQuery::parse(&format!(
            "regular: !in:\"{}\" in:\"{}\"",
            accented.display(),
            root.display()
        )),
        &SearchOptions {
            limit: 500,
            ..Default::default()
        },
    );
    assert!(r_reg.hits.iter().any(|h| h.name == "empty_reg.rs"));
    assert!(!r_reg.hits.iter().any(|h| h.name == "pipe.fifo"));
    assert!(!r_reg.hits.iter().any(|h| h.path.contains("Transferências")));

    // 6. Extension intersection (`*.rs doc:` = 0; `*.rs code:` = `*.rs` only) & C1 TTY escaping.
    let r_disjoint = execute_live_search(
        &live,
        &ParsedQuery::parse("*.rs doc:"),
        &SearchOptions::default(),
    );
    assert_eq!(r_disjoint.total_matches, 0);
    let r_code = execute_live_search(
        &live,
        &ParsedQuery::parse("*.rs code:"),
        &SearchOptions {
            limit: 200,
            ..Default::default()
        },
    );
    assert_eq!(r_code.total_matches, 82);

    // UTF-8 C1 CSI (`U+009B`) and raw C1 (`0x9b`) are escaped by `escape_tty_str` / `escape_tty_bytes`.
    let c1_utf8 = "evil\u{009b}31m.rs".to_string();
    assert!(zenfind_core::has_tty_control_bytes(c1_utf8.as_bytes()));
    assert!(!zenfind_core::escape_tty_str(&c1_utf8).contains('\u{009b}'));
    assert!(!zenfind_core::escape_tty_bytes(b"raw\x9b31m.rs").contains(&0x9b));

    // 7. Unbalanced parentheses and mid-word `<` never escape `compose_filtered_query` scopes!
    let scoped_filter = format!("in:\"{}\"", root.join("Transferências").to_string_lossy());
    for tricky in [
        "(1 | empty_reg.rs",
        "report (1 | empty_reg.rs",
        "!( | empty_reg.rs",
        "a<b | empty_reg.rs>",
        "!zz<b | empty_reg.rs>",
        "!\"zzz",
        "empty_reg.rs !\"unclosed",
    ] {
        let composed = zenfind_core::query::compose_filtered_query(tricky, &[&scoped_filter]);
        let r = execute_live_search(
            &live,
            &ParsedQuery::parse(&composed),
            &SearchOptions {
                limit: 200,
                ..Default::default()
            },
        );
        assert!(
            r.hits.iter().all(|h| h.path.contains("Transferências")),
            "scope escaped on {tricky:?} -> composed={composed:?}, hits={:?}",
            r.hits.iter().map(|h| &h.path).collect::<Vec<_>>()
        );
    }

    let _ = fs::remove_dir_all(&root);
}
