use std::fs;
use std::path::PathBuf;

use zenfind_core::index::{LiveIndex, MmapIndex, build_and_write_index};
use zenfind_core::paths::{canonicalize, home_dir};
use zenfind_core::query::{ParsedQuery, SortBy};
use zenfind_core::scanner::scan_roots;
use zenfind_core::search::{SearchOptions, execute_live_search, execute_mmap_search};
use zenfind_core::zengrep::search_file_contents;

fn make_scratch_dir(tag: &str) -> PathBuf {
    let base = std::env::var_os("TMPDIR")
        .map_or_else(|| home_dir().unwrap().join(".cache/scratch"), PathBuf::from);
    let dir = base.join(format!("zenfind-test-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    canonicalize(&dir).unwrap()
}

fn build_idx(root: &std::path::Path, name: &str) -> MmapIndex {
    let scanned = scan_roots(std::slice::from_ref(&root.to_path_buf()), &[], None).unwrap();
    build_and_write_index(scanned, &root.join(name)).unwrap()
}

fn q_mmap(idx: &MmapIndex, q: &str) -> zenfind_core::search::SearchResponse {
    execute_mmap_search(idx, &ParsedQuery::parse(q), &SearchOptions::default())
}

fn q_mmap_opts(
    idx: &MmapIndex,
    q: &str,
    opts: &SearchOptions,
) -> zenfind_core::search::SearchResponse {
    execute_mmap_search(idx, &ParsedQuery::parse(q), opts)
}

fn q_live(live: &LiveIndex, q: &str) -> zenfind_core::search::SearchResponse {
    execute_live_search(live, &ParsedQuery::parse(q), &SearchOptions::default())
}

fn q_live_limit(live: &LiveIndex, q: &str, limit: usize) -> zenfind_core::search::SearchResponse {
    execute_live_search(
        live,
        &ParsedQuery::parse(q),
        &SearchOptions {
            limit,
            ..Default::default()
        },
    )
}

#[test]
fn full_everything_parity_and_zengrep_bridge() {
    let root = make_scratch_dir("parity");
    let sub_code = root.join("src/engine");
    let sub_docs = root.join("docs/reports");
    let sub_empty = root.join("empty_folder");
    let sub_dup = root.join("backup/reports");
    let sub_ignored = root.join("node_modules/pkg");
    for d in [&sub_code, &sub_docs, &sub_empty, &sub_dup, &sub_ignored] {
        fs::create_dir_all(d).unwrap();
    }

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
    let mmap = build_idx(&root, "test_v2.zfn");
    let idx = MmapIndex::open(&idx_path).unwrap();
    assert_eq!(idx.entry_count(), mmap.entry_count());

    // 1. Extension inverted index + macros (`doc:`, `code:`) + `skip_ignored`
    assert_eq!(q_mmap(&idx, "*.rs").total_matches, 3); // includes node_modules/pkg/index.rs in Everything mode
    let r_zfd = q_mmap_opts(
        &idx,
        "*.rs",
        &SearchOptions {
            skip_ignored: true,
            ..Default::default()
        },
    );
    assert_eq!(r_zfd.total_matches, 2); // skips node_modules in zfd mode!
    assert_eq!(q_mmap(&idx, "doc:").total_matches, 4); // 3 pdfs + 1 txt

    // 1b. Diacritics-insensitive matching (`versao` finds `Relatório_Versão_Final.pdf`!)
    assert_eq!(q_mmap(&idx, "versao").total_matches, 1);
    assert_eq!(q_mmap(&idx, "diacritics: versao").total_matches, 0);

    // 1c. `<a | b>` boolean grouping + cached `tree`
    assert_eq!(q_mmap(&idx, "*.rs <simd | main>").total_matches, 2);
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
    let r = q_mmap(&idx, "empty: folder:");
    assert_eq!(r.total_matches, 1);
    assert_eq!(r.hits[0].name, "empty_folder");

    // 3. `child:Cargo.toml` inverse trigram directory lookup
    let r = q_mmap(&idx, "child:Cargo.toml");
    assert_eq!(r.total_matches, 1);
    assert_eq!(r.hits[0].name, "engine");

    // 4. `childcount:` filter
    assert!(
        q_mmap(&idx, "childcount:3")
            .hits
            .iter()
            .any(|h| h.name == "engine")
    );

    // 5. `parent:<dir>` (direct non-recursive children) vs `in:<dir>` (recursive)
    let r_parent = q_mmap(&idx, &format!("parent:{}", root.display()));
    assert!(
        r_parent
            .hits
            .iter()
            .all(|h| h.parent == root.to_string_lossy())
    );
    assert!(!r_parent.hits.iter().any(|h| h.name == "main.rs"));

    // 6. `dupe:` and `sizedupe:`
    assert_eq!(q_mmap(&idx, "dupe: *.pdf").total_matches, 2);
    assert_eq!(q_mmap(&idx, "sizedupe:").total_matches, 2);

    // 7. `startwith:`, `endwith:`, `ww:`, `len:`, `depth:`, `size:small`
    assert_eq!(q_mmap(&idx, "startwith:simd_ endwith:.rs").total_matches, 1);
    assert_eq!(q_mmap(&idx, "ww:draft").total_matches, 1);

    let r = q_mmap_opts(
        &idx,
        "size:small",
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
    assert!(q_mmap(&idx, &format!("depth:{}", root_depth + 1)).total_matches >= 4);

    // 7b. Diacritics folding (`versao` -> `Versão`, `diacritics:` disables folding), `<a|b>` grouping, `childfilecount:`, `PathAsc`/`PathDesc`, and malformed `in:` safety
    let r = q_mmap(&idx, "versao");
    assert_eq!(r.total_matches, 1);
    assert_eq!(r.hits[0].name, "Relatório_Versão_Final.pdf");
    assert_eq!(q_mmap(&idx, "diacritics:versao").total_matches, 0);
    assert_eq!(q_mmap(&idx, "<main|simd> *.rs").total_matches, 2);
    assert!(q_mmap(&idx, "childfilecount:>2").total_matches >= 2); // `src/engine` (3 files) and `docs/reports` (4 files)

    let sorted_paths = |sort: SortBy| -> Vec<String> {
        q_mmap_opts(
            &idx,
            "*.rs",
            &SearchOptions {
                sort,
                ..Default::default()
            },
        )
        .hits
        .into_iter()
        .map(|h| h.path.to_ascii_lowercase())
        .collect()
    };
    assert!(
        sorted_paths(SortBy::PathAsc)
            .windows(2)
            .all(|w| w[0] <= w[1])
    );
    assert!(
        sorted_paths(SortBy::PathDesc)
            .windows(2)
            .all(|w| w[0] >= w[1])
    );

    // Malformed `in:` queries must never panic or match unintended directories.
    assert_eq!(q_mmap(&idx, "in:///").total_matches, 0);
    assert_eq!(q_mmap(&idx, "in:é/x").total_matches, 0);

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
    assert_eq!(q_mmap(&idx, "path:engine *.rs").total_matches, 2);

    // 9. Live DeltaOverlay + ZenGrep content bridge
    let live = LiveIndex::new(idx);
    let f_new = sub_code.join("live_created.rs");
    fs::write(&f_new, "pub const LIVE: u32 = 1;\n").unwrap();
    live.upsert_path(&f_new);
    assert_eq!(q_live(&live, "live_created").total_matches, 1);
    live.remove_path(&f_main);
    assert_eq!(q_live(&live, "main.rs").total_matches, 0);

    if zenfind_core::zengrep::find_zengrep_binary().is_some() {
        let files: Vec<String> = q_live(&live, "*.rs")
            .hits
            .into_iter()
            .map(|h| h.path)
            .collect();
        let content = search_file_contents(&files, "teddy_avx512", false, 5, 20).unwrap();
        assert_eq!(content.hits.len(), 1);
        assert_eq!(content.hits[0].line_number, 1);
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fast_path_filters_and_column_scans() {
    let root = make_scratch_dir("r3");
    let d_src = root.join("zq_mod/sub");
    let d_other = root.join("misc");
    fs::create_dir_all(&d_src).unwrap();
    fs::create_dir_all(&d_other).unwrap();

    fs::write(d_src.join("math.c++"), "int x = 1;").unwrap();
    fs::write(d_other.join("NOTES.TXT"), "UPPER").unwrap();
    fs::write(d_other.join("notes.txt"), "lower").unwrap();
    fs::write(d_other.join("mid.bin"), vec![1u8; 4096]).unwrap();
    fs::write(d_other.join("big.bin"), vec![2u8; 32 * 1024]).unwrap();
    fs::write(d_other.join("target"), "plain file named target").unwrap(); // Regular file named `target` must NOT be skipped!

    let idx = build_idx(&root, "r3.zfn");

    // 1–3. Non-alphanumeric ext fallback, case-sensitive `case:*.TXT`, negated closed size range.
    for (q, want_name) in [
        ("ext:c++", "math.c++"),
        ("case:*.TXT", "NOTES.TXT"),
        ("file: !size:2kb..8kb *.bin", "big.bin"),
    ] {
        let r = q_mmap(&idx, q);
        assert_eq!(r.total_matches, 1, "{q}");
        assert_eq!(r.hits[0].name, want_name, "{q}");
    }

    // 4. Short single-component `path:zq` DFS watermark matches dir + all children without reconstructing paths.
    let r_path = q_mmap(&idx, "path:zq");
    assert!(r_path.hits.iter().any(|h| h.name == "math.c++"));
    assert!(!r_path.hits.iter().any(|h| h.name == "big.bin"));

    // 5. Regular file named `target` is NOT skipped by `skip_ignored` (both base & live!).
    let r_tgt = q_mmap_opts(
        &idx,
        "target",
        &SearchOptions {
            skip_ignored: true,
            ..Default::default()
        },
    );
    assert_eq!(r_tgt.total_matches, 1);

    // 6. Parallel `regex:` works cleanly and respects `modes.match_path`.
    assert_eq!(q_mmap(&idx, "regex:\"^(big|mid)\\.bin$\"").total_matches, 2);

    // 7. Live dir delete + recreate never resurrects ghost base subtree entries.
    let live = LiveIndex::new(idx);
    live.remove_path(&d_src);
    let f_fresh = d_src.join("fresh.rs");
    fs::write(&f_fresh, "fn fresh() {}").unwrap();
    live.upsert_path(&d_src);
    live.upsert_path(&f_fresh);
    assert_eq!(q_live(&live, "math.c++").total_matches, 0);
    assert_eq!(q_live(&live, "fresh.rs").total_matches, 1);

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
    for d in [&d_keep, &d_skip, &d_empty] {
        fs::create_dir_all(d).unwrap();
    }
    let f_keep = d_keep.join("alpha.txt");
    let f_skip = d_skip.join("beta.txt");
    fs::write(&f_keep, "hello").unwrap();
    fs::write(&f_skip, "").unwrap();
    #[cfg(unix)]
    let _ = std::os::unix::fs::symlink(&f_keep, d_keep.join("link.txt"));

    let live = LiveIndex::new(build_idx(&root, "sec.zfn"));

    // `!in:` excludes subtree; `!empty:` excludes zero-byte files & empty dirs.
    let r_not_in = q_live(
        &live,
        &format!("file: !in:\"{}\" !empty:", d_skip.display()),
    );
    assert!(r_not_in.hits.iter().any(|h| h.name == "alpha.txt"));
    assert!(!r_not_in.hits.iter().any(|h| h.name == "beta.txt"));

    // `!symlink:` excludes symlink; `!root:` excludes root directory itself.
    assert!(
        !q_live(&live, "file: !symlink:")
            .hits
            .iter()
            .any(|h| h.name == "link.txt")
    );
    assert!(
        !q_live(&live, "folder: !root:")
            .hits
            .iter()
            .any(|h| h.path == root.to_string_lossy())
    );

    // Live file added into formerly empty dir immediately updates `empty:`, `child:`, and `childcount:`!
    let f_live = d_empty.join("Cargo.toml");
    fs::write(&f_live, "[package]\nname = \"x\"\n").unwrap();
    live.upsert_path(&f_live);

    assert!(
        !q_live(&live, "folder: empty:")
            .hits
            .iter()
            .any(|h| h.name == "empty_dir"),
        "dir with newly created live file must no longer match empty:"
    );
    assert!(
        q_live(&live, "child:Cargo.toml")
            .hits
            .iter()
            .any(|h| h.name == "empty_dir"),
        "child:Cargo.toml must match base dir with newly created live Cargo.toml"
    );
    assert!(
        !q_live(&live, "folder: !child:Cargo.toml")
            .hits
            .iter()
            .any(|h| h.name == "empty_dir")
    );
    assert!(
        q_live(&live, "folder: childcount:1")
            .hits
            .iter()
            .any(|h| h.name == "empty_dir")
    );

    // 6. Slowloris total-deadline protection on IPC framing.
    #[cfg(unix)]
    {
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
    }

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
    for prefix in ["in", "parent"] {
        let r = q_live(&live, &format!("{prefix}:{}", accented.display()));
        assert!(
            r.hits.iter().any(|h| h.name == "relatório.pdf"),
            "{prefix}: with accented UTF-8 path missed file"
        );
    }

    // 2. `.` and `..` inside `in:` scope must match live entries too.
    let live_file = accented.join("live_café.txt");
    fs::write(&live_file, b"hello").unwrap();
    live.upsert_path(&live_file);
    let r_dot = q_live(&live, &format!("in:{}/./Transferências", root.display()));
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
    #[cfg(unix)]
    {
        let fifo_c = std::ffi::CString::new(fifo_p.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
    }
    live.upsert_path(&zero_reg);
    live.upsert_path(&fifo_p);
    let r_reg = q_live_limit(
        &live,
        &format!(
            "regular: !in:\"{}\" in:\"{}\"",
            accented.display(),
            root.display()
        ),
        500,
    );
    assert!(r_reg.hits.iter().any(|h| h.name == "empty_reg.rs"));
    assert!(!r_reg.hits.iter().any(|h| h.name == "pipe.fifo"));
    assert!(!r_reg.hits.iter().any(|h| h.path.contains("Transferências")));

    // 6. Extension intersection (`*.rs doc:` = 0; `*.rs code:` = `*.rs` only) & C1 TTY escaping.
    assert_eq!(q_live(&live, "*.rs doc:").total_matches, 0);
    assert_eq!(q_live_limit(&live, "*.rs code:", 200).total_matches, 82);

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
        let r = q_live_limit(&live, &composed, 200);
        assert!(
            r.hits.iter().all(|h| h.path.contains("Transferências")),
            "scope escaped on {tricky:?} -> composed={composed:?}, hits={:?}",
            r.hits.iter().map(|h| &h.path).collect::<Vec<_>>()
        );
    }

    // 8. `dir:<name>` finds matching folders, and `indir:<name>` / `under:<name>` / `!indir:<name>`
    // filter entries strictly inside matching directory names without requiring full paths.
    let r_dir = q_live(&live, "dir:Transferencias");
    assert!(
        r_dir.total_matches >= 1
            && r_dir
                .hits
                .iter()
                .all(|h| h.is_dir && h.name == "Transferências"),
        "dir:Transferencias failed: {:?}",
        r_dir.hits
    );
    let r_indir = q_live_limit(&live, "indir:Transferencias", 200);
    assert!(
        r_indir.total_matches >= 1
            && r_indir
                .hits
                .iter()
                .all(|h| h.path.contains("/Transferências/")),
        "indir:Transferencias failed: {:?}",
        r_indir.hits
    );
    let r_not_indir = q_live_limit(&live, "!indir:Transferencias *.rs", 200);
    assert!(
        r_not_indir
            .hits
            .iter()
            .all(|h| !h.path.contains("/Transferências/")),
        "!indir:Transferencias leaked: {:?}",
        r_not_indir.hits
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn default_flags_zone_map_pure_range_ext_and_child_deletion_parity() {
    let root = make_scratch_dir("default-fastpaths");
    let visible_dir = root.join("src/core");
    let hidden_dir = root.join(".secret/sub");
    let ignored_dir = root.join("node_modules/pkg");
    let child_keep = root.join("crates/alpha");
    let child_gone = root.join("crates/beta");
    let empty_vis = root.join("empty_visible");
    let empty_ign = root.join("target/empty_ignored");
    for d in [
        &visible_dir,
        &hidden_dir,
        &ignored_dir,
        &child_keep,
        &child_gone,
        &empty_vis,
        &empty_ign,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    fs::write(visible_dir.join("main.rs"), vec![b'x'; 4_096]).unwrap();
    fs::write(visible_dir.join(".dotfile.rs"), vec![b'x'; 4_096]).unwrap();
    fs::write(hidden_dir.join("leak.rs"), vec![b'x'; 4_096]).unwrap();
    fs::write(ignored_dir.join("bundle.rs"), vec![b'x'; 4_096]).unwrap();
    fs::write(child_keep.join("Cargo.toml"), b"[package]\nname = \"a\"\n").unwrap();
    let gone_toml = child_gone.join("Cargo.toml");
    fs::write(&gone_toml, b"[package]\nname = \"b\"\n").unwrap();

    let idx_path = root.join("test.zfn");
    let scanned = scan_roots(std::slice::from_ref(&root), &[], None).unwrap();
    build_and_write_index(scanned, &idx_path).unwrap();

    // Verify `read_header_meta` matches `MmapIndex::open` without mmapping.
    let (hdr, fsize) = MmapIndex::read_header_meta(&idx_path).unwrap();
    let mmap = MmapIndex::open(&idx_path).unwrap();
    assert_eq!(hdr.entry_count, mmap.header().entry_count);
    assert_eq!(fsize, mmap.file_size_bytes());

    let live = LiveIndex::new(mmap);
    // Delete `beta/Cargo.toml` in the live delta so `child:Cargo.toml` must reject `beta`!
    fs::remove_file(&gone_toml).unwrap();
    live.remove_path(&gone_toml);

    let default_opts = SearchOptions {
        sort: SortBy::Relevance,
        limit: 200,
        offset: 0,
        include_hidden: false,
        skip_ignored: true,
    };

    for q in [
        "dm:today",
        "size:>1kb",
        "dm:today size:>1kb",
        "*.rs",
        "*.rs size:>1kb",
        "path:src",
        "indir:src",
        "empty:",
        "child:Cargo.toml",
    ] {
        let r = execute_live_search(&live, &ParsedQuery::parse(q), &default_opts);
        for hit in &r.hits {
            assert!(
                !hit.path.contains("/.secret")
                    && !hit.name.starts_with('.')
                    && !hit.path.contains("/node_modules")
                    && !hit.path.contains("/target"),
                "hidden or ignored entry leaked on query {q:?}: {:?}",
                hit.path
            );
        }
        if q == "child:Cargo.toml" {
            assert_eq!(
                r.total_matches, 1,
                "deleted child leaked on {q:?}: {:?}",
                r.hits
            );
            assert!(r.hits[0].path.ends_with("/crates/alpha"));
        } else {
            assert!(r.total_matches >= 1, "expected visible match for {q:?}");
        }
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn path_watermarks_and_streaming_dupes_preserve_exact_parity() {
    let root = make_scratch_dir("watermarks_and_dupes");
    let src_dir = root.join("proj/src");
    let spec_sub = root.join("proj/src/spec_ fixtures");
    let nm_dir = root.join("proj/node_modules/pkg");
    let cache_dir = root.join(".cache/blobs");
    for d in [&src_dir, &spec_sub, &nm_dir, &cache_dir] {
        fs::create_dir_all(d).unwrap();
    }

    fs::write(src_dir.join("alpha.rs"), vec![b'a'; 128]).unwrap();
    fs::write(src_dir.join("beta.rs"), vec![b'b'; 128]).unwrap();
    fs::write(spec_sub.join("alpha_spec.rs"), vec![b't'; 64]).unwrap();
    fs::write(nm_dir.join("alpha.rs"), vec![b'n'; 256]).unwrap();
    fs::write(cache_dir.join("cached.bin"), vec![b'c'; 512]).unwrap();

    let idx_path = root.join("wm.zfn");
    let scanned = scan_roots(std::slice::from_ref(&root), &[], None).unwrap();
    build_and_write_index(scanned, &idx_path).unwrap();

    let live = LiveIndex::new(MmapIndex::open(&idx_path).unwrap());
    fs::remove_file(nm_dir.join("alpha.rs")).unwrap();
    live.remove_path(&nm_dir.join("alpha.rs"));
    let live_dup = src_dir.join("fresh_512.bin");
    fs::write(&live_dup, vec![b'f'; 512]).unwrap();
    live.upsert_path(&live_dup);

    let full_opts = SearchOptions {
        sort: SortBy::PathAsc,
        limit: 200,
        offset: 0,
        include_hidden: true,
        skip_ignored: false,
    };

    let r_neg_nm = execute_live_search(
        &live,
        &ParsedQuery::parse("!path:/node_modules/ regular:"),
        &full_opts,
    );
    assert!(
        r_neg_nm
            .hits
            .iter()
            .all(|h| !h.path.contains("/node_modules/"))
            && r_neg_nm.hits.iter().any(|h| h.name == "alpha.rs"),
        "unexpected !path:/node_modules/ hits: {:?}",
        r_neg_nm.hits
    );

    let r_src_no_spec = execute_live_search(
        &live,
        &ParsedQuery::parse("path:/proj/src !path:spec_ regular:"),
        &full_opts,
    );
    let names: Vec<&str> = r_src_no_spec.hits.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(names, vec!["alpha.rs", "beta.rs", "fresh_512.bin"]);

    let r_no_cache = execute_live_search(
        &live,
        &ParsedQuery::parse("!path:/.cache/ dm:today regular:"),
        &full_opts,
    );
    assert!(r_no_cache.hits.iter().all(|h| !h.path.contains("/.cache/")));

    let r_sz_dupe = execute_live_search(&live, &ParsedQuery::parse("sizedupe:"), &full_opts);
    assert_eq!(r_sz_dupe.total_matches, 4);
    let page_opts = SearchOptions {
        limit: 2,
        offset: 1,
        ..full_opts
    };
    let r_sz_page = execute_live_search(&live, &ParsedQuery::parse("sizedupe:"), &page_opts);
    assert_eq!(r_sz_page.total_matches, 4);
    assert_eq!(r_sz_page.hits.len(), 2);
    assert_eq!(r_sz_page.hits[0].path, r_sz_dupe.hits[1].path);

    let r_name_dupe = execute_live_search(&live, &ParsedQuery::parse("dupe:"), &full_opts);
    assert_eq!(r_name_dupe.total_matches, 0);

    // Wave 3: brace globs + live `empty:` / `child:` / `childcount:` / `dupe:` fast paths!
    let r_brace = execute_live_search(&live, &ParsedQuery::parse("*.{rs,bin}"), &full_opts);
    assert!(
        r_brace.hits.iter().any(|h| h.name == "alpha.rs")
            && r_brace.hits.iter().any(|h| h.name == "fresh_512.bin"),
        "*.{{rs,bin}} missed expected live/base files: {:?}",
        r_brace.hits
    );
    let r_glob_brace = execute_live_search(
        &live,
        &ParsedQuery::parse("glob:*/proj/src/{alpha,beta}.rs"),
        &full_opts,
    );
    assert_eq!(r_glob_brace.total_matches, 2);

    let live_empty_dir = src_dir.join("new_empty_sub");
    fs::create_dir_all(&live_empty_dir).unwrap();
    live.upsert_path(&live_empty_dir);
    let r_empty = execute_live_search(&live, &ParsedQuery::parse("empty: folder:"), &full_opts);
    assert!(
        r_empty.hits.iter().any(|h| h.name == "new_empty_sub")
            && r_empty.hits.iter().any(|h| h.name == "pkg"),
        "empty: folder: missed live-emptied or newly created empty dir: {:?}",
        r_empty.hits
    );
    let r_child = execute_live_search(
        &live,
        &ParsedQuery::parse("child:fresh_512.bin"),
        &full_opts,
    );
    assert_eq!(r_child.total_matches, 1);
    assert_eq!(r_child.hits[0].name, "src");

    let live_dup_name = root.join("alpha.rs");
    fs::write(&live_dup_name, b"fn dup() {}").unwrap();
    live.upsert_path(&live_dup_name);
    let r_live_dupe = execute_live_search(&live, &ParsedQuery::parse("dupe: alpha.rs"), &full_opts);
    assert_eq!(r_live_dupe.total_matches, 2);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn stats_and_tree_agree_on_nested_roots_sibling_order_and_odd_extensions() {
    use zenfind_core::search::{compute_dir_stats, compute_live_dir_stats, render_cached_tree};
    let d = make_scratch_dir("nested_ext_tree");
    let root = d.join("root");
    let nested = [".hid/mnt", "node_modules/mnt", "plain/mnt"].map(|p| root.join(p));
    for n in &nested {
        fs::create_dir_all(n).unwrap();
        fs::write(n.join("f.bin"), b"12345").unwrap();
    }
    let top = root.to_str().unwrap();
    let roots: Vec<PathBuf> = std::iter::once(root.clone())
        .chain(nested.clone())
        .collect();
    let idx =
        build_and_write_index(scan_roots(&roots, &[], None).unwrap(), &d.join("n.zfn")).unwrap();

    // Roots nested below hidden or ignored folders follow the same toggles as `tree`.
    for (hidden, skip, want) in [
        (true, false, 3),
        (false, false, 2),
        (true, true, 2),
        (false, true, 1),
    ] {
        let st = compute_dir_stats(&idx, top, hidden, skip, 10).unwrap();
        let (_, _, files, _) =
            render_cached_tree(&idx, top, 9, hidden, skip, false, false, 99).unwrap();
        assert_eq!(
            (st.total_files, files),
            (want, want as usize),
            "{hidden} {skip}"
        );
    }
    // Hidden is not missing.
    let only_ignored = build_and_write_index(
        scan_roots(std::slice::from_ref(&nested[1]), &[], None).unwrap(),
        &d.join("i.zfn"),
    )
    .unwrap();
    assert_eq!(
        compute_dir_stats(&only_ignored, top, true, true, 10)
            .unwrap()
            .total_files,
        0
    );

    // Folders first, then files, each in case-insensitive order whatever order they were made in.
    let flat = d.join("flat");
    for sub in ["zeta", "Beta", "alpha"] {
        fs::create_dir_all(flat.join(sub)).unwrap();
    }
    for f in ["m.txt", "B.txt", "a.txt", "Z.txt"] {
        fs::write(flat.join(f), b"x").unwrap();
    }
    let scan_flat = |name: &str| {
        let scanned = scan_roots(std::slice::from_ref(&flat), &[], None).unwrap();
        build_and_write_index(scanned, &d.join(name)).unwrap()
    };
    let base = scan_flat("f1.zfn");
    let flat_s = flat.to_str().unwrap();
    let (text, ..) = render_cached_tree(&base, flat_s, 1, true, false, false, false, 99).unwrap();
    let names: Vec<&str> = text
        .lines()
        .skip(1)
        .map(|l| l.rsplit(' ').next().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "alpha/", "Beta/", "zeta/", "a.txt", "B.txt", "m.txt", "Z.txt"
        ]
    );

    // Cut short, it shows the first of them and says so, unless nothing was left out.
    for most in 0..=8 {
        let (cut, dirs, files, truncated) =
            render_cached_tree(&base, flat_s, 1, true, false, false, false, most).unwrap();
        let want: Vec<&str> = text.lines().take(1 + most).collect();
        assert_eq!(cut.lines().collect::<Vec<_>>(), want, "{most}");
        assert_eq!((dirs + files, truncated), (most.min(7), most < 7), "{most}");
    }

    // File-type rows are the same live and after a rebuild, and `ext:` finds odd extensions in both.
    let live = LiveIndex::new(base);
    for f in [
        "x.tar gz",
        "math.c++",
        "p.code-workspace",
        "long.abcdefghijklmnopq",
        "ok.RS",
    ] {
        fs::write(flat.join(f), b"xy").unwrap();
        live.upsert_path(&flat.join(f));
    }
    let fresh = scan_flat("f2.zfn");
    let rows = |st: zenfind_core::search::DirStats| {
        let mut v: Vec<_> = st
            .top_extensions
            .into_iter()
            .map(|e| (e.ext, e.files, e.bytes))
            .collect();
        v.sort();
        v
    };
    let want = [
        ("(no ext)".to_string(), 4, 8),
        ("rs".to_string(), 1, 2),
        ("txt".to_string(), 4, 4),
    ];
    assert_eq!(
        rows(compute_live_dir_stats(&live, flat_s, true, false, 50).unwrap()),
        want
    );
    assert_eq!(
        rows(compute_dir_stats(&fresh, flat_s, true, false, 50).unwrap()),
        want
    );
    for (q, n) in [
        ("ext:c++", 1),
        ("ext:code-workspace", 1),
        ("ext:rs", 1),
        ("file: !ext:c++", 8),
    ] {
        assert_eq!(q_live(&live, q).total_matches, n, "live {q}");
        assert_eq!(q_mmap(&fresh, q).total_matches, n, "fresh {q}");
    }

    let _ = fs::remove_dir_all(&d);
}

#[test]
fn journal_dedup_temp_compaction_hidden_root_and_case_sibling_sort() {
    let d = zenfind_core::test_scratch_dir("zfr3-int", "all");
    let root = d.join("root");
    fs::create_dir_all(&root).unwrap();
    let build = |roots: &[PathBuf], name: &str| {
        build_and_write_index(scan_roots(roots, &[], None).unwrap(), &d.join(name)).unwrap()
    };

    let live = LiveIndex::new(build(std::slice::from_ref(&root), "a.zfn"));
    live.begin_rebuild();
    let ev: Vec<(PathBuf, bool)> = (0..500)
        .map(|i| {
            let p = root.join(format!("f{i}.txt"));
            fs::write(&p, b"x").unwrap();
            (p, true)
        })
        .collect();
    live.apply_event_batch(&ev);
    live.finish_rebuild(build(std::slice::from_ref(&root), "b.zfn"));
    assert_eq!(live.delta_dirty_count(), 0);

    for r in 0..15 {
        let ps: Vec<PathBuf> = (0..1_000)
            .map(|i| root.join(format!("t{r}_{i}.tmp")))
            .collect();
        for p in &ps {
            fs::write(p, b"").unwrap();
        }
        live.apply_event_batch(&ps.iter().map(|p| (p.clone(), true)).collect::<Vec<_>>());
        for p in &ps {
            fs::remove_file(p).unwrap();
        }
        live.apply_event_batch(&ps.iter().map(|p| (p.clone(), false)).collect::<Vec<_>>());
    }
    assert!(live.delta_dirty_count() < 1_000);

    let hroot = d.join(".cache/node_modules/proj");
    fs::create_dir_all(hroot.join("src/.git")).unwrap();
    fs::write(hroot.join("src/old.rs"), b"").unwrap();
    let hlive = LiveIndex::new(build(std::slice::from_ref(&hroot), "h.zfn"));
    for f in ["src/new.rs", "src/.hid.rs", "src/.git/g.rs"] {
        fs::write(hroot.join(f), b"").unwrap();
        hlive.upsert_path(&hroot.join(f));
    }
    let plain = execute_live_search(
        &hlive,
        &ParsedQuery::parse("*.rs"),
        &SearchOptions {
            include_hidden: false,
            skip_ignored: true,
            sort: SortBy::PathAsc,
            ..Default::default()
        },
    );
    let names: Vec<String> = plain.hits.into_iter().map(|h| h.name).collect();
    assert_eq!(names, vec!["new.rs", "old.rs"]);

    let sroot = d.join("sort_root");
    fs::create_dir_all(sroot.join("foo")).unwrap();
    if sroot.join("FOO").exists() {
        let _ = fs::remove_dir_all(&d);
        return;
    }
    for sub in ["foo", "Foo", "FOO", "aB", "Ab"] {
        fs::create_dir_all(sroot.join(sub)).unwrap();
        fs::write(sroot.join(sub).join("x.rs"), b"").unwrap();
        fs::write(sroot.join(sub).join("X.rs"), b"").unwrap();
    }
    let slive = LiveIndex::new(build(std::slice::from_ref(&sroot), "s1.zfn"));
    fs::create_dir_all(sroot.join("fOo")).unwrap();
    fs::write(sroot.join("fOo/z.rs"), b"").unwrap();
    slive.upsert_path(&sroot.join("fOo"));
    slive.upsert_path(&sroot.join("fOo/z.rs"));

    let opts_with_sort = |sort: SortBy| SearchOptions {
        include_hidden: true,
        sort,
        limit: 1_000,
        ..Default::default()
    };
    let live_paths = |sort: SortBy| -> Vec<String> {
        execute_live_search(&slive, &ParsedQuery::parse(""), &opts_with_sort(sort))
            .hits
            .into_iter()
            .map(|h| h.path)
            .collect()
    };
    let asc = live_paths(SortBy::PathAsc);
    let mut desc = live_paths(SortBy::PathDesc);
    desc.reverse();
    assert_eq!(asc, desc);

    let fresh = build(std::slice::from_ref(&sroot), "s2.zfn");
    let mut pbuf = String::new();
    let want: Vec<String> = (0..fresh.entry_count() as u32)
        .map(|id| {
            fresh.reconstruct_path(id, &mut pbuf);
            pbuf.clone()
        })
        .collect();
    assert_eq!(asc, want);

    fresh.release_cold_pages();
    let after_paths: Vec<String> = execute_mmap_search(
        &fresh,
        &ParsedQuery::parse(""),
        &opts_with_sort(SortBy::PathAsc),
    )
    .hits
    .into_iter()
    .map(|h| h.path)
    .collect();
    assert_eq!(after_paths, want);

    let _ = fs::remove_dir_all(&d);
}

#[test]
fn overlay_fold_of_a_flat_folder_matches_a_fresh_scan() {
    let d = zenfind_core::test_scratch_dir("zfr3-int", "flat_fold");
    let root = d.join("root");
    fs::create_dir_all(root.join("flat")).unwrap();
    fs::create_dir_all(root.join("gone")).unwrap();
    for i in 0..200 {
        fs::write(root.join(format!("flat/f{i:03}")), b"x").unwrap();
        fs::write(root.join(format!("gone/g{i:03}")), b"x").unwrap();
    }
    let scan = || scan_roots(std::slice::from_ref(&root), &[], None).unwrap();
    let live = LiveIndex::new(build_and_write_index(scan(), &d.join("a.zfn")).unwrap());

    let flat = |n: &str| root.join("flat").join(n);
    let mut events: Vec<(PathBuf, bool)> = Vec::new();
    let put = |p: PathBuf, body: &str, ev: &mut Vec<(PathBuf, bool)>| {
        fs::write(&p, body).unwrap();
        ev.push((p, true));
    };
    for i in 0..80 {
        put(flat(&format!("f{i:03}")), "changed", &mut events);
        put(flat(&format!("new{i:03}")), "added", &mut events);
    }
    for i in 100..110 {
        let p = flat(&format!("f{i:03}"));
        fs::remove_file(&p).unwrap();
        events.push((p, false));
    }
    fs::remove_file(flat("f150")).unwrap();
    fs::create_dir(flat("f150")).unwrap();
    events.push((flat("f150"), true));
    put(flat("f150/inner"), "deep", &mut events);
    put(root.join("gone/late"), "late", &mut events);
    live.apply_event_batch(&events);
    fs::remove_dir_all(root.join("gone")).unwrap();
    fs::write(root.join("gone"), b"file now").unwrap();
    live.apply_event_batch(&[(root.join("gone"), true)]);

    let snap_file = d.join("a.delta");
    live.write_delta_snapshot(&snap_file).unwrap();
    let snap = zenfind_core::index::DeltaSnapshot::read_from_file(&snap_file).unwrap();
    let base = live.snapshot_base();
    let folded = base.extract_scanned_root_with_delta(0, &snap).unwrap();
    let list = |scanned: Vec<zenfind_core::scanner::ScannedRoot>,
                name: &str|
     -> Vec<(String, u64, bool)> {
        let idx = build_and_write_index(scanned, &d.join(name)).unwrap();
        let opts = SearchOptions {
            sort: SortBy::PathAsc,
            limit: 10_000,
            ..Default::default()
        };
        execute_mmap_search(&idx, &ParsedQuery::parse(""), &opts)
            .hits
            .into_iter()
            .map(|h| (h.path, h.size, h.is_dir))
            .collect()
    };
    assert_eq!(list(vec![folded], "folded.zfn"), list(scan(), "fresh.zfn"));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn zero_crawl_delta_compaction_matches_fresh_scan_and_tracks_exact_dirty_count() {
    use zenfind_core::index::{
        DeltaSnapshot, build_index_selective_with_delta, build_index_with_logging,
    };

    let d = zenfind_core::test_scratch_dir("zfr3-int", "zero_crawl_delta");
    let root_a = d.join("root_a");
    let root_b = d.join("root_b");
    fs::create_dir_all(root_a.join("keep_dir/nested")).unwrap();
    fs::create_dir_all(root_a.join("drop_subtree/deep")).unwrap();
    fs::create_dir_all(root_a.join("flip_dir_to_file/inner")).unwrap();
    fs::create_dir_all(root_b.join("volume")).unwrap();

    for i in 0..10 {
        fs::write(
            root_a.join(format!("keep_dir/edit_{i}.rs")),
            format!("v0_{i}"),
        )
        .unwrap();
    }
    fs::write(root_a.join("keep_dir/delete_me.txt"), b"bye").unwrap();
    fs::write(root_a.join("keep_dir/nested/stay.toml"), b"k = 1").unwrap();
    fs::write(root_a.join("drop_subtree/deep/gone.rs"), b"gone").unwrap();
    fs::write(root_a.join("flip_dir_to_file/inner/old.txt"), b"old").unwrap();
    fs::write(root_a.join("flip_file_to_dir"), b"was_file").unwrap();
    fs::write(root_b.join("volume/keep_b.md"), b"hello b").unwrap();
    fs::write(root_b.join("volume/remove_b.md"), b"rm b").unwrap();

    let roots = vec![root_a.clone(), root_b.clone()];
    let idx_path = d.join("base.zfn");
    let init_stats = build_index_with_logging(&roots, Some(&idx_path), false).unwrap();
    let canon_a = zenfind_core::paths::canonicalize(&root_a).unwrap();
    let canon_b = zenfind_core::paths::canonicalize(&root_b).unwrap();

    let base_mmap = MmapIndex::open(&idx_path).unwrap();
    let orig_scan_ts: Vec<(String, i64)> = base_mmap
        .roots
        .iter()
        .map(|r| (r.path.clone(), r.scanned_unix_sec))
        .collect();
    let live = LiveIndex::new(base_mmap);

    #[cfg_attr(windows, allow(unused_mut))]
    let mut wake_fds = [-1i32; 2];
    #[cfg(unix)]
    assert_eq!(unsafe { libc::pipe(wake_fds.as_mut_ptr()) }, 0);
    live.set_compact_wake(wake_fds[1], 8);

    let future_ts = init_stats.built_unix_sec + 120;
    for i in 0..10 {
        let p = canon_a.join(format!("keep_dir/edit_{i}.rs"));
        fs::write(&p, format!("updated_content_{i}")).unwrap();
        zenfind_core::set_test_mtime(&p, future_ts + i);
        live.upsert_path(&p);
    }
    zenfind_core::set_test_mtime(&canon_a.join("keep_dir"), future_ts + 50);
    live.refresh_surviving_dirs_metadata(&[canon_a.join("keep_dir")]);
    assert_eq!(live.delta_dirty_count(), 10);

    #[cfg(unix)]
    {
        let mut woken = [0u64; 2];
        let nr = unsafe { libc::read(wake_fds[0], woken.as_mut_ptr().cast(), 16) };
        let _ = wake_fds.map(|fd| unsafe { libc::close(fd) });
        assert_eq!((nr, woken[0]), (8, 1));
    }

    let del_recreate = canon_a.join("keep_dir/edit_0.rs");
    live.remove_path(&del_recreate);
    assert_eq!(live.delta_dirty_count(), 10);
    live.upsert_path(&del_recreate);
    assert_eq!(live.delta_dirty_count(), 10);

    fs::remove_file(canon_a.join("keep_dir/delete_me.txt")).unwrap();
    live.remove_path(&canon_a.join("keep_dir/delete_me.txt"));
    fs::remove_dir_all(canon_a.join("drop_subtree")).unwrap();
    live.remove_path(&canon_a.join("drop_subtree"));

    fs::remove_dir_all(canon_a.join("flip_dir_to_file")).unwrap();
    fs::write(canon_a.join("flip_dir_to_file"), b"now_a_file").unwrap();
    live.upsert_path(&canon_a.join("flip_dir_to_file"));

    fs::remove_file(canon_a.join("flip_file_to_dir")).unwrap();
    fs::create_dir_all(canon_a.join("flip_file_to_dir")).unwrap();
    fs::write(canon_a.join("flip_file_to_dir/born_in_dir.rs"), b"fn x(){}").unwrap();
    live.upsert_path(&canon_a.join("flip_file_to_dir"));
    live.upsert_path(&canon_a.join("flip_file_to_dir/born_in_dir.rs"));

    fs::create_dir_all(canon_a.join("brand_new/sub_lvl")).unwrap();
    fs::write(canon_a.join("brand_new/sub_lvl/added.rs"), b"pub struct S;").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        canon_a.join("keep_dir/nested/stay.toml"),
        canon_a.join("brand_new/sym_stay.toml"),
    )
    .unwrap();
    live.upsert_path(&canon_a.join("brand_new"));
    live.upsert_path(&canon_a.join("brand_new/sub_lvl"));
    live.upsert_path(&canon_a.join("brand_new/sub_lvl/added.rs"));
    live.upsert_path(&canon_a.join("brand_new/sym_stay.toml"));

    fs::remove_file(canon_b.join("volume/remove_b.md")).unwrap();
    live.remove_path(&canon_b.join("volume/remove_b.md"));
    fs::write(canon_b.join("volume/fresh_b.md"), b"fresh b").unwrap();
    live.upsert_path(&canon_b.join("volume/fresh_b.md"));

    let snap_path = d.join("base.zfn.delta.999999.0");
    live.write_delta_snapshot(&snap_path).unwrap();
    let snap = DeltaSnapshot::read_from_file(&snap_path).unwrap();
    fs::remove_file(&snap_path).unwrap();

    let report =
        build_index_selective_with_delta(&roots, Some(&idx_path), Some(&[]), Some(&snap), false)
            .unwrap();
    assert_eq!(report.stats.scanned_roots, 0);
    assert_eq!(report.stats.reused_roots, 2);

    let compacted = MmapIndex::open(&idx_path).unwrap();
    for (path, ts) in &orig_scan_ts {
        let r = compacted.roots.iter().find(|r| &r.path == path).unwrap();
        assert_eq!(r.scanned_unix_sec, *ts);
    }

    let fresh_path = d.join("fresh.zfn");
    build_index_with_logging(&roots, Some(&fresh_path), false).unwrap();
    let fresh = MmapIndex::open(&fresh_path).unwrap();
    assert_eq!(compacted.entry_count(), fresh.entry_count());
    assert_eq!(compacted.header().dir_count, fresh.header().dir_count);

    for q in [
        "",
        "file:",
        "folder:",
        "symlink:",
        "ext:rs",
        "ext:md",
        "flip_dir_to_file",
        "flip_file_to_dir",
        "born_in_dir.rs",
        "brand_new",
        "delete_me.txt",
        "drop_subtree",
    ] {
        let pq = ParsedQuery::parse(q);
        let opts = SearchOptions {
            sort: SortBy::PathAsc,
            limit: 500,
            include_hidden: true,
            skip_ignored: false,
            ..Default::default()
        };
        let h_comp: Vec<_> = execute_mmap_search(&compacted, &pq, &opts)
            .hits
            .into_iter()
            .map(|h| (h.path, h.size, h.is_dir, h.is_symlink))
            .collect();
        let h_fresh: Vec<_> = execute_mmap_search(&fresh, &pq, &opts)
            .hits
            .into_iter()
            .map(|h| (h.path, h.size, h.is_dir, h.is_symlink))
            .collect();
        assert_eq!(h_comp, h_fresh, "mismatch on {q:?}");
    }

    let _ = fs::remove_dir_all(&d);
}

#[cfg(unix)]
#[test]
fn paths_below_a_folder_swapped_for_a_symlink_leave_no_ghosts() {
    let d = zenfind_core::test_scratch_dir("zfr3-int", "ancestor_swap");
    let root = d.join("root");
    fs::create_dir_all(root.join("target_dir/sub")).unwrap();
    fs::write(root.join("target_dir/f.txt"), b"x").unwrap();
    let build = |name: &str| {
        let scanned = scan_roots(std::slice::from_ref(&root), &[], None);
        build_and_write_index(scanned.unwrap(), &d.join(name)).unwrap()
    };
    let cur = root.join("cur");
    let (file, sub) = (cur.join("f.txt"), cur.join("sub"));
    let make_real = || {
        let _ = fs::remove_file(&cur);
        fs::create_dir_all(&sub).unwrap();
        fs::write(&file, b"x").unwrap();
    };
    let swap = || {
        fs::remove_dir_all(&cur).unwrap();
        std::os::unix::fs::symlink("target_dir", &cur).unwrap();
    };
    let below_cur = |live: &LiveIndex| {
        let q = ParsedQuery::parse(&format!("in:{}", cur.display()));
        execute_live_search(live, &q, &SearchOptions::default()).total_matches
    };

    make_real();
    let live = LiveIndex::new(build("a.zfn"));
    assert_eq!(below_cur(&live), 2);
    swap();
    live.apply_event_batch(&[(file.clone(), true)]);
    live.upsert_path(&sub);
    assert_eq!(below_cur(&live), 0);
    live.upsert_path(&cur);
    live.refresh_surviving_dirs_metadata(std::slice::from_ref(&sub));
    assert_eq!(below_cur(&live), 0);
    let q = ParsedQuery::parse("symlink: cur");
    let link = execute_live_search(&live, &q, &SearchOptions::default());
    assert_eq!(link.total_matches, 1);

    make_real();
    live.begin_rebuild();
    live.apply_event_batch(&[(file.clone(), true), (sub.clone(), true)]);
    swap();
    live.finish_rebuild(build("b.zfn"));
    assert_eq!(below_cur(&live), 0);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn exclude_cli_and_ignore_file_skip_subtrees_declaratively() {
    use zenfind_core::scanner::{parse_ignore_file, set_cli_excludes};

    let parsed = parse_ignore_file(
        "# cloud build mounts\r\n\n/mnt/scratch/\r\n# comment\n/var/tmp/folder with trailing \n",
    );
    assert_eq!(
        parsed,
        vec!["/mnt/scratch", "/var/tmp/folder with trailing "]
    );

    let d = zenfind_core::test_scratch_dir("zfr3-int", "cli_excludes");
    let root = d.join("root");
    let keep = root.join("src");
    let excl = root.join("scratch_mount/deep");
    fs::create_dir_all(&keep).unwrap();
    fs::create_dir_all(&excl).unwrap();
    fs::write(keep.join("main.rs"), b"fn main() {}").unwrap();
    fs::write(excl.join("secret.o"), b"obj").unwrap();

    struct ResetCliExcludes;
    impl Drop for ResetCliExcludes {
        fn drop(&mut self) {
            set_cli_excludes(&[]);
        }
    }
    let _reset = ResetCliExcludes;
    set_cli_excludes(&[root.join("scratch_mount")]);
    let scanned = scan_roots(std::slice::from_ref(&root), &[], None).unwrap();
    drop(_reset);

    let idx = build_and_write_index(scanned, &d.join("ex.zfn")).unwrap();
    let opts = SearchOptions {
        include_hidden: true,
        skip_ignored: false,
        ..Default::default()
    };
    assert_eq!(
        execute_mmap_search(&idx, &ParsedQuery::parse("main.rs"), &opts).total_matches,
        1
    );
    assert_eq!(
        execute_mmap_search(&idx, &ParsedQuery::parse("secret.o"), &opts).total_matches,
        0
    );
    assert!(
        idx.roots[0]
            .skipped_paths
            .iter()
            .any(|p| p.ends_with("/scratch_mount")),
        "skipped_paths={:?}",
        idx.roots[0].skipped_paths
    );
    let _ = fs::remove_dir_all(&d);
}

#[cfg(target_os = "linux")]
mod linux_watcher_integration {
    use std::ffi::CString;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use zenfind_core::index::{
        LiveIndex, MmapIndex, build_and_write_index, build_index_with_logging,
    };
    use zenfind_core::query::ParsedQuery;
    use zenfind_core::scanner::scan_roots;
    use zenfind_core::search::{
        SearchOptions, execute_live_paths, execute_live_search, path_has_ignored_component,
    };
    use zenfind_core::watcher::{Exempt, LiveWatcher, WatcherInfo};

    const SUBTREE_DIR_BUDGET: usize = 2_048;

    fn scratch(tag: &str) -> PathBuf {
        let dir = zenfind_core::test_scratch_dir("zf-watch-int", tag);
        fs::create_dir_all(dir.join("root")).unwrap();
        dir
    }

    fn index(dir: &Path) -> MmapIndex {
        let roots = [dir.join("root")];
        let scanned = scan_roots(&roots, &[], None).unwrap();
        let path = dir.join("idx.zfn");
        build_and_write_index(scanned, &path).unwrap()
    }

    fn wait_until(what: &str, mut pred: impl FnMut() -> bool) {
        let t0 = Instant::now();
        while !pred() {
            assert!(t0.elapsed() < Duration::from_secs(20), "timed out: {what}");
            thread::sleep(Duration::from_millis(2));
        }
    }

    fn start_armed(dir: &Path, live: &Arc<LiveIndex>, cap: usize, fresh: bool) -> LiveWatcher {
        let roots = vec![fs::canonicalize(dir.join("root")).unwrap()];
        let w = LiveWatcher::start_inotify(roots, Arc::clone(live), cap, fresh);
        wait_until("arm", || w.is_armed());
        w
    }

    fn finds(live: &LiveIndex, name: &str) -> bool {
        let q = ParsedQuery::parse(name);
        execute_live_search(live, &q, &Default::default()).total_matches > 0
    }

    fn indexed_files(live: &LiveIndex) -> std::collections::BTreeSet<String> {
        execute_live_paths(
            live,
            &ParsedQuery::parse("file:"),
            &SearchOptions {
                limit: 1_000_000,
                include_hidden: true,
                ..Default::default()
            },
        )
        .paths
        .into_iter()
        .collect()
    }

    #[test]
    fn active_build_storm_caps_ignored_walk_at_64_dirs_512_files_and_covers_cmake_bazel_zig() {
        for dir_name in [
            "CMakeFiles",
            "cmake-build-debug",
            "cmake-build-release",
            "cmake-build-relwithdebinfo",
            "cmake-build-minsizerel",
            ".ccache",
            ".sccache",
            "kache",
            "bazel-bin",
            "bazel-out",
            "bazel-testlogs",
            ".gradle",
            ".zig-cache",
            "zig-out",
        ] {
            let p = format!("/home/dev/proj/{dir_name}/foo.o");
            assert!(
                path_has_ignored_component(&p, None),
                "{dir_name} must be classified as an ignored build/cache directory"
            );
        }

        let dir = scratch("build_storm_cap");
        let root = fs::canonicalize(dir.join("root")).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

        let live = Arc::new(LiveIndex::new(index(&dir)));
        let mut w = start_armed(&dir, &live, 5_000, true);
        let watches_before = w.watched_dirs_count();

        // Stage a heavy build storm: `target/` with 140 subdirs + 900 `.o` files, and
        // `cmake-build-release/` with 800 `.o` files in a single flat folder.
        let staged_target = dir.join("staged_target");
        for i in 0..140 {
            let sub = staged_target.join(format!("deps_{i:03}"));
            fs::create_dir_all(&sub).unwrap();
            for j in 0..7 {
                fs::write(sub.join(format!("obj_{i:03}_{j}.o")), b"elf").unwrap();
            }
        }
        let staged_cmake = dir.join("staged_cmake");
        fs::create_dir_all(&staged_cmake).unwrap();
        for j in 0..800 {
            fs::write(staged_cmake.join(format!("tu_{j:04}.o")), b"elf").unwrap();
        }

        fs::rename(&staged_target, root.join("target")).unwrap();
        fs::rename(&staged_cmake, root.join("cmake-build-release")).unwrap();
        assert!(w.sync());
        thread::sleep(Duration::from_millis(50));

        // Top-level build dirs ARE indexed (and flagged in `Unvouched` for `find`/`fd`), zero
        // watches are spent on them, `needs_reconcile` stays false, and total delta entries stay
        // strictly bounded by the 64-dir / 512-file per-subtree cap!
        let find_any = |q: &str| {
            execute_live_search(
                &live,
                &ParsedQuery::parse(q),
                &SearchOptions {
                    include_hidden: true,
                    skip_ignored: false,
                    ..Default::default()
                },
            )
            .total_matches
        };
        assert_eq!(find_any("folder: target"), 1);
        assert_eq!(find_any("folder: cmake-build-release"), 1);
        assert!(!w.needs_reconcile());
        assert_eq!(w.watched_dirs_count(), watches_before);
        let dirty = live.delta_dirty_count();
        assert!(
            dirty <= 1_250,
            "expected ignored build storm capped well below 1,780 raw files, got dirty={dirty}"
        );

        let unv = w.vouch_for(&root, &live, &Exempt::default()).unwrap();
        assert!(unv.iter().any(|u| u.path.ends_with("/target")));
        assert!(unv.iter().any(|u| u.path.ends_with("/cmake-build-release")));

        // Also verify `set_pause_ignored_walks(true)` indexes the top folder while walking 0 children!
        w.set_pause_ignored_walks(true);
        let staged_bazel = dir.join("staged_bazel");
        fs::create_dir_all(staged_bazel.join("deep")).unwrap();
        for j in 0..100 {
            fs::write(staged_bazel.join(format!("deep/b_{j}.o")), b"x").unwrap();
        }
        fs::rename(&staged_bazel, root.join("bazel-out")).unwrap();
        assert!(w.sync());
        assert_eq!(find_any("folder: bazel-out"), 1);
        assert_eq!(
            find_any("b_0.o"),
            0,
            "paused storm walk must skip deeper children"
        );
        w.set_pause_ignored_walks(false);

        w.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn static_recovery_and_backup_subtrees_stay_searchable_without_consuming_watches() {
        let dir = scratch("static_skip");
        let root = dir.join("root");
        fs::create_dir_all(root.join("active/src")).unwrap();
        fs::create_dir_all(root.join("HomeRecoveryStaging/sub1/sub2")).unwrap();
        fs::create_dir_all(root.join("WorkstationBackup/restic-repo/data/ab")).unwrap();
        fs::write(root.join("active/src/app.rs"), "fn main() {}\n").unwrap();
        fs::write(
            root.join("HomeRecoveryStaging/sub1/sub2/recovered.txt"),
            "ok\n",
        )
        .unwrap();
        fs::write(
            root.join("WorkstationBackup/restic-repo/data/ab/pack1"),
            "pack\n",
        )
        .unwrap();

        let live = Arc::new(LiveIndex::new(index(&dir)));
        let w = start_armed(&dir, &live, 100, true);
        let info = w.info();
        assert_eq!(info.watched_dirs, 4);
        assert_eq!(info.skipped_dirs, 6);
        assert_eq!(info.watchable_dirs, 4);
        assert!(!info.watch_cap_hit);
        assert!(finds(&live, "recovered.txt"));
        assert!(finds(&live, "pack1"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn older_daemon_status_without_coverage_fields_still_parses() {
        let old = r#"{"mode":"inotify (user-mode)","watch_count":120000,"active":true}"#;
        let w: WatcherInfo = serde_json::from_str(old).unwrap();
        assert!(!w.watch_cap_hit);
        assert_eq!(
            w.coverage(5_017_076),
            "120,000 of 5,017,076 folders watched live"
        );
    }

    #[test]
    fn capped_watcher_reports_partial_coverage() {
        let dir = scratch("cap");
        for i in 0..20 {
            fs::create_dir_all(dir.join(format!("root/d{i}"))).unwrap();
        }
        let live = Arc::new(LiveIndex::new(index(&dir)));

        let info = start_armed(&dir, &live, 5, false).info();
        assert_eq!((info.watched_dirs, info.watch_cap), (5, 5));
        assert!(info.watch_cap_hit);
        assert!(info.coverage(21).contains("LIMIT of 5 REACHED"));

        let info = start_armed(&dir, &live, 100, false).info();
        assert_eq!(info.watched_dirs, 21);
        assert!(!info.watch_cap_hit);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rearm_adds_folders_found_by_a_rescan_and_keeps_existing_watches() {
        let dir = scratch("rearm");
        let root = dir.join("root");
        fs::create_dir_all(root.join("old")).unwrap();
        let live = Arc::new(LiveIndex::new(index(&dir)));
        fs::create_dir_all(root.join("offline/deep")).unwrap();

        let w = start_armed(&dir, &live, 100, false);
        assert!(w.needs_reconcile());
        assert_eq!(w.info().watched_dirs, 2);

        w.clear_reconcile();
        live.begin_rebuild();
        live.finish_rebuild(index(&dir));
        fs::write(root.join("offline/deep/gap_file.txt"), "x").unwrap();
        w.rearm();
        wait_until("rearm", || w.is_armed());
        assert_eq!(w.info().watched_dirs, 4);
        fs::write(root.join("offline/deep/live_new.txt"), "x").unwrap();
        fs::write(root.join("old/live_old.txt"), "x").unwrap();
        wait_until("live events", || {
            finds(&live, "live_new.txt") && finds(&live, "live_old.txt")
        });
        assert!(!w.needs_reconcile());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn folder_opened_between_the_scan_and_its_watch_is_read_again() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("opened");
        let shut = dir.join("root/shut");
        fs::create_dir_all(&shut).unwrap();
        fs::write(shut.join("inside.txt"), "x").unwrap();
        let chmod = |mode| fs::set_permissions(&shut, fs::Permissions::from_mode(mode)).unwrap();
        chmod(0o000);
        thread::sleep(Duration::from_millis(1_100));
        let live = Arc::new(LiveIndex::new(index(&dir)));
        chmod(0o755);

        let _w = start_armed(&dir, &live, 100, true);
        assert!(finds(&live, "inside.txt"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn folders_past_the_inline_budget_of_a_moved_tree_get_watches_too() {
        let dir = scratch("bigwatch");
        let root = dir.join("root");
        let live = Arc::new(LiveIndex::new(index(&dir)));
        let w = start_armed(&dir, &live, 100_000, true);
        let n = SUBTREE_DIR_BUDGET + 300;
        for i in 0..n {
            fs::create_dir_all(dir.join(format!("big/d{i:04}/leaf"))).unwrap();
        }
        fs::create_dir_all(dir.join("big/d0000/node_modules/pkg")).unwrap();
        fs::rename(dir.join("big"), root.join("big")).unwrap();
        wait_until("all watched", || w.info().watched_dirs == 2 + 2 * n);
        for i in [0, SUBTREE_DIR_BUDGET, n - 1] {
            fs::write(root.join(format!("big/d{i:04}/leaf/late_{i}.txt")), "x").unwrap();
        }
        wait_until("live events", || {
            [0, SUBTREE_DIR_BUDGET, n - 1]
                .iter()
                .all(|i| finds(&live, &format!("late_{i}.txt")))
        });
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refused_watch_names_the_folder_to_rescan() {
        let dir = scratch("refused");
        let root = dir.join("root");
        for i in 0..9 {
            fs::create_dir_all(root.join(format!("d{i}"))).unwrap();
        }
        let live = Arc::new(LiveIndex::new(index(&dir)));
        let w = start_armed(&dir, &live, 10, true);
        for i in 0..4 {
            fs::create_dir(root.join(format!("new{i}"))).unwrap();
        }
        wait_until("refused watch", || {
            w.needs_reconcile() && !w.dirty_subtrees_snapshot().is_empty()
        });
        assert!(!w.is_blind());
        let dirty = w.dirty_subtrees_snapshot();
        assert!(dirty.iter().all(|d| d.starts_with(&root) && *d != root));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parent_dir_mtime_refresh_watchable_bounds_and_selective_reconcile() {
        let dir = scratch("parent_mtime_sel");
        let root_a = dir.join("root_a");
        let root_b = dir.join("root_b");
        let proj = root_a.join("proj");
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&root_b).unwrap();
        fs::write(proj.join("existing.rs"), b"fn main() {}\n").unwrap();
        fs::write(root_b.join("b.txt"), b"b").unwrap();

        let old_sec = 1_580_000_000i64;
        {
            let c = CString::new(proj.as_os_str().as_bytes()).unwrap();
            let ts = [
                libc::timespec {
                    tv_sec: old_sec as _,
                    tv_nsec: 0,
                },
                libc::timespec {
                    tv_sec: old_sec as _,
                    tv_nsec: 0,
                },
            ];
            assert_eq!(
                unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), ts.as_ptr(), 0) },
                0
            );
        }

        let zfn = dir.join("two.zfn");
        build_index_with_logging(&[root_a.clone(), root_b.clone()], Some(&zfn), false).unwrap();
        let canon_a = fs::canonicalize(&root_a).unwrap();
        let canon_b = fs::canonicalize(&root_b).unwrap();
        let canon_proj = fs::canonicalize(&proj).unwrap();

        let live = Arc::new(LiveIndex::new(MmapIndex::open(&zfn).unwrap()));
        let mut w = LiveWatcher::start_inotify(
            vec![canon_a.clone(), canon_b.clone()],
            Arc::clone(&live),
            200,
            true,
        );
        wait_until("armed", || w.is_armed());
        assert!(w.is_whole_fs_clean());

        fs::write(proj.join("added.rs"), b"pub fn x() {}\n").unwrap();
        fs::create_dir_all(proj.join("new_sub")).unwrap();
        assert!(w.sync());

        let info = w.info();
        assert!(info.watched_dirs <= info.watchable_dirs);

        let q_dir = execute_live_search(
            &live,
            &ParsedQuery::parse("folder: proj"),
            &SearchOptions::default(),
        );
        let proj_hit = q_dir
            .hits
            .iter()
            .find(|h| h.path == canon_proj.to_string_lossy())
            .expect("proj directory hit");
        assert!(proj_hit.mtime_sec > old_sec);

        let q_rs = execute_live_search(
            &live,
            &ParsedQuery::parse("existing.rs"),
            &SearchOptions::default(),
        );
        assert_eq!(q_rs.hits.len(), 1);

        w.mark_dirty_root(&canon_a.join("giant_a"));
        w.mark_dirty_root(&canon_b.join("giant_b"));
        assert!(!w.is_whole_fs_clean());
        assert_eq!(w.dirty_subtrees_snapshot().len(), 2);

        w.clear_reconcile_for_roots(std::slice::from_ref(&canon_a));
        assert_eq!(w.dirty_subtrees_snapshot(), vec![canon_b.join("giant_b")]);
        assert!(w.needs_reconcile());
        assert!(!w.is_whole_fs_clean());

        w.rearm();
        wait_until("rearmed after root_a", || w.is_armed());
        assert!(!w.is_whole_fs_clean());

        w.clear_reconcile_for_roots(std::slice::from_ref(&canon_b));
        assert!(w.dirty_subtrees_snapshot().is_empty());
        assert!(!w.needs_reconcile());
        assert!(w.info().needs_reconcile);
        w.rearm();
        wait_until("rearmed after root_b", || w.is_armed());
        assert!(!w.info().needs_reconcile);
        assert!(w.is_whole_fs_clean());

        w.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn large_moved_to_over_2048_dirs_catches_up_all_files_via_background_walk() {
        let dir = zenfind_core::test_scratch_dir("zenfind-r1-watch", "big-move");
        let watched_root = dir.join("watched");
        let staging = dir.join("staging_outside");
        fs::create_dir_all(&watched_root).unwrap();
        fs::create_dir_all(&staging).unwrap();
        fs::write(watched_root.join("seed.txt"), b"seed").unwrap();

        let total_dirs = SUBTREE_DIR_BUDGET + 160;
        for i in 0..total_dirs {
            let sub = staging.join(format!("d_{i:04}"));
            fs::create_dir(&sub).unwrap();
            fs::write(sub.join(format!("leaf_{i:04}.txt")), b"payload").unwrap();
        }

        let zfn = dir.join("watch.zfn");
        build_index_with_logging(std::slice::from_ref(&watched_root), Some(&zfn), false).unwrap();
        let canon_watched = fs::canonicalize(&watched_root).unwrap();
        let live = Arc::new(LiveIndex::new(MmapIndex::open(&zfn).unwrap()));
        let mut w =
            LiveWatcher::start_inotify(vec![canon_watched.clone()], Arc::clone(&live), 500, true);
        wait_until("armed before move", || w.is_armed());

        let dest = canon_watched.join("moved_tree");
        fs::rename(&staging, &dest).unwrap();

        let all_leaves = ParsedQuery::parse("regex:^leaf_[0-9]{4}\\.txt$");
        wait_until("background walk indexes all leaves", || {
            execute_live_search(
                &live,
                &all_leaves,
                &SearchOptions {
                    limit: 10,
                    ..Default::default()
                },
            )
            .total_matches
                == total_dirs as u64
        });

        let count_dirs = execute_live_search(
            &live,
            &ParsedQuery::parse("folder: regex:^d_[0-9]{4}$"),
            &SearchOptions {
                limit: 10,
                ..Default::default()
            },
        )
        .total_matches;
        assert_eq!(count_dirs, total_dirs as u64);
        assert!(w.needs_reconcile());

        w.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn files_deleted_while_a_big_moved_tree_is_walked_leave_no_ghosts() {
        let dir = scratch("walk_deletes");
        let root = dir.join("root");
        let live = Arc::new(LiveIndex::new(index(&dir)));
        let w = start_armed(&dir, &live, 100_000, true);
        let n = SUBTREE_DIR_BUDGET + 1_000;
        for i in 0..n {
            let d = dir.join(format!("big/d{i:04}"));
            fs::create_dir_all(&d).unwrap();
            for f in ["a", "b", "c"] {
                fs::write(d.join(f), "x").unwrap();
            }
        }
        let big = root.join("big");
        fs::rename(dir.join("big"), &big).unwrap();
        for i in 0..n {
            let d = big.join(format!("d{i:04}"));
            let key = d.to_string_lossy();
            let t0 = Instant::now();
            while live
                .snapshot_state()
                .1
                .live_in_subtree(&key)
                .next()
                .is_none()
            {
                assert!(t0.elapsed() < Duration::from_secs(20), "{key} never listed");
                thread::yield_now();
            }
            fs::remove_file(d.join("a")).unwrap();
            fs::remove_file(d.join("b")).unwrap();
        }
        let want: std::collections::BTreeSet<String> = (0..n)
            .map(|i| {
                big.join(format!("d{i:04}/c"))
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        wait_until("all watched", || w.info().watched_dirs == 2 + n);
        assert!(w.sync());
        wait_until("index matches the disk", || indexed_files(&live) == want);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_nested_root_keeps_its_files_when_its_folder_goes_and_comes_back() {
        let dir = scratch("nested_root");
        let root = fs::canonicalize(dir.join("root")).unwrap();
        let (media, disk, plain) = (
            root.join("media"),
            root.join("media/Data"),
            root.join("plain"),
        );
        fs::create_dir_all(&disk).unwrap();
        fs::create_dir_all(&plain).unwrap();
        fs::write(disk.join("photo.jpg"), "x").unwrap();
        fs::write(media.join("loose.txt"), "x").unwrap();
        let roots = vec![root.clone(), disk.clone()];
        let scanned = scan_roots(&roots, &[], None).unwrap();
        let idx = build_and_write_index(scanned, &dir.join("n.zfn")).unwrap();
        let live = Arc::new(LiveIndex::new(idx));
        let w = LiveWatcher::start_inotify(roots, Arc::clone(&live), 100, true);
        wait_until("arm", || w.is_armed());

        let vouched = |d: &Path| w.vouch_for(d, &live, &Exempt::default());
        assert_eq!(vouched(&root), None);
        assert_eq!(vouched(&media), None);
        assert_eq!(vouched(&disk), Some(Vec::new()));
        assert_eq!(vouched(&plain), Some(Vec::new()));

        fs::write(disk.join("late.jpg"), "x").unwrap();
        assert!(w.sync());
        let kept = || {
            finds(&live, "photo.jpg")
                && finds(&live, "late.jpg")
                && live
                    .snapshot_state()
                    .1
                    .live_children(&disk.to_string_lossy())
                    .count()
                    == 1
        };
        assert!(kept());

        fs::rename(&disk, dir.join("unplugged")).unwrap();
        assert!(w.sync() && kept());
        fs::create_dir(&disk).unwrap();
        assert!(w.sync() && kept());
        assert_eq!(w.dirty_subtrees_snapshot(), std::slice::from_ref(&disk));

        fs::rename(&media, dir.join("media_gone")).unwrap();
        assert!(w.sync() && kept());
        assert!(!finds(&live, "loose.txt"));
        fs::create_dir_all(&disk).unwrap();
        assert!(w.sync() && kept());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn truncate_and_writes_to_an_open_file_show_their_new_size_at_once() {
        use std::io::Write;
        let dir = scratch("modify");
        let root = dir.join("root");
        for name in ["cut.bin", "grown.bin", "open.log", "busy.log"] {
            fs::write(root.join(name), "x").unwrap();
        }
        let live = Arc::new(LiveIndex::new(index(&dir)));
        let w = start_armed(&dir, &live, 100, true);
        let has_size = |name: &str, size: u64| {
            let q = ParsedQuery::parse(&format!("{name} size:{size}"));
            execute_live_search(&live, &q, &Default::default()).total_matches == 1
        };
        let soon = |name: &str, size: u64| {
            let t0 = Instant::now();
            while !has_size(name, size) {
                assert!(t0.elapsed() < Duration::from_millis(500), "{name}");
                thread::sleep(Duration::from_millis(2));
            }
        };
        for (name, size) in [("cut.bin", 1), ("open.log", 1)] {
            assert!(has_size(name, size), "{name}");
        }

        let cpath = CString::new(root.join("cut.bin").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::truncate(cpath.as_ptr(), 5_000) }, 0);
        soon("cut.bin", 5_000);

        let open = |name: &str| {
            fs::OpenOptions::new()
                .append(true)
                .open(root.join(name))
                .unwrap()
        };
        let grown = open("grown.bin");
        grown.set_len(7_000).unwrap();
        soon("grown.bin", 7_000);

        let mut log = open("open.log");
        log.write_all(&[b'x'; 8_192]).unwrap();
        soon("open.log", 8_193);
        log.write_all(&[b'x'; 8_192]).unwrap();
        soon("open.log", 16_385);

        let stop = AtomicBool::new(false);
        thread::scope(|s| {
            s.spawn(|| {
                let mut busy = open("busy.log");
                while !stop.load(Ordering::Relaxed) {
                    busy.write_all(b"line\n").unwrap();
                }
            });
            for i in 1..=20u64 {
                log.write_all(b"y").unwrap();
                let size = 16_385 + i;
                let ok = w.sync() && has_size("open.log", size);
                if !ok {
                    stop.store(true, Ordering::Relaxed);
                }
                assert!(ok, "write {i}");
                thread::sleep(Duration::from_millis(5));
            }
            fs::write(root.join("made.txt"), "x").unwrap();
            let t0 = Instant::now();
            while !finds(&live, "made.txt") && t0.elapsed() < Duration::from_millis(500) {
                thread::sleep(Duration::from_millis(2));
            }
            stop.store(true, Ordering::Relaxed);
            assert!(finds(&live, "made.txt"));
        });
        assert!(!w.needs_reconcile());
        assert!(w.sync());
        assert!(has_size(
            "busy.log",
            fs::metadata(root.join("busy.log")).unwrap().len()
        ));

        log.write_all(b"z").unwrap();
        fs::remove_file(root.join("open.log")).unwrap();
        assert!(w.sync());
        assert!(!finds(&live, "open.log"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scoped_dirty_subtree_keeps_sibling_projects_live_and_ignored_builds_avoid_rescan() {
        let dir = scratch("scoped_vouch");
        let root = dir.join("root");
        fs::create_dir_all(root.join("project_ok")).unwrap();
        fs::write(root.join("project_ok/lib.rs"), "pub fn ok() {}").unwrap();
        let live = Arc::new(LiveIndex::new(index(&dir)));

        let w = start_armed(&dir, &live, 500, true);
        assert!(!w.needs_reconcile());

        for i in 0..300 {
            fs::create_dir_all(dir.join(format!("staged_target/d{i}"))).unwrap();
        }
        fs::write(dir.join("staged_target/d0/artifact.rlib"), "bin").unwrap();
        fs::rename(dir.join("staged_target"), root.join("target")).unwrap();
        wait_until("target indexed", || finds(&live, "target"));
        assert!(!w.needs_reconcile());
        let root_unvouched = w
            .vouch_for(&fs::canonicalize(&root).unwrap(), &live, &Exempt::default())
            .unwrap();
        assert!(root_unvouched.iter().any(|u| u.path.ends_with("/target")));

        for i in 0..SUBTREE_DIR_BUDGET + 20 {
            fs::create_dir_all(dir.join(format!("giant/sub{i}"))).unwrap();
        }
        fs::rename(dir.join("giant"), root.join("giant")).unwrap();
        wait_until("giant dirty", || w.needs_reconcile());
        assert!(!w.is_blind());

        let canon_root = fs::canonicalize(&root).unwrap();
        let canon_ok = fs::canonicalize(root.join("project_ok")).unwrap();
        let check_scoped_vouch = || {
            assert!(
                w.vouch_for(&canon_root, &live, &Exempt::default())
                    .is_none()
            );
            assert_eq!(
                w.vouch_for(&canon_ok, &live, &Exempt::default()),
                Some(Vec::new())
            );
        };
        check_scoped_vouch();
        w.clear_reconcile();
        check_scoped_vouch();
        w.restore_reconcile();
        assert!(w.needs_reconcile());
        check_scoped_vouch();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn symlink_swap_deploy_never_steals_target_watch_or_leaves_ghosts() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
        use zenfind_core::index::{DeltaSnapshot, build_index_selective_with_delta};
        use zenfind_core::query::SortBy;
        use zenfind_core::search::execute_mmap_search;

        let dir = scratch("symlink-swap-deploy");
        let root = fs::canonicalize(dir.join("root")).unwrap();
        let rel_v2 = root.join("releases/v2");
        fs::create_dir_all(&rel_v2).unwrap();
        fs::write(rel_v2.join("seed.txt"), b"v2").unwrap();

        let zfn = dir.join("swap.zfn");
        build_index_with_logging(std::slice::from_ref(&root), Some(&zfn), false).unwrap();
        let live = Arc::new(LiveIndex::new(MmapIndex::open(&zfn).unwrap()));
        let mut w = LiveWatcher::start_inotify(vec![root.clone()], Arc::clone(&live), 50_000, true);
        wait_until("armed on swap root", || w.is_armed());

        for round in 0..20usize {
            let cur = root.join("current");
            if round > 0 {
                let _ = fs::remove_file(&cur);
            }
            fs::create_dir(&cur).unwrap();
            fs::write(cur.join(format!("staged_{round}.txt")), b"staged").unwrap();
            let v3 = root.join(format!("releases/v3_{round}"));
            fs::rename(&cur, &v3).unwrap();
            symlink("releases/v2", &cur).unwrap();

            let live_f = rel_v2.join(format!("live_{round}.txt"));
            fs::write(&live_f, format!("payload-{round}")).unwrap();
            let tmp_f = rel_v2.join(format!("ephemeral_{round}.tmp"));
            fs::write(&tmp_f, b"tmp").unwrap();
            fs::remove_file(&tmp_f).unwrap();
        }

        wait_until("final v2 edit indexed live", || finds(&live, "live_19.txt"));
        fs::write(rel_v2.join("after_settle.txt"), b"still-watched").unwrap();
        wait_until("post-swap edit tracked live", || {
            finds(&live, "after_settle.txt")
        });

        let cur_prefix = format!("{}/", root.join("current").display());
        let all_hits = execute_live_search(
            &live,
            &ParsedQuery::parse(""),
            &SearchOptions {
                limit: 5_000,
                include_hidden: true,
                skip_ignored: false,
                ..Default::default()
            },
        )
        .hits;

        assert!(all_hits.iter().all(|h| !h.path.starts_with(&cur_prefix)));
        let cur_path_str = root.join("current").to_string_lossy().to_string();
        let cur_hit = all_hits.iter().find(|h| h.path == cur_path_str).unwrap();
        assert!(cur_hit.is_symlink && !cur_hit.is_dir);

        for round in 0..20usize {
            let expected_v2 = rel_v2
                .join(format!("live_{round}.txt"))
                .to_string_lossy()
                .to_string();
            assert!(all_hits.iter().any(|h| h.path == expected_v2));
            let expected_v3 = root
                .join(format!("releases/v3_{round}/staged_{round}.txt"))
                .to_string_lossy()
                .to_string();
            assert!(all_hits.iter().any(|h| h.path == expected_v3));
        }

        let delta_path = dir.join("swap.delta");
        live.write_delta_snapshot(&delta_path).unwrap();
        let snap = DeltaSnapshot::read_from_file(&delta_path).unwrap();
        let compacted_path = dir.join("compacted.zfn");
        fs::copy(&zfn, &compacted_path).unwrap();
        build_index_selective_with_delta(
            std::slice::from_ref(&root),
            Some(&compacted_path),
            Some(&[]),
            Some(&snap),
            false,
        )
        .unwrap();
        let fresh_path = dir.join("fresh.zfn");
        build_index_with_logging(std::slice::from_ref(&root), Some(&fresh_path), false).unwrap();
        let compacted = MmapIndex::open(&compacted_path).unwrap();
        let fresh = MmapIndex::open(&fresh_path).unwrap();
        let opts = SearchOptions {
            sort: SortBy::PathAsc,
            limit: 5_000,
            include_hidden: true,
            skip_ignored: false,
            ..Default::default()
        };
        let comp_rows: Vec<_> = execute_mmap_search(&compacted, &ParsedQuery::parse(""), &opts)
            .hits
            .into_iter()
            .map(|h| (h.path, h.is_dir, h.is_symlink))
            .collect();
        let fresh_rows: Vec<_> = execute_mmap_search(&fresh, &ParsedQuery::parse(""), &opts)
            .hits
            .into_iter()
            .map(|h| (h.path, h.is_dir, h.is_symlink))
            .collect();
        assert_eq!(comp_rows, fresh_rows);

        if unsafe { libc::geteuid() } != 0 {
            let locked = root.join("unsearchable_0400");
            fs::DirBuilder::new().mode(0o400).create(&locked).unwrap();
            let probe = root.join("after_0400_probe");
            fs::create_dir(&probe).unwrap();
            wait_until("sibling 0700 folder watched after 0400", || {
                w.vouch_for(&probe, &live, &Exempt::default())
                    .is_some_and(|v| v.is_empty())
            });
            assert!(
                w.vouch_for(&locked, &live, &Exempt::default())
                    .is_some_and(|v| !v.is_empty())
            );
            let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o700));
        }

        w.stop();
        let _ = fs::remove_dir_all(&dir);
    }
}

/// Deterministic `u64`-seeded state-machine simulation (`ZENFIND_SIM_SEED=<u64>` replayable):
/// interleaves file/dir creates, edits, deletes, subtree replacements, delta compactions, and
/// journaled concurrent rebuilds on `LiveIndex`, verifying that `execute_live_search` matches a
/// raw filesystem walk oracle byte-for-byte after every schedule step.
#[test]
fn live_index_rebuild_and_vouch_match_disk_oracle_across_seeded_schedules() {
    struct Rng(u64);
    impl Rng {
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn pick(&mut self, n: usize) -> usize {
            (self.next_u64() as usize) % n
        }
    }

    fn norm_index_path(p: &std::path::Path) -> String {
        let s = p.to_string_lossy();
        if cfg!(windows) {
            s.strip_prefix(r"\\?\").unwrap_or(&s).replace('\\', "/")
        } else {
            s.into_owned()
        }
    }

    fn walk_oracle(root: &std::path::Path) -> Vec<(String, bool, u64)> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(meta) = fs::symlink_metadata(&dir) else {
                continue;
            };
            let p_str = norm_index_path(&dir);
            out.push((p_str, true, 0));
            if meta.is_dir() && !meta.file_type().is_symlink() {
                let Ok(rd) = fs::read_dir(&dir) else {
                    continue;
                };
                for ent in rd.flatten() {
                    let ep = ent.path();
                    let Ok(em) = fs::symlink_metadata(&ep) else {
                        continue;
                    };
                    if em.is_dir() {
                        stack.push(ep);
                    } else {
                        out.push((norm_index_path(&ep), false, em.len()));
                    }
                }
            }
        }
        out.sort();
        out
    }

    let seeds: Vec<u64> = match std::env::var("ZENFIND_SIM_SEED") {
        Ok(s) => vec![s.parse::<u64>().expect("ZENFIND_SIM_SEED must be u64")],
        Err(_) => vec![
            0x5EED_0001_CAFE_BEEF,
            0xA11C_E002_DEAD_C0DE,
            0x2026_1229_0003_7777,
        ],
    };

    for seed in seeds {
        let scratch = zenfind_core::TestScratchDir::new("zf-sim", &format!("{seed:x}"));
        let root = scratch.path().join("ws");
        fs::create_dir_all(&root).unwrap();
        let idx_a = scratch.path().join("base_a.zfn");
        let idx_b = scratch.path().join("base_b.zfn");

        for sub in ["alpha", "beta", "gamma"] {
            fs::create_dir_all(root.join(sub)).unwrap();
            fs::write(root.join(sub).join("init.rs"), b"fn init() {}\n").unwrap();
        }
        zenfind_core::index::build_index_with_logging(
            std::slice::from_ref(&root),
            Some(&idx_a),
            false,
        )
        .unwrap();
        let live = LiveIndex::new(MmapIndex::open(&idx_a).unwrap());
        let mut rng = Rng(seed.max(1));
        let mut use_b = true;
        let subdirs = ["alpha", "beta", "gamma", "delta", "nested/inner"];
        let names = ["a.rs", "b.ts", "c.py", "d.md", "e.toml", "f.json"];

        for step in 0..48usize {
            let op = rng.pick(6);
            match op {
                0 | 1 => {
                    // Create or overwrite a file (creating intermediate dir if needed).
                    let sub = root.join(subdirs[rng.pick(subdirs.len())]);
                    if !sub.exists() {
                        fs::create_dir_all(&sub).unwrap();
                        if let Some(parent) = sub.parent() {
                            live.upsert_path(parent);
                        }
                        live.upsert_path(&sub);
                    }
                    let fp = sub.join(names[rng.pick(names.len())]);
                    let len = 1 + rng.pick(64);
                    fs::write(&fp, vec![b'x'; len]).unwrap();
                    live.upsert_path(&fp);
                }
                2 => {
                    // Delete a file if present.
                    let sub = root.join(subdirs[rng.pick(subdirs.len())]);
                    let fp = sub.join(names[rng.pick(names.len())]);
                    if fp.is_file() {
                        fs::remove_file(&fp).unwrap();
                        live.remove_path(&fp);
                    }
                }
                3 => {
                    // Remove and optionally recreate an entire subdir (`remove_path` prunes descendants).
                    let sub = root.join(subdirs[rng.pick(subdirs.len())]);
                    if sub.exists() {
                        fs::remove_dir_all(&sub).unwrap();
                        live.remove_path(&sub);
                    }
                }
                4 => {
                    // Concurrent journaled rebuild: mutations happen *while* the rebuild journal is armed!
                    let (_base_snap, _delta_snap) = live.begin_rebuild_and_snapshot_with_base();
                    let out_idx = if use_b { &idx_b } else { &idx_a };
                    use_b = !use_b;
                    zenfind_core::index::build_index_with_logging(
                        std::slice::from_ref(&root),
                        Some(out_idx),
                        false,
                    )
                    .unwrap();
                    // Interleave mid-rebuild mutations AFTER the disk crawl but BEFORE `finish_rebuild`:
                    let mid_dir = root.join("alpha");
                    fs::create_dir_all(&mid_dir).unwrap();
                    live.upsert_path(&mid_dir);
                    let mid_file = mid_dir.join("mid_flight.rs");
                    let body = vec![b'm'; 7 + (step % 19)];
                    fs::write(&mid_file, &body).unwrap();
                    live.upsert_path(&mid_file);
                    live.finish_rebuild(MmapIndex::open(out_idx).unwrap());
                }
                _ => {
                    // Zero-crawl delta compaction round-trip (`write_delta_snapshot` -> `DeltaSnapshot`).
                    let (_base_snap, _delta_snap) = live.begin_rebuild_and_snapshot_with_base();
                    let delta_file = scratch.path().join("sim.delta");
                    live.write_delta_snapshot(&delta_file).unwrap();
                    let snap =
                        zenfind_core::index::DeltaSnapshot::read_from_file(&delta_file).unwrap();
                    let prev_idx = if use_b { &idx_a } else { &idx_b };
                    let out_idx = if use_b { &idx_b } else { &idx_a };
                    use_b = !use_b;
                    fs::copy(prev_idx, out_idx).unwrap();
                    zenfind_core::index::build_index_selective_with_delta(
                        std::slice::from_ref(&root),
                        Some(out_idx),
                        Some(&[]),
                        Some(&snap),
                        false,
                    )
                    .unwrap();
                    live.finish_rebuild(MmapIndex::open(out_idx).unwrap());
                }
            }

            let opts = SearchOptions {
                sort: SortBy::PathAsc,
                limit: 10_000,
                include_hidden: true,
                skip_ignored: false,
                ..Default::default()
            };
            let got: Vec<(String, bool, u64)> =
                zenfind_core::search::execute_live_search(&live, &ParsedQuery::parse(""), &opts)
                    .hits
                    .into_iter()
                    .map(|h| (h.path, h.is_dir, if h.is_dir { 0 } else { h.size }))
                    .collect();
            let expected = walk_oracle(&root);
            assert_eq!(
                got, expected,
                "ZENFIND_SIM_SEED={seed} diverged at step {step} (op={op})"
            );
        }
    }
}

#[test]
fn corrupt_zfn_and_delta_overflow_headers_rejected_cleanly() {
    let scratch = make_scratch_dir("corrupt_zfn_delta");
    let root = scratch.join("tree");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("ok.rs"), b"fn ok() {}\n").unwrap();

    let idx_path = scratch.join("valid.zfn");
    zenfind_core::index::build_index_with_logging(
        std::slice::from_ref(&root),
        Some(&idx_path),
        false,
    )
    .unwrap();

    // 1. Corrupt `.zfn` section length with `(1 << 32) + 64` (would truncate on 32-bit without `usize::try_from`)
    // and recompute header checksum so `parse_and_verify_header` passes into section bounds validation.
    let mut zfn_bytes = fs::read(&idx_path).unwrap();
    let mut hdr: zenfind_core::format::IndexHeader =
        unsafe { std::ptr::read_unaligned(zfn_bytes.as_ptr() as *const _) };
    hdr.roots_sec.len = (1u64 << 32) + 64;
    hdr.checksum = 0;
    let hdr_slice = unsafe {
        std::slice::from_raw_parts(
            (&hdr as *const zenfind_core::format::IndexHeader) as *const u8,
            zenfind_core::format::HEADER_SIZE,
        )
    };
    hdr.checksum = zenfind_core::format::fx_checksum(hdr_slice);
    let hdr_final = unsafe {
        std::slice::from_raw_parts(
            (&hdr as *const zenfind_core::format::IndexHeader) as *const u8,
            zenfind_core::format::HEADER_SIZE,
        )
    };
    zfn_bytes[..zenfind_core::format::HEADER_SIZE].copy_from_slice(hdr_final);
    let bad_zfn = scratch.join("bad_4g.zfn");
    fs::write(&bad_zfn, &zfn_bytes).unwrap();
    assert!(MmapIndex::open(&bad_zfn).is_err());

    // 2. Corrupt `.delta` with `n_live = (1 << 32) + 1`, `plen = u32::MAX`, inverted `lo > hi`, and trailing bytes.
    let base_delta = scratch.join("base.delta");
    let live = LiveIndex::new(MmapIndex::open(&idx_path).unwrap());
    live.write_delta_snapshot(&base_delta).unwrap();
    let valid_delta = fs::read(&base_delta).unwrap();
    assert!(zenfind_core::index::DeltaSnapshot::read_from_file(&base_delta).is_ok());

    // 2a. `n_live = (1 << 32) + 1`
    let mut d_4g = valid_delta.clone();
    d_4g[44..52].copy_from_slice(&((1u64 << 32) + 1).to_le_bytes());
    let p_4g = scratch.join("d_4g.delta");
    fs::write(&p_4g, &d_4g).unwrap();
    assert!(zenfind_core::index::DeltaSnapshot::read_from_file(&p_4g).is_err());

    // 2b. `n_live = 1` with `plen = u32::MAX` (overflows `pos + plen` on 32-bit without `checked_add`)
    let mut d_plen = valid_delta[..52].to_vec();
    d_plen[28..36].copy_from_slice(&0u64.to_le_bytes());
    d_plen[36..44].copy_from_slice(&0u64.to_le_bytes());
    d_plen[44..52].copy_from_slice(&1u64.to_le_bytes());
    d_plen.push(0u8);
    d_plen.extend_from_slice(&0u64.to_le_bytes());
    d_plen.extend_from_slice(&0i64.to_le_bytes());
    d_plen.extend_from_slice(&u32::MAX.to_le_bytes());
    let p_plen = scratch.join("d_plen.delta");
    fs::write(&p_plen, &d_plen).unwrap();
    assert!(zenfind_core::index::DeltaSnapshot::read_from_file(&p_plen).is_err());

    // 2c. Inverted deleted range `lo > hi` and trailing garbage bytes
    let mut d_inv = valid_delta[..52].to_vec();
    d_inv[28..36].copy_from_slice(&1u64.to_le_bytes());
    d_inv[36..44].copy_from_slice(&0u64.to_le_bytes());
    d_inv[44..52].copy_from_slice(&0u64.to_le_bytes());
    d_inv.extend_from_slice(&10u32.to_le_bytes());
    d_inv.extend_from_slice(&5u32.to_le_bytes());
    let p_inv = scratch.join("d_inv.delta");
    fs::write(&p_inv, &d_inv).unwrap();
    assert!(zenfind_core::index::DeltaSnapshot::read_from_file(&p_inv).is_err());

    let mut d_trail = valid_delta.clone();
    d_trail.push(0xff);
    let p_trail = scratch.join("d_trail.delta");
    fs::write(&p_trail, &d_trail).unwrap();
    assert!(zenfind_core::index::DeltaSnapshot::read_from_file(&p_trail).is_err());

    let _ = fs::remove_dir_all(&scratch);
}
