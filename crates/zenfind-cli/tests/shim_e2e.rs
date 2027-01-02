//! End-to-end differential parity, live-consistency, agent-wiring, CLI, and `zf grep` tests.
#![cfg(unix)]
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

mod common;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use common::{TestHarness, mkfifo_at, real_fd_bin, set_file_mtime_sec, sorted_lines, write_files};

#[cfg(target_os = "linux")]
#[test]
fn shim_matches_system_find_fd_plocate_and_guards_unwatched_mutations() {
    let mut h = TestHarness::new("test-shim-e2e");
    let repo = h.scratch.join("workspace/demo");
    for d in ["src/nested", "tests", ".git/objects"] {
        fs::create_dir_all(repo.join(d)).unwrap();
    }
    write_files(
        &repo,
        &[
            (
                ".gitignore",
                "ignored_out/\n*.tmp\noutputs/*\n!outputs/keep.py\n**/gen_cache/\n",
            ),
            ("ignored_out/skip.rs", "fn skip() {}\n"),
            ("outputs/raw/drop.py", "x = 0\n"),
            ("outputs/keep.py", "x = 1\n"),
            ("src/gen_cache/skip.py", "x = 2\n"),
            ("tests/__pycache__/smoke.cpython-314.pyc", "pyc"),
            ("src/lib.rs", "pub mod nested;\n"),
            ("src/nested/helper.rs", "pub fn h() {}\n"),
            ("src/notes.tmp", "scratch\n"),
            ("tests/smoke.py", "assert True\n"),
            ("Cargo.toml", "[package]\nname = \"demo\"\n"),
            (".hidden_cfg.toml", "x = 1\n"),
            ("empty.rs", ""),
        ],
    );
    let mut x_files: Vec<(&str, &str)> = "a.c a.h b[1].txt st*r.txt 日.txt cafe.txt café.txt \
        tar/x.tar.gz dir.rs/in.txt node_modules/pkg/index.js -dash.rs src/dot. \
        src/A1.py target/old/lib.rlib .git/refs/heads/main"
        .split_whitespace()
        .map(|p| (p, "x"))
        .collect();
    let dot_probe = h.scratch.join("fd_dot_probe");
    fs::create_dir_all(&dot_probe).unwrap();
    fs::write(dot_probe.join(".dot."), "x").unwrap();
    let fd_hides_trailing_dot = real_fd_bin().is_none_or(|fd_bin| {
        Command::new(fd_bin)
            .current_dir(&dot_probe)
            .output()
            .is_ok_and(|o| o.stdout.is_empty())
    });
    let _ = fs::remove_dir_all(&dot_probe);
    if fd_hides_trailing_dot {
        x_files.push(("src/.dot.", "x"));
    }
    write_files(&repo, &x_files);
    symlink("Cargo.toml", repo.join("link.toml")).unwrap();
    mkfifo_at(&repo.join("pipe.rs"));

    let listed = h.scratch.join("workspace/listed");
    fs::create_dir_all(listed.join("sub")).unwrap();
    fs::set_permissions(&listed, fs::Permissions::from_mode(0o444)).unwrap();
    thread::sleep(Duration::from_millis(1_100));

    let ws = h.scratch.join("workspace");
    h.start_daemon(&ws);

    h.check_find(
        &repo,
        ". -name *.rs\n./ -type f -name *.toml\nsrc -name *.rs\nsrc/ -maxdepth 2 -type f\n\
         . ( -name *.rs -o -name *.py ) -not -path */ignored_out/*",
    );
    h.check_fd(&repo, &["", "-t d"]);

    let before = h.accelerated();
    let n_find = h.check_find(
        &repo,
        ".\nsrc tests src\n. -type f\n. -type d\n. -type l\n. -type f -name *.rs\n\
         -H . -name *.rs\n-H src -type f\n\
         src -maxdepth 0\nsrc/ -maxdepth 0\nsrc -maxdepth 0 -type d\nsrc -maxdepth 0 -type f\n\
         src -maxdepth 0 -mindepth 1\nsrc -maxdepth 0 -name src\nsrc tests -maxdepth 0 -print0\n\
         -H src -maxdepth 0 -type d\n. ! -type d\n. -not -type d\nsrc ! -type f\n. ! -type l\n\
         . -name *.[ch]\n. -name b\\[1\\].txt\n. -name st\\*r.txt\n. -name ?.txt\n\
         . -name cafe.txt\ntarget node_modules -name *.*\n. -name main\n\
         src -name lib.rs -print -quit\nsrc -path src/**/lib.rs",
    );
    let n_fd = h.check_fd_lines(
        &repo,
        "-I\n-u\n-I -t f\n-I -e rs\n-I -e tar.gz\n-I -E src\n-I cafe\n-I -g *.toml .\n-I dash\n-I dash ./.\n\
         -I -j 4 cafe\n-I -j4 -e rs\n-I --threads 2 cafe\n-I --threads=2 -t f",
    ) + h.check_fd_raw(&repo, &[&["-u", "-t", "d", "", "src"], &["-I", "-t", "f", "-e", ""]]);
    let expected = before + n_find + n_fd;
    assert_eq!(
        h.accelerated(),
        expected,
        "a case fell back to the system tool"
    );

    h.check_find(
        &repo,
        ". -name [[:lower:]]*\n. -name [0-9]*\nsrc -name lib.rs -quit\n\
         src no_such_dir\nno_such_dir -maxdepth 0\nsrc -maxdepth +1\nsrc -path src/nested/",
    );
    h.check_fd_lines(
        &repo,
        "-e rs\n-H\n-g *.{rs,py} -E tests\n-I [\n-I src/lib\n-I -p src/lib\n\
         -I \\x41\n-g -F a\n-n 2\n-I ^\\.hid\n-I -g .hid*\n--exact-depth 1 -d 1\n\
         -j 0 cafe\n-j abc cafe\n--threads=0 cafe",
    );
    h.check_fd_raw(&repo, &[&["-I", "-E", ""]]);

    h.check_find(&ws, "listed");
    fs::set_permissions(&listed, fs::Permissions::from_mode(0o755)).unwrap();

    for i in 0..20 {
        let file = repo.join(format!("src/now{i}/now.rs"));
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "x").unwrap();
        h.check_find(&repo, "src -name now.rs");
        fs::remove_file(&file).unwrap();
        h.check_find(&repo, "src -name now.rs");
    }
    assert!(h.accelerated() >= expected + 40);

    write_files(
        &repo,
        &[
            ("target/old/deep.rlib", "x"),
            ("src/nested/node_modules/p/i.js", "x"),
            (".git/refs/heads/feature-1", "x"),
            ("tests/__pycache__/odd.py", "x"),
        ],
    );
    h.check_find(
        &repo,
        ". -name deep.rlib\nsrc -name i.js\n. -name feature*\n. -name *.py\ntests target\ntarget",
    );
    fs::remove_dir_all(repo.join("src/nested/node_modules")).unwrap();

    write_files(&repo, &[("src/nested/.snapshots/1/snap_inside.rs", "x")]);
    h.check_find(&repo, ". -name snap_inside.rs");
    fs::remove_dir_all(repo.join("src/nested/.snapshots")).unwrap();

    if unsafe { libc::geteuid() } != 0 {
        let nested = repo.join("src/nested");
        for mode in [0o000, 0o755, 0o000, 0o755] {
            fs::set_permissions(&nested, fs::Permissions::from_mode(mode)).unwrap();
            h.check_find(&repo, "src -name *.rs\n. -type d\nsrc -maxdepth 1 -type f");
            h.check_fd(&repo, &["-e rs"]);
        }
    }

    let deep = h
        .cmd("sh")
        .args(["-c", "find . -maxdepth 0 -exec sh -c 'find . -maxdepth 0 -exec sh -c \"find . -maxdepth 0 -exec find . -maxdepth 0 \\;\" \\;' \\;"])
        .current_dir(&repo)
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&deep.stdout), ".\n", "{deep:?}");

    write_files(&repo, &[("src/live_new/fresh.rs", "pub fn fresh() {}\n")]);
    h.check_find(&repo, ". -name fresh.rs\n. -name *.py\n. -name *.pyc");
    h.check_fd(&repo, &["", "-t d", "-e rs", "-e py", "fresh src"]);

    write_files(
        &repo,
        &[
            ("target/debug/new_bin.rlib", "artifact"),
            ("target/debug/zero_gen.rs", ""),
        ],
    );
    mkfifo_at(&repo.join("src/live_fifo.rs"));
    mkfifo_at(&repo.join("target/debug/walk_fifo.rs"));
    h.check_find(
        &repo,
        ". -type f\n. ! -type d\n. ! -type f\n. -maxdepth 1 -type f\n. -name new_bin.rlib\ntarget -name *.rlib",
    );

    let ver = h.shim_cmd("find").arg("--version").output().unwrap();
    assert!(ver.status.success() && String::from_utf8_lossy(&ver.stdout).contains("find"));

    let ploc_hit = h.plocate_scoped(&["-i", "-l", "10", "helper.rs"]);
    assert_eq!(ploc_hit.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ploc_hit.stdout).contains("src/nested/helper.rs"));
    let ploc_miss = h.plocate_scoped(&["__no_such_zenfind_entry_999__"]);
    assert_eq!(ploc_miss.status.code(), Some(1));

    for args in [&["--gain", "--json"][..], &["gain", "--json"][..]] {
        let gain = h.run_zf(args);
        assert!(gain.status.success());
        let parsed: serde_json::Value = serde_json::from_slice(&gain.stdout).unwrap();
        assert!(parsed["accelerated_calls"].as_u64().unwrap_or(0) >= 6);
        assert!(parsed["passthrough_calls"].as_u64().unwrap_or(0) >= 2);
    }
}

#[test]
fn wiring_agents_never_loses_a_user_file_and_unwiring_puts_everything_back() {
    let h = TestHarness::new("test-wire");
    let scratch = &h.scratch;
    let bin = scratch.join(".local/bin");
    fs::create_dir_all(&bin).unwrap();
    for (name, path) in [
        ("zf", env!("CARGO_BIN_EXE_zf")),
        ("zf-shim", env!("CARGO_BIN_EXE_zf-shim")),
    ] {
        fs::copy(path, bin.join(name)).unwrap();
    }
    let zf = |arg: &[&str]| {
        Command::new(bin.join("zf"))
            .args(arg)
            .env("HOME", scratch)
            .env("XDG_CONFIG_HOME", scratch.join("cfg"))
            .env("ZENFIND_SOCKET", scratch.join("none.sock"))
            .env("PATH", format!("{}:/usr/bin", bin.display()))
            .output()
            .unwrap()
    };
    let original: serde_json::Value = serde_json::json!({"model": "x", "env": {"A": "1"}});
    let orig_str = original.to_string();
    write_files(
        scratch,
        &[
            (".local/bin/fd", "my fd"),
            (".local/bin/fd.stock", "older fd"),
            ("dotfiles/settings.json", &orig_str),
            (".claude/skills/zenfind/SKILL.md", "my notes"),
        ],
    );
    let settings = scratch.join("dotfiles/settings.json");
    let skill = scratch.join(".claude/skills/zenfind/SKILL.md");
    symlink(&settings, scratch.join(".claude/settings.json")).unwrap();

    let read = |p: &Path| fs::read_to_string(p).unwrap();
    assert!(zf(&["--audit-agents", "--fix"]).status.success());
    assert_eq!(fs::read_link(bin.join("fd")).unwrap(), bin.join("zf-shim"));
    assert_eq!(read(&bin.join("fd.stock")), "my fd");
    assert_eq!(read(&bin.join("fd.stock.1")), "older fd");
    assert_eq!(read(&skill.with_extension("md.bak")), "my notes");
    assert!(
        fs::symlink_metadata(scratch.join(".claude/settings.json"))
            .unwrap()
            .is_symlink()
    );
    assert!(read(&settings).contains(".local/bin"));

    fs::write(&skill, "second user edit").unwrap();
    zf(&["--audit-agents", "--fix"]);
    assert_eq!(read(&skill.with_extension("md.bak")), "my notes");
    let ts_baks: Vec<PathBuf> = fs::read_dir(skill.parent().unwrap())
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("SKILL.md.bak."))
        })
        .collect();
    assert_eq!(ts_baks.len(), 1);
    assert_eq!(read(&ts_baks[0]), "second user edit");

    assert!(zf(&["--unwire-agents"]).status.success());
    assert_eq!(read(&bin.join("fd")), "my fd");
    assert!(fs::symlink_metadata(bin.join("find")).is_err());
    assert_eq!(read(&skill), "my notes");
    assert!(!skill.with_extension("md.bak").exists());
    let back: serde_json::Value = serde_json::from_str(&read(&settings)).unwrap();
    assert_eq!(back, original);

    fs::write(&settings, "{ not json").unwrap();
    zf(&["--audit-agents", "--fix"]);
    assert_eq!(read(&settings), "{ not json");
}

#[test]
fn links_to_zf_behave_like_the_standalone_binaries() {
    let mut h = TestHarness::new("test-multicall");
    let repo = h.scratch.join("workspace/demo");
    write_files(
        &repo,
        &[
            ("src/lib.rs", "x"),
            ("src/nested/helper.rs", "xx"),
            ("Cargo.toml", "xxx"),
            (".hidden.rs", ""),
        ],
    );
    h.start_daemon(&h.scratch.join("workspace"));

    let install = |tag: &str, link: &dyn Fn(&Path, &Path)| {
        let dir = h.scratch.join(tag);
        fs::create_dir_all(&dir).unwrap();
        fs::copy(&h.zf_bin, dir.join("zf")).unwrap();
        for name in ["zfd", "zf-shim", "find", "fd", "plocate"] {
            link(&dir.join("zf"), &dir.join(name));
        }
        dir
    };
    let linked = [
        install("hard", &|zf, link| fs::hard_link(zf, link).unwrap()),
        install("soft", &|_, link| symlink("zf", link).unwrap()),
    ];
    let shim = Path::new(env!("CARGO_BIN_EXE_zf-shim"));
    let root = repo.to_str().unwrap();
    let cases: &[(&str, &Path, bool, &[&str])] = &[
        ("zfd", &h.zfd_bin, true, &["-e", "rs"]),
        (
            "zfd",
            &h.zfd_bin,
            true,
            &["-H", "-t", "f", "--absolute-path"],
        ),
        ("zfd", &h.zfd_bin, true, &["-q", "no_such_name"]),
        ("zfd", &h.zfd_bin, false, &["--version"]),
        ("zfd", &h.zfd_bin, false, &["--help"]),
        ("zfd", &h.zfd_bin, false, &["-x", "echo"]),
        ("zfd", &h.zfd_bin, false, &["--no-such-flag"]),
        ("zf-shim", shim, true, &["find", ".", "-name", "*.rs"]),
        ("zf-shim", shim, true, &["fd", "-I", "-e", "rs"]),
        ("zf-shim", shim, false, &["find", "--version"]),
        (
            "find",
            &h.shim_dir.join("find"),
            cfg!(target_os = "linux"),
            &[".", "-name", "*.rs", "-size", "+0"],
        ),
        (
            "find",
            &h.shim_dir.join("find"),
            true,
            &[root, "-type", "d"],
        ),
        ("find", &h.shim_dir.join("find"), false, &["no_such_dir"]),
        (
            "find",
            &h.shim_dir.join("find"),
            false,
            &[".", "-name", "*.rs", "-exec", "echo", "{}", ";"],
        ),
        ("fd", &h.shim_dir.join("fd"), true, &["-I", "-t", "f"]),
        ("fd", &h.shim_dir.join("fd"), false, &["--version"]),
        (
            "plocate",
            &h.shim_dir.join("plocate"),
            true,
            &["-b", "helper.rs"],
        ),
        (
            "plocate",
            &h.shim_dir.join("plocate"),
            true,
            &["no_such_name_999"],
        ),
        (
            "plocate",
            &h.shim_dir.join("plocate"),
            false,
            &["--version"],
        ),
    ];
    let has_tool = |name: &str| Path::new("/usr/bin").join(name).exists();
    for dir in &linked {
        for &(name, standalone, from_index, args) in cases {
            let tool = if name == "zf-shim" { args[0] } else { name };
            if !from_index && name != "zfd" && !has_tool(tool) {
                continue;
            }
            let run = |bin: &Path, first: &Path| {
                let before = h.accelerated();
                let out = h
                    .cmd(bin)
                    .args(args)
                    .current_dir(&repo)
                    .env("PATH", format!("{}:{}", first.display(), h.shimmed_path))
                    .env("ZENFIND_PLOCATE_SCOPED_OK", "1")
                    .output()
                    .unwrap();
                let err = String::from_utf8_lossy(&out.stderr).replace(bin.to_str().unwrap(), name);
                let served = h.accelerated() - before;
                (out.status.code(), sorted_lines(&out.stdout), err, served)
            };
            let got = run(&dir.join(name), dir);
            let ctx = format!("{} {args:?}", dir.join(name).display());
            assert_eq!(got, run(standalone, &h.shim_dir), "{ctx}");
            assert_eq!(got.3, usize::from(from_index), "{ctx}");
        }
        let shut = h
            .cmd("sh")
            .args(["-c", "\"$0\" src >&-"])
            .arg(dir.join("find"))
            .current_dir(&repo)
            .output()
            .unwrap();
        assert_eq!(shut.status.code(), Some(1), "{shut:?}");
        assert!(String::from_utf8_lossy(&shut.stderr).contains("Bad file descriptor"));

        let zf = h.cmd(dir.join("zf")).arg("--version").output().unwrap();
        assert!(zf.stdout.starts_with(b"zf "), "{zf:?}");
    }
}

#[test]
fn agents_can_be_wired_to_a_single_installed_binary() {
    let h = TestHarness::new("test-wire-single");
    for with_link in [false, true] {
        let home = h.scratch.join(format!("home-{with_link}"));
        let bin = home.join(".local/bin");
        fs::create_dir_all(&bin).unwrap();
        fs::hard_link(&h.zf_bin, bin.join("zf"))
            .or_else(|_| symlink(&h.zf_bin, bin.join("zf")))
            .unwrap();
        if with_link {
            fs::hard_link(bin.join("zf"), bin.join("zf-shim"))
                .or_else(|_| symlink(&h.zf_bin, bin.join("zf-shim")))
                .unwrap();
        }
        let run = |prog: &str, args: &[&str]| {
            h.cmd(bin.join(prog))
                .args(args)
                .env("HOME", &home)
                .env("XDG_CONFIG_HOME", home.join("cfg"))
                .env("PATH", format!("{}:/usr/bin", bin.display()))
                .output()
                .unwrap()
        };
        let target = bin.join(if with_link { "zf-shim" } else { "zf" });
        let audit = run("zf", &["--audit-agents", "--fix"]);
        for name in ["find", "fd", "fdfind", "plocate", "locate"] {
            assert_eq!(fs::read_link(bin.join(name)).unwrap(), target, "{audit:?}");
        }
        let text = String::from_utf8_lossy(&audit.stdout).into_owned();
        assert!(
            text.contains("[SHIMMED]") && !text.contains("[UNWIRED]"),
            "{text}"
        );
        #[cfg(target_os = "linux")]
        {
            let version = run("find", &["--version"]);
            assert!(String::from_utf8_lossy(&version.stdout).contains("GNU findutils"));
        }
        #[cfg(not(target_os = "linux"))]
        {
            let probe = run("find", &[".", "-maxdepth", "0"]);
            assert!(probe.status.success(), "{probe:?}");
        }

        assert!(run("zf", &["--unwire-agents"]).status.success());
        assert!(fs::symlink_metadata(bin.join("find")).is_err());
        assert!(target.exists() && bin.join("zf").exists());
    }
}

#[test]
fn cli_flags_wedged_socket_snapshots_and_query_regressions() {
    let mut h = TestHarness::new("test-cli-w2");
    h.sock_path = h.scratch.join("offline.sock");

    let repo = h.scratch.join("repo");
    fs::create_dir_all(repo.join("conf.d")).unwrap();
    write_files(
        &repo,
        &[
            (
                "src/main.rs",
                "fn main() {}\nalpha\nbeta\ngamma\nalpha\nalpha\nalpha\nalpha\nalpha\n",
            ),
            ("src/sub/mod.rs", "pub fn sub() {}\nalpha\n"),
            ("src/lib.rs", "pub mod sub;\n"),
            ("src/libs.rs", "pub fn libs() {}\n"),
            ("src/fd_engine.rs", "pub fn engine() {}\n"),
            ("src/empty_marker.rs", ""),
            (".snapshots/1/snap.txt", "snap\n"),
        ],
    );
    let sz_dir = repo.join("sz");
    fs::create_dir_all(&sz_dir).unwrap();
    fs::write(sz_dir.join("b100.bin"), vec![b'x'; 100]).unwrap();
    fs::write(sz_dir.join("b600.bin"), vec![b'x'; 600]).unwrap();
    fs::write(sz_dir.join("b1024.bin"), vec![b'x'; 1024]).unwrap();
    symlink(repo.join("src/main.rs"), repo.join("src/link_main.rs")).unwrap();

    let repo_s = repo.to_str().unwrap();
    assert!(h.run_zf(&["--reindex", "--root", repo_s]).status.success());

    for bad in [
        &["--unknown-flag", "main"][..],
        &["--json=false", "main"],
        &["--sort", "bogus", "main"],
        &["--fix", "main"],
        &["--watch-limit", "bogus"],
        &["regex:[unclosed"],
    ] {
        assert!(
            !h.run_zf(bad).status.success(),
            "expected error for {bad:?}"
        );
    }

    let cfg_dir = h.scratch.join("cfg");
    let wl_ok = h
        .cmd(&h.zf_bin)
        .args(["--watch-limit=1.8m"])
        .env("XDG_CONFIG_HOME", &cfg_dir)
        .output()
        .unwrap();
    assert!(wl_ok.status.success());
    assert!(
        fs::read_to_string(cfg_dir.join("zenfind/daemon.tsv"))
            .unwrap()
            .contains("1.8m")
    );

    let q_hit = h.run_zfd(&["-q", "main.rs", repo_s]);
    assert!(q_hit.status.code() == Some(0) && q_hit.stdout.is_empty());
    let q_miss = h.run_zfd(&["-q", "definitely_not_here_xyz", repo_s]);
    assert_eq!(q_miss.status.code(), Some(1));

    let tf_s = h.zfd_stdout(&["-t", "f", "main.rs", repo_s]);
    assert!(tf_s.contains("src/main.rs") && !tf_s.contains("link_main.rs"));

    let tfl_s = h.zfd_stdout(&["-t", "f", "-t", "l", "main.rs", repo_s]);
    assert!(tfl_s.contains("src/main.rs") && tfl_s.contains("link_main.rs"));

    let bad_dir = h.run_zfd(&["main", "/nonexistent_zenfind_test_dir_999"]);
    assert_eq!(bad_dir.status.code(), Some(1));

    let cnt_one = h.run_zf(&["-n", "1", "ext:rs content:alpha"]);
    assert!(
        cnt_one.status.success() && String::from_utf8_lossy(&cnt_one.stdout).lines().count() == 1
    );

    let cnt_all = h.run_zf(&["-c", "ext:rs content:alpha"]);
    assert!(cnt_all.status.success() && String::from_utf8_lossy(&cnt_all.stdout).trim() == "7");

    let tfe_s = h.zfd_stdout(&["-t", "f", "-t", "e", ".rs", repo_s]);
    assert!(tfe_s.contains("empty_marker.rs") && !tfe_s.contains("src/main.rs"));

    let zfd_re_any = h.zfd_stdout(&[".*main.*", repo_s]);
    assert!(zfd_re_any.contains("src/main.rs") && zfd_re_any.contains("src/link_main.rs"));
    let zfd_re_end = h.zfd_stdout(&[r"^main\.rs$", repo_s]);
    assert!(zfd_re_end.contains("src/main.rs") && !zfd_re_end.contains("link_main.rs"));
    let zfd_re_sfx = h.zfd_stdout(&[r"main\.rs$", repo_s]);
    assert!(zfd_re_sfx.contains("src/main.rs") && !zfd_re_sfx.contains("mod.rs"));
    let zfd_re_opt = h.zfd_stdout(&[r"libs?\.rs", repo_s]);
    assert!(zfd_re_opt.contains("src/lib.rs") && zfd_re_opt.contains("src/libs.rs"));
    let zfd_re_dot = h.zfd_stdout(&["fd.engine", repo_s]);
    assert!(zfd_re_dot.contains("src/fd_engine.rs"));
    let zfd_glob_fb = h.zfd_stdout(&["*.rs", repo_s]);
    assert!(
        zfd_glob_fb.contains("src/main.rs")
            && zfd_glob_fb.contains("src/lib.rs")
            && zfd_glob_fb.contains("src/fd_engine.rs")
    );

    let sz_s = sz_dir.to_str().unwrap();
    let sz_blk_gt1 = h.zf_stdout(&["find", sz_s, "-type", "f", "-size", "+1"]);
    assert!(
        sz_blk_gt1.contains("b600.bin")
            && sz_blk_gt1.contains("b1024.bin")
            && !sz_blk_gt1.contains("b100.bin"),
        "expected +1 (512B blocks) to skip 100B file: {sz_blk_gt1}"
    );
    let sz_byt_gt1 = h.zf_stdout(&["find", sz_s, "-type", "f", "-size", "+1c"]);
    assert!(
        sz_byt_gt1.contains("b100.bin")
            && sz_byt_gt1.contains("b600.bin")
            && sz_byt_gt1.contains("b1024.bin")
    );
    let sz_blk_eq2 = h.zf_stdout(&["find", sz_s, "-type", "f", "-size", "2"]);
    assert!(
        sz_blk_eq2.contains("b1024.bin")
            && sz_blk_eq2.contains("b600.bin")
            && !sz_blk_eq2.contains("b100.bin")
    );
    let sz_byt_eq100 = h.zf_stdout(&["find", sz_s, "-type", "f", "-size", "100c"]);
    assert!(sz_byt_eq100.contains("b100.bin") && !sz_byt_eq100.contains("b600.bin"));

    h.ensure_daemon_bin();
    let bad_daemon = h
        .cmd(&h.zf_bin)
        .args(["--daemon", "--root", repo_s])
        .env("ZENFIND_SOCKET", repo.join("src/main.rs/bad.sock"))
        .output()
        .unwrap();
    assert!(
        !bad_daemon.status.success()
            && !String::from_utf8_lossy(&bad_daemon.stdout).contains("Started zenfindd"),
        "expected zf --daemon failure on immediate exit: {bad_daemon:?}"
    );

    let rx_s = h.zf_stdout(&["-r", "^main\\.rs$", "-f", "--ext", "rs", "--in", repo_s]);
    assert!(rx_s.contains("src/main.rs") && !rx_s.contains("link_main.rs"));

    fs::write(repo.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
    assert!(h.run_zf(&["--reindex", "--root", repo_s]).status.success());
    let multi_ext_s = h.zf_stdout(&["-e", "rs", "-e", "toml", "--in", repo_s]);
    assert!(
        multi_ext_s.contains("src/main.rs") && multi_ext_s.contains("Cargo.toml"),
        "expected both .rs and .toml hits for repeatable -e, got: {multi_ext_s}"
    );

    let conf_d = repo.join("conf.d");
    let scope_out = h.zf_stdout(&["--in", conf_d.to_str().unwrap(), "nope > | main.rs"]);
    assert!(
        scope_out.trim().is_empty(),
        "--in scope was escaped: {scope_out}"
    );

    for sh in ["bash", "zsh", "fish"] {
        assert!(h.run_zf(&["--completions", sh]).status.success());
        assert!(h.run_zfd(&["--gen-completions", sh]).status.success());
    }
    for (args, must_have) in [
        (&["src/*.rs"][..], "src/main.rs"),
        (&["glob:src/**/*.rs"], "src/main.rs"),
        (&["-r", "main\\.rs|mod\\.rs"], "src/sub/mod.rs"),
        (&["folder: *.d"], "conf.d"),
        (&["ext:rs !<mod | link>"], "src/main.rs"),
    ] {
        let s = h.zf_stdout(args);
        assert!(
            s.contains(must_have),
            "query {args:?} missed {must_have}: {s}"
        );
    }

    h.sock_path = h.scratch.join("wedged.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&h.sock_path).unwrap();
    let t0 = Instant::now();
    let shim_wedged = h
        .shim_cmd("find")
        .args([repo_s, "-name", "snap.txt"])
        .output()
        .unwrap();
    assert!(t0.elapsed() < Duration::from_secs(3));
    assert!(String::from_utf8_lossy(&shim_wedged.stdout).contains(".snapshots/1/snap.txt"));

    let t1 = Instant::now();
    let zf_wedged = h.run_zf(&["main.rs"]);
    assert!(t1.elapsed() < Duration::from_secs(4));
    assert!(String::from_utf8_lossy(&zf_wedged.stdout).contains("src/main.rs"));

    h.sock_path = h.scratch.join("clean_unused.sock");
    let zfd_rx = String::from_utf8_lossy(&h.run_zfd(&["main.*\\.rs", repo_s]).stdout).into_owned();
    assert!(
        zfd_rx.contains("src/main.rs"),
        "zfd regex auto-detection missed src/main.rs: {zfd_rx}"
    );

    let ancestor_name = h
        .scratch
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let zfd_excl_anc = String::from_utf8_lossy(
        &h.run_zfd(&["-e", "rs", "-E", &ancestor_name, repo_s])
            .stdout,
    )
    .into_owned();
    assert!(
        zfd_excl_anc.contains("src/main.rs"),
        "zfd -E {ancestor_name} falsely matched ancestor path above search root: {zfd_excl_anc}"
    );

    let zfd_brace =
        String::from_utf8_lossy(&h.run_zfd(&["-g", "*.{rs,toml}", repo_s]).stdout).into_owned();
    assert!(
        zfd_brace.contains("src/main.rs") && zfd_brace.contains("Cargo.toml"),
        "zfd -g '*.{{rs,toml}}' missed expected files: {zfd_brace}"
    );
    let zfd_brace_excl =
        String::from_utf8_lossy(&h.run_zfd(&["-E", "*.{rs,toml}", repo_s]).stdout).into_owned();
    assert!(
        !zfd_brace_excl.contains("src/main.rs") && !zfd_brace_excl.contains("Cargo.toml"),
        "zfd -E '*.{{rs,toml}}' failed to exclude .rs/.toml: {zfd_brace_excl}"
    );

    let zfd_sep_excl =
        String::from_utf8_lossy(&h.run_zfd(&["-e", "rs", "-E", "sub*.rs", repo_s]).stdout)
            .into_owned();
    assert!(
        zfd_sep_excl.contains("src/sub/mod.rs"),
        "zfd -E 'sub*.rs' falsely crossed '/' to exclude src/sub/mod.rs: {zfd_sep_excl}"
    );
    let zfd_case_excl =
        String::from_utf8_lossy(&h.run_zfd(&["-e", "rs", "-E", "MOD.RS", repo_s]).stdout)
            .into_owned();
    assert!(
        zfd_case_excl.contains("src/sub/mod.rs"),
        "zfd -E 'MOD.RS' should be case-sensitive: {zfd_case_excl}"
    );
    let zfd_icase_excl = String::from_utf8_lossy(
        &h.run_zfd(&["-i", "-e", "rs", "-E", "MOD.RS", repo_s])
            .stdout,
    )
    .into_owned();
    assert!(
        zfd_icase_excl.contains("src/sub/mod.rs"),
        "zfd -i -E 'MOD.RS' must stay case-sensitive on -E (matching real fd): {zfd_icase_excl}"
    );
    let zfd_exact_excl = String::from_utf8_lossy(
        &h.run_zfd(&["-i", "-e", "rs", "-E", "mod.rs", repo_s])
            .stdout,
    )
    .into_owned();
    assert!(
        !zfd_exact_excl.contains("src/sub/mod.rs"),
        "zfd -i -E 'mod.rs' should exclude src/sub/mod.rs: {zfd_exact_excl}"
    );
    let zfd_dir_excl =
        String::from_utf8_lossy(&h.run_zfd(&["-e", "rs", "-E", "sub/", repo_s]).stdout)
            .into_owned();
    assert!(
        !zfd_dir_excl.contains("src/sub/mod.rs") && zfd_dir_excl.contains("src/main.rs"),
        "zfd -E 'sub/' should exclude src/sub/mod.rs while keeping src/main.rs: {zfd_dir_excl}"
    );
    let zfd_pg = String::from_utf8_lossy(&h.run_zfd(&["-p", "-g", "**/sub/*.rs", repo_s]).stdout)
        .into_owned();
    assert!(
        zfd_pg.contains("src/sub/mod.rs") && !zfd_pg.contains("src/main.rs"),
        "zfd -p -g '**/sub/*.rs' mismatch: {zfd_pg}"
    );
    let zfd_smart_esc =
        String::from_utf8_lossy(&h.run_zfd(&["\\S+\\.toml", repo_s]).stdout).into_owned();
    assert!(
        zfd_smart_esc.contains("Cargo.toml"),
        "zfd '\\S+\\.toml' wrongly triggered case-sensitive smart-case on '\\S': {zfd_smart_esc}"
    );
    let zf_grep_out = h.zf_stdout(&["grep", "fn", "ext:rs"]);
    assert!(
        zf_grep_out.contains("src/main.rs"),
        "zf grep subcommand missed src/main.rs: {zf_grep_out}"
    );
    let zf_grep_fl = h.zf_stdout(&["grep", "-F", "-l", "fn main", "--in", repo_s]);
    assert!(
        zf_grep_fl.contains("src/main.rs") && !zf_grep_fl.contains(":1:"),
        "zf grep -F -l --in failed: {zf_grep_fl}"
    );
    let zf_status_json = h.zf_stdout(&["status", "--json"]);
    assert!(
        zf_status_json.contains("\"entry_count\""),
        "zf status --json failed: {zf_status_json}"
    );
    let zfd_bracket =
        String::from_utf8_lossy(&h.run_zfd(&["-p", "-g", "**/*[a-z_-].rs", repo_s]).stdout)
            .into_owned();
    assert!(
        zfd_bracket.contains("src/main.rs"),
        "zfd -p -g '**/*[a-z_-].rs' failed on trailing '-': {zfd_bracket}"
    );
    let zfd_multi_s = String::from_utf8_lossy(
        &h.run_zfd(&["-S", "+1b", "-S", "-100k", "-e", "rs", repo_s])
            .stdout,
    )
    .into_owned();
    assert!(
        zfd_multi_s.contains("src/main.rs"),
        "zfd multi -S '+1b' '-100k' failed: {zfd_multi_s}"
    );

    let zf_grep_in_first = h.zf_stdout(&["grep", "--in", repo_s, "fn main"]);
    assert!(
        zf_grep_in_first.contains("src/main.rs"),
        "zf grep --in DIR PAT wrapped DIR instead of PAT: {zf_grep_in_first}"
    );
    let zf_grep_days = h.zf_stdout(&["grep", "--days", "3", "--in", repo_s, "fn main"]);
    assert!(
        zf_grep_days.contains("src/main.rs"),
        "zf grep --days 3 PAT wrapped '3' instead of PAT: {zf_grep_days}"
    );

    fs::write(sz_dir.join("zero.bin"), b"").unwrap();
    fs::write(sz_dir.join("one_mib.bin"), vec![b'z'; 1_048_576]).unwrap();
    fs::write(sz_dir.join("over_mib.bin"), vec![b'z'; 1_048_577]).unwrap();
    assert!(h.run_zf(&["--reindex", "--root", repo_s]).status.success());

    let sz_lt_1m = h.zf_stdout(&["find", sz_s, "-type", "f", "-size", "-1M"]);
    assert!(
        sz_lt_1m.contains("zero.bin")
            && !sz_lt_1m.contains("b100.bin")
            && !sz_lt_1m.contains("one_mib.bin"),
        "zf find -size -1M must match ONLY 0-byte files like GNU find: {sz_lt_1m}"
    );
    let sz_eq_1m = h.zf_stdout(&["find", sz_s, "-type", "f", "-size", "1M"]);
    assert!(
        sz_eq_1m.contains("b100.bin")
            && sz_eq_1m.contains("one_mib.bin")
            && !sz_eq_1m.contains("zero.bin")
            && !sz_eq_1m.contains("over_mib.bin"),
        "zf find -size 1M must match 1..=1048576B like GNU find: {sz_eq_1m}"
    );

    let unindexed = h.scratch.join("outside_unindexed");
    fs::create_dir_all(&unindexed).unwrap();
    fs::write(unindexed.join("ghost.rs"), "fn ghost() {}\n").unwrap();
    let unindexed_s = unindexed.to_str().unwrap();

    for (label, out) in [
        ("zf --in", h.run_zf(&["--in", unindexed_s, "ghost"])),
        (
            "zf grep --in",
            h.run_zf(&["grep", "--in", unindexed_s, "ghost"]),
        ),
        (
            "zf grep ext: --in",
            h.run_zf(&["grep", "ghost", "ext:rs", "--in", unindexed_s]),
        ),
        ("zf find", h.run_zf(&["find", unindexed_s, "-name", "*.rs"])),
        ("zfd", h.run_zfd(&["ghost", unindexed_s])),
    ] {
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("outside ZenFind's indexed roots"),
            "{label} failed to warn on unindexed directory, stderr={stderr:?}"
        );
    }

    let _ = fs::remove_file(h.telem_dir.join("events.tsv"));
    assert!(
        h.run_zf(&["grep", "--in", repo_s, "alpha"])
            .status
            .success()
    );
    assert!(h.run_zf(&["tree", repo_s]).status.success());
    assert!(h.run_zf(&["recent", repo_s]).status.success());
    assert!(
        h.run_zf(&["find", repo_s, "-name", "*.rs"])
            .status
            .success()
    );
    let zf_events = fs::read_to_string(h.telem_dir.join("events.tsv")).unwrap_or_default();
    for expected_mode in ["content", "offline_tree", "offline_recent", "offline_find"] {
        assert!(
            zf_events.contains(expected_mode),
            "missing telemetry mode {expected_mode} in events.tsv:\n{zf_events}"
        );
    }
}

#[test]
fn zf_grep_exit_codes_whole_word_and_truncation_note() {
    let mut h = TestHarness::new("test-zf-grep");
    h.sock_path = h.scratch.join("offline.sock");
    let repo = h.scratch.join("repo");
    write_files(
        &repo,
        &[
            ("notes.txt", "a cat sat\nconcat only\n"),
            ("other.txt", "concat only\na.b\naxb\n"),
        ],
    );
    let repo_s = repo.to_str().unwrap();
    assert!(h.run_zf(&["--reindex", "--root", repo_s]).status.success());

    for (args, code, lines) in [
        (&["grep", "concat"][..], 0, 2),
        (&["grep", "-c", "concat"], 0, 1),
        (&["grep", "no_such_text"], 1, 0),
        (&["grep", "-l", "no_such_text"], 1, 0),
        (&["content:no_such_text"], 1, 0),
        (&["grep", "[bad"], 2, 0),
        (&["grep", "[bad", "ext:nosuchext"], 2, 0),
        (&["content:[bad"], 2, 0),
        (&["no_such_name"], 0, 0),
        (&["grep", "cat"], 0, 3),
        (&["grep", "-w", "cat"], 0, 1),
        (&["grep", "-w", "cat", "note"], 0, 1),
        (&["grep", "-w", "cat", "other"], 1, 0),
        (&["grep", "-w", "cat|only"], 0, 3),
        (&["grep", "-w", "-F", "a.b"], 0, 1),
    ] {
        let out = h.run_zf(args);
        let text = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(code), "zf {args:?}: {out:?}");
        assert_eq!(text.lines().count(), lines, "zf {args:?}: {text}");
    }

    fs::create_dir_all(repo.join("src")).unwrap();
    for (dir, hinted) in [("src", true), ("no/such", true), ("no_such_name", false)] {
        let out = h
            .cmd(&h.zf_bin)
            .args(["grep", "concat", dir])
            .current_dir(&repo)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(if hinted { 2 } else { 1 }), "{err}");
        assert_eq!(err.contains(&format!("use --in {dir}")), hinted, "{err}");
        assert!(out.stdout.is_empty());
    }

    for i in 0..1_005 {
        fs::write(repo.join(format!("filler_{i:04}.txt")), "x\n").unwrap();
    }
    let old = repo.join("oldest.txt");
    fs::write(&old, "NEEDLE\n").unwrap();
    set_file_mtime_sec(&old, 1_000_000_000);
    assert!(h.run_zf(&["--reindex", "--root", repo_s]).status.success());
    for args in [
        &["grep", "-l", "NEEDLE"][..],
        &["grep", "NEEDLE"],
        &["grep", "-c", "NEEDLE", "-n", "5"],
    ] {
        let out = h.run_zf(args);
        let err = String::from_utf8_lossy(&out.stderr);
        let (code, noted) = if args.contains(&"-c") {
            (0, false)
        } else {
            (2, true)
        };
        assert_eq!(out.status.code(), Some(code), "zf {args:?}: {err}");
        assert_eq!(err.contains("capped at 1,000"), noted, "zf {args:?}: {err}");
    }
    let narrowed = h.run_zf(&["grep", "-l", "NEEDLE", "oldest"]);
    assert_eq!(narrowed.status.code(), Some(0));
    assert!(narrowed.stderr.is_empty(), "{narrowed:?}");
}

#[test]
fn zf_grep_skips_build_folders_unless_asked() {
    let mut h = TestHarness::new("test-zf-grep-ignored");
    let repo = h.scratch.join("repo");
    write_files(
        &repo,
        &[
            ("src/lib.rs", "NEEDLE in source\n"),
            (".config/x.toml", "DOTTED\n"),
        ],
    );
    set_file_mtime_sec(&repo.join("src/lib.rs"), 1_000_000_000);
    set_file_mtime_sec(&repo.join(".config/x.toml"), 2_000_000_000);
    let built = repo.join("target/debug");
    fs::create_dir_all(&built).unwrap();
    for i in 0..1_500 {
        fs::write(built.join(format!("built_{i:04}.rs")), "x\n").unwrap();
    }
    fs::write(built.join("generated.rs"), "NEEDLE in target\n").unwrap();
    set_file_mtime_sec(&built.join("generated.rs"), 2_000_000_000);
    let (repo_s, target_s) = (repo.to_str().unwrap(), repo.join("target"));
    assert!(h.run_zf(&["--reindex", "--root", repo_s]).status.success());

    let (source, target) = (Some("NEEDLE in source"), Some("NEEDLE in target"));
    for live in [false, true] {
        if live {
            h.start_daemon(&repo);
        }
        for (args, hit) in [
            (&["grep", "NEEDLE"][..], source),
            (&["grep", "NEEDLE", "ext:rs"], source),
            (&["content:NEEDLE"], source),
            (&["grep", "-I", "--skip-ignored", "NEEDLE"], source),
            (&["grep", "-I", "NEEDLE"], target),
            (&["grep", "--no-ignore", "NEEDLE"], target),
            (&["grep", "-u", "NEEDLE"], target),
            (&["grep", "-uu", "NEEDLE"], target),
            (&["content:NEEDLE", "-I"], target),
            (
                &["grep", "NEEDLE", "--in", target_s.to_str().unwrap()],
                target,
            ),
            (&["grep", "DOTTED"], Some("DOTTED")),
            (&["grep", "--no-hidden", "DOTTED"], None),
            (&["grep", "--no-hidden", "-u", "DOTTED"], None),
            (&["grep", "--no-hidden", "-uu", "DOTTED"], Some("DOTTED")),
        ] {
            let out = h.run_zf(args);
            let text = String::from_utf8_lossy(&out.stdout);
            assert_eq!(out.status.code() == Some(0), hit.is_some(), "{args:?}");
            assert_eq!(
                text.lines().count(),
                usize::from(hit.is_some()),
                "{args:?}: {text}"
            );
            assert!(text.contains(hit.unwrap_or("")), "{args:?}: {text}");
        }
        assert!(h.zf_stdout(&["built_0001"]).contains("built_0001.rs"));
    }
}

#[test]
fn zfd_rejects_inputs_it_would_otherwise_misread() {
    let mut h = TestHarness::new("test-zfd-parity");
    h.sock_path = h.scratch.join("offline.sock");
    let repo = h.scratch.join("repo");
    write_files(&repo, &[("src/main.rs", "fn main() {}\n")]);
    let repo_s = repo.to_str().unwrap();
    assert!(h.run_zf(&["--reindex", "--root", repo_s]).status.success());

    for (args, code, why) in [
        (&["--changed-within", "1M"][..], 2, "ambiguous"),
        (&["--changed-within=2d 1M"][..], 2, "ambiguous"),
        (&["--changed-before", "1M"][..], 2, "ambiguous"),
        (&["--no-ignore-parent"][..], 2, "unsupported_long"),
        (&["-g", "["][..], 1, "error parsing glob '['"),
        (
            &["-p", "--glob", "{a,b"][..],
            1,
            "error parsing glob '{a,b'",
        ),
    ] {
        let out = h.run_zfd(&[args, &["--search-path", repo_s]].concat());
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "zfd {args:?}: {err}");
        assert!(
            out.stdout.is_empty() && err.contains(why),
            "zfd {args:?}: {err}"
        );
    }

    for args in [
        &["--changed-within", "30m"][..],
        &["--changed-within", "1month"],
        &["--no-ignore"],
        &["-g", "*ain.{rs,toml}"],
    ] {
        let out = h.zfd_stdout(&[args, &["--search-path", repo_s]].concat());
        assert!(out.contains("src/main.rs"), "zfd {args:?}: {out}");
    }

    let zf_out = h.zf_stdout(&["--within", "30M", "main.rs"]);
    assert!(zf_out.contains("src/main.rs"), "zf 30M: {zf_out}");
}
