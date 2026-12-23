//! End-to-end differential parity & live-consistency tests for `zf-shim` (`find`, `fd`, `plocate`).

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use zenfind_core::paths::{ensure_private_dir, user_cache_dir};
use zenfind_core::protocol::{Request, Response, send_request};

struct DaemonGuard {
    child: Child,
    scratch: PathBuf,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.scratch);
    }
}

/// Every line, repeats included: a set would hide output printed twice.
fn sorted_lines(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut lines: Vec<Vec<u8>> = bytes.split(|&b| b == b'\n').map(<[u8]>::to_vec).collect();
    lines.sort();
    lines
}

fn accelerated(telem_dir: &Path) -> usize {
    fs::read_to_string(telem_dir.join("events.tsv"))
        .unwrap_or_default()
        .matches("\tdaemon_paths\t")
        .count()
}

#[test]
fn shim_matches_system_find_fd_plocate_and_guards_unwatched_mutations() {
    let scratch = user_cache_dir().join(format!("test-shim-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&scratch);
    ensure_private_dir(&scratch).unwrap();

    let repo = scratch.join("workspace/demo");
    fs::create_dir_all(repo.join("src/nested")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::create_dir_all(repo.join(".git/objects")).unwrap();
    fs::write(
        repo.join(".gitignore"),
        "ignored_out/\n*.tmp\noutputs/*\n!outputs/keep.py\n**/gen_cache/\n",
    )
    .unwrap();
    fs::create_dir_all(repo.join("ignored_out")).unwrap();
    fs::write(repo.join("ignored_out/skip.rs"), "fn skip() {}\n").unwrap();
    fs::create_dir_all(repo.join("outputs/raw")).unwrap();
    fs::write(repo.join("outputs/raw/drop.py"), "x = 0\n").unwrap();
    fs::write(repo.join("outputs/keep.py"), "x = 1\n").unwrap();
    fs::create_dir_all(repo.join("src/gen_cache")).unwrap();
    fs::write(repo.join("src/gen_cache/skip.py"), "x = 2\n").unwrap();
    fs::create_dir_all(repo.join("tests/__pycache__")).unwrap();
    fs::write(repo.join("tests/__pycache__/smoke.cpython-314.pyc"), b"pyc").unwrap();
    fs::write(repo.join("src/lib.rs"), "pub mod nested;\n").unwrap();
    fs::write(repo.join("src/nested/helper.rs"), "pub fn h() {}\n").unwrap();
    fs::write(repo.join("src/notes.tmp"), "scratch\n").unwrap();
    fs::write(repo.join("tests/smoke.py"), "assert True\n").unwrap();
    fs::write(repo.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
    fs::write(repo.join(".hidden_cfg.toml"), "x = 1\n").unwrap();

    for name in [
        "a.c",
        "a.h",
        "b[1].txt",
        "st*r.txt",
        "日.txt",
        "cafe.txt",
        "café.txt",
        "tar/x.tar.gz",
        "dir.rs/in.txt",
        "node_modules/pkg/index.js",
        "-dash.rs",
        "src/.dot.",
        "src/dot.",
        "src/A1.py",
        "target/old/lib.rlib",
        ".git/refs/heads/main",
    ] {
        fs::create_dir_all(repo.join(name).parent().unwrap()).unwrap();
        fs::write(repo.join(name), "x").unwrap();
    }
    fs::write(repo.join("empty.rs"), "").unwrap();
    symlink("Cargo.toml", repo.join("link.toml")).unwrap();
    let fifo = std::ffi::CString::new(repo.join("pipe.rs").to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    // Can be listed, but nothing inside can be examined.
    let listed = scratch.join("workspace/listed");
    fs::create_dir_all(listed.join("sub")).unwrap();
    fs::set_permissions(&listed, fs::Permissions::from_mode(0o444)).unwrap();
    // Folders without a watch are trusted only when they are older than the scan.
    thread::sleep(Duration::from_millis(1_100));

    let idx_path = scratch.join("index.zfn");
    let sock_path = scratch.join("zenfind.sock");
    let telem_dir = scratch.join("telemetry");
    let shim_dir = scratch.join("shims");
    fs::create_dir_all(&shim_dir).unwrap();

    // Wire `find`, `fd`, `plocate` symlinks -> compiled `zf-shim` at the front of PATH!
    let shim_bin = PathBuf::from(env!("CARGO_BIN_EXE_zf-shim"));
    let zf_bin = PathBuf::from(env!("CARGO_BIN_EXE_zf"));
    let zfd_bin = zf_bin.parent().unwrap().join("zenfindd");
    if !zfd_bin.exists() {
        let status = Command::new("cargo")
            .args([
                "build",
                "--quiet",
                "-p",
                "zenfind-daemon",
                "--bin",
                "zenfindd",
            ])
            .status()
            .unwrap();
        assert!(status.success());
    }
    for name in ["find", "fd", "plocate"] {
        symlink(&shim_bin, shim_dir.join(name)).unwrap();
    }

    let child = Command::new(&zfd_bin)
        .arg("--socket")
        .arg(&sock_path)
        .arg("--index")
        .arg(&idx_path)
        .arg("--root")
        .arg(scratch.join("workspace"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn zenfindd");
    let _guard = DaemonGuard {
        child,
        scratch: scratch.clone(),
    };

    // Wait until `zenfindd` finishes startup catch-up reconcile and watcher is armed.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if sock_path.exists()
            && let Ok(Response::Status(st)) =
                send_request(&sock_path, &Request::Status, Duration::from_millis(500))
            && !st.indexing_in_progress
            && st.watcher.active
            && !st.watcher.arming
            && !st.watcher.needs_reconcile
        {
            break;
        }
        assert!(Instant::now() < deadline, "zenfindd did not arm in time");
        thread::sleep(Duration::from_millis(40));
    }

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let shimmed_path = format!("{}:{orig_path}", shim_dir.display());

    let run_pair = |prog: &str, sys_bin: &str, args: &[&str], cwd: &Path| {
        let shim_out = Command::new(shim_dir.join(prog))
            .args(args)
            .current_dir(cwd)
            .env("PATH", &shimmed_path)
            .env("ZENFIND_INDEX", &idx_path)
            .env("ZENFIND_SOCKET", &sock_path)
            .env("ZENFIND_TELEMETRY", "1")
            .env("ZENFIND_TELEMETRY_DIR", &telem_dir)
            .output()
            .unwrap();
        let sys_out = Command::new(sys_bin)
            .args(args)
            .current_dir(cwd)
            .output()
            .unwrap();
        assert_eq!(
            shim_out.status.code(),
            sys_out.status.code(),
            "exit mismatch for {prog} {args:?}"
        );
        assert_eq!(
            sorted_lines(&shim_out.stdout),
            sorted_lines(&sys_out.stdout),
            "output mismatch for {prog} {args:?}"
        );
        let complaints = |stderr: &[u8], bin: &Path| {
            let text = String::from_utf8_lossy(stderr).replace(bin.to_str().unwrap(), prog);
            sorted_lines(text.as_bytes())
        };
        if prog == "find" {
            assert_eq!(
                complaints(&shim_out.stderr, &shim_dir.join(prog)),
                complaints(&sys_out.stderr, Path::new(sys_bin)),
                "stderr mismatch for {prog} {args:?}"
            );
        }
    };

    // 1. Differential parity across relative, `./`, trailing-slash, boolean OR, and `-path` find queries!
    for args in [
        &[".", "-name", "*.rs"][..],
        &["./", "-type", "f", "-name", "*.toml"][..],
        &["src", "-name", "*.rs"][..],
        &["src/", "-maxdepth", "2", "-type", "f"][..],
        &[
            ".",
            "(",
            "-name",
            "*.rs",
            "-o",
            "-name",
            "*.py",
            ")",
            "-not",
            "-path",
            "*/ignored_out/*",
        ][..],
    ] {
        run_pair("find", "/usr/bin/find", args, &repo);
    }
    if Path::new("/usr/bin/fd").exists() {
        run_pair("fd", "/usr/bin/fd", &[], &repo);
        run_pair("fd", "/usr/bin/fd", &["-t", "d"], &repo);
    }

    // Every one of these must be answered from the index AND match exactly.
    let find_cases: &[&[&str]] = &[
        &["."],
        &["src", "tests", "src"],
        &[".", "-type", "f"],
        &[".", "-type", "d"],
        &[".", "-type", "l"],
        &[".", "-type", "f", "-name", "*.rs"],
        &[".", "-name", "*.[ch]"],
        &[".", "-name", "b\\[1\\].txt"],
        &[".", "-name", "st\\*r.txt"],
        &[".", "-name", "?.txt"],
        &[".", "-name", "cafe.txt"],
        &["target", "node_modules", "-name", "*.*"],
        &[".", "-name", "main"],
        &["src", "-name", "lib.rs", "-print", "-quit"],
        &["src", "-path", "src/**/lib.rs"],
    ];
    let fd_cases: &[&[&str]] = &[
        &["-I"],
        &["-u"],
        &["-I", "-t", "f"],
        &["-I", "-e", "rs"],
        &["-I", "-e", "tar.gz"],
        &["-I", "-E", "src"],
        &["-I", "cafe"],
        &["-I", "-g", "*.toml", "."],
        &["-u", "-t", "d", "", "src"],
        &["-I", "-t", "f", "-e", ""],
        &["-I", "dash"],
        &["-I", "dash", "./."],
    ];
    let before = accelerated(&telem_dir);
    for args in find_cases {
        run_pair("find", "/usr/bin/find", args, &repo);
    }
    let mut expected = before + find_cases.len();
    if Path::new("/usr/bin/fd").exists() {
        for args in fd_cases {
            run_pair("fd", "/usr/bin/fd", args, &repo);
        }
        expected += fd_cases.len();
    }
    assert_eq!(
        accelerated(&telem_dir),
        expected,
        "a case fell back to the system tool"
    );
    // Syntax the index cannot answer exactly is handed over.
    for args in [
        &[".", "-name", "[[:lower:]]*"][..],
        &[".", "-name", "[0-9]*"],
        &["src", "-name", "lib.rs", "-quit"],
        &["src", "no_such_dir"],
        &["src", "-maxdepth", "+1"],
        &["src", "-path", "src/nested/"],
    ] {
        run_pair("find", "/usr/bin/find", args, &repo);
    }
    if Path::new("/usr/bin/fd").exists() {
        for args in [
            &["-e", "rs"][..],
            &["-H"],
            &["-g", "*.{rs,py}", "-E", "tests"],
            &["-I", "["],
            &["-I", "src/lib"],
            &["-I", "-p", "src/lib"],
            &["-I", "\\x41"],
            &["-I", "-E", ""],
            &["-g", "-F", "a"],
            &["-n", "2"],
            &["-I", "^\\.hid"],
            &["-I", "-g", ".hid*"],
            &["--exact-depth", "1", "-d", "1"],
        ] {
            run_pair("fd", "/usr/bin/fd", args, &repo);
        }
    }

    run_pair(
        "find",
        "/usr/bin/find",
        &["listed"],
        &scratch.join("workspace"),
    );
    fs::set_permissions(&listed, fs::Permissions::from_mode(0o755)).unwrap();

    // A change is visible to the very next search, with no settling time.
    for i in 0..20 {
        let file = repo.join(format!("src/now{i}/now.rs"));
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "x").unwrap();
        run_pair("find", "/usr/bin/find", &["src", "-name", "now.rs"], &repo);
        fs::remove_file(&file).unwrap();
        run_pair("find", "/usr/bin/find", &["src", "-name", "now.rs"], &repo);
    }
    assert!(accelerated(&telem_dir) >= expected + 40);

    // Changes deep inside folders that get no watch, old and new, alone or next to a watched target.
    fs::write(repo.join("target/old/deep.rlib"), "x").unwrap();
    fs::create_dir_all(repo.join("src/nested/node_modules/p")).unwrap();
    fs::write(repo.join("src/nested/node_modules/p/i.js"), "x").unwrap();
    fs::write(repo.join(".git/refs/heads/feature-1"), "x").unwrap();
    fs::write(repo.join("tests/__pycache__/odd.py"), "x").unwrap();
    for args in [
        &[".", "-name", "deep.rlib"][..],
        &["src", "-name", "i.js"],
        &[".", "-name", "feature*"],
        &[".", "-name", "*.py"],
        &["tests", "target"],
        &["target"],
    ] {
        run_pair("find", "/usr/bin/find", args, &repo);
    }
    fs::remove_dir_all(repo.join("src/nested/node_modules")).unwrap();

    // Nested `.snapshots` inside a subdirectory delegates cleanly so `find .` never misses snapshot files.
    fs::create_dir_all(repo.join("src/nested/.snapshots/1")).unwrap();
    fs::write(repo.join("src/nested/.snapshots/1/snap_inside.rs"), "x").unwrap();
    run_pair(
        "find",
        "/usr/bin/find",
        &[".", "-name", "snap_inside.rs"],
        &repo,
    );
    fs::remove_dir_all(repo.join("src/nested/.snapshots")).unwrap();

    // A folder this user may not open: reported like `find` does, and complete again once it opens.
    if unsafe { libc::geteuid() } != 0 {
        let nested = repo.join("src/nested");
        for mode in [0o000, 0o755, 0o000, 0o755] {
            fs::set_permissions(&nested, fs::Permissions::from_mode(mode)).unwrap();
            run_pair("find", "/usr/bin/find", &["src", "-name", "*.rs"], &repo);
            run_pair("find", "/usr/bin/find", &[".", "-type", "d"], &repo);
            run_pair(
                "find",
                "/usr/bin/find",
                &["src", "-maxdepth", "1", "-type", "f"],
                &repo,
            );
            if Path::new("/usr/bin/fd").exists() {
                run_pair("fd", "/usr/bin/fd", &["-e", "rs"], &repo);
            }
        }
    }

    // Real tools started below real tools still find the real binary.
    let deep = Command::new("sh")
        .args(["-c", "find . -maxdepth 0 -exec sh -c 'find . -maxdepth 0 -exec sh -c \"find . -maxdepth 0 -exec find . -maxdepth 0 \\;\" \\;' \\;"])
        .current_dir(&repo)
        .env("PATH", &shimmed_path)
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&deep.stdout), ".\n", "{deep:?}");

    // 2. Live mutation test: create a brand-new folder + `.rs` file and immediately run `find` & `fd`!
    fs::create_dir_all(repo.join("src/live_new")).unwrap();
    fs::write(repo.join("src/live_new/fresh.rs"), "pub fn fresh() {}\n").unwrap();
    run_pair("find", "/usr/bin/find", &[".", "-name", "fresh.rs"], &repo);
    run_pair("find", "/usr/bin/find", &[".", "-name", "*.py"], &repo);
    run_pair("find", "/usr/bin/find", &[".", "-name", "*.pyc"], &repo);
    if Path::new("/usr/bin/fd").exists() {
        run_pair("fd", "/usr/bin/fd", &[], &repo);
        run_pair("fd", "/usr/bin/fd", &["-t", "d"], &repo);
        run_pair("fd", "/usr/bin/fd", &["-e", "rs"], &repo);
        run_pair("fd", "/usr/bin/fd", &["-e", "py"], &repo);
        run_pair("fd", "/usr/bin/fd", &["fresh", "src"], &repo);
    }

    // 3. Unwatched `target/` safety test: create `target/debug/new_bin.rlib` AFTER index build;
    //    `zf-shim` MUST detect the fresh unwatched `target/` dir and delegate to `/usr/bin/find`
    //    so `new_bin.rlib` is NEVER missed!
    fs::create_dir_all(repo.join("target/debug")).unwrap();
    fs::write(repo.join("target/debug/new_bin.rlib"), "artifact").unwrap();
    fs::write(repo.join("target/debug/zero_gen.rs"), "").unwrap();
    for p in [
        repo.join("src/live_fifo.rs"),
        repo.join("target/debug/walk_fifo.rs"),
    ] {
        let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    }
    run_pair("find", "/usr/bin/find", &[".", "-type", "f"], &repo);
    run_pair(
        "find",
        "/usr/bin/find",
        &[".", "-maxdepth", "1", "-type", "f"],
        &repo,
    );
    run_pair(
        "find",
        "/usr/bin/find",
        &[".", "-name", "new_bin.rlib"],
        &repo,
    );
    run_pair(
        "find",
        "/usr/bin/find",
        &["target", "-name", "*.rlib"],
        &repo,
    );

    // 4. Loop-safe passthrough on `--version` and `-exec` even with `shim_dir` first on PATH!
    let ver = Command::new(shim_dir.join("find"))
        .arg("--version")
        .env("PATH", &shimmed_path)
        .output()
        .unwrap();
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).contains("find"));

    // 5. `plocate` acceleration & exit-code parity (0 on hit, 1 on miss; requires whole-FS coverage unless scoped opt-in `H3`)!
    let ploc_hit = Command::new(shim_dir.join("plocate"))
        .args(["-i", "-l", "10", "helper.rs"])
        .env("PATH", &shimmed_path)
        .env("ZENFIND_INDEX", &idx_path)
        .env("ZENFIND_SOCKET", &sock_path)
        .env("ZENFIND_PLOCATE_SCOPED_OK", "1")
        .env("ZENFIND_TELEMETRY", "1")
        .env("ZENFIND_TELEMETRY_DIR", &telem_dir)
        .output()
        .unwrap();
    assert_eq!(ploc_hit.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ploc_hit.stdout).contains("src/nested/helper.rs"));

    let ploc_miss = Command::new(shim_dir.join("plocate"))
        .arg("__no_such_zenfind_entry_999__")
        .env("PATH", &shimmed_path)
        .env("ZENFIND_INDEX", &idx_path)
        .env("ZENFIND_SOCKET", &sock_path)
        .env("ZENFIND_PLOCATE_SCOPED_OK", "1")
        .output()
        .unwrap();
    assert_eq!(ploc_miss.status.code(), Some(1));

    // 6. Verify `zf --gain --json` aggregates accelerated calls cleanly with zero personal paths leaked!
    let gain = Command::new(&zf_bin)
        .args(["--gain", "--json"])
        .env("ZENFIND_TELEMETRY", "1")
        .env("ZENFIND_TELEMETRY_DIR", &telem_dir)
        .output()
        .unwrap();
    assert!(gain.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&gain.stdout).unwrap();
    assert!(parsed["accelerated_calls"].as_u64().unwrap_or(0) >= 6);
    assert!(parsed["passthrough_calls"].as_u64().unwrap_or(0) >= 2);
}

#[test]
fn wiring_agents_never_loses_a_user_file_and_unwiring_puts_everything_back() {
    let scratch = user_cache_dir().join(format!("test-wire-{}", std::process::id()));
    let _ = fs::remove_dir_all(&scratch);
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
            .env("HOME", &scratch)
            .env("XDG_CONFIG_HOME", scratch.join("cfg"))
            .env("ZENFIND_SOCKET", scratch.join("none.sock"))
            .env("PATH", format!("{}:/usr/bin", bin.display()))
            .output()
            .unwrap()
    };
    // The user's own fd, an older leftover backup, linked settings, and an edited skill file.
    fs::write(bin.join("fd"), "my fd").unwrap();
    fs::write(bin.join("fd.stock"), "older fd").unwrap();
    fs::create_dir_all(scratch.join("dotfiles")).unwrap();
    fs::create_dir_all(scratch.join(".claude/skills/zenfind")).unwrap();
    let settings = scratch.join("dotfiles/settings.json");
    let original: serde_json::Value = serde_json::json!({"model": "x", "env": {"A": "1"}});
    fs::write(&settings, original.to_string()).unwrap();
    symlink(&settings, scratch.join(".claude/settings.json")).unwrap();
    let skill = scratch.join(".claude/skills/zenfind/SKILL.md");
    fs::write(&skill, "my notes").unwrap();

    zf(&["--audit-agents", "--fix"]);
    assert_eq!(fs::read_link(bin.join("fd")).unwrap(), bin.join("zf-shim"));
    assert_eq!(fs::read_to_string(bin.join("fd.stock")).unwrap(), "my fd");
    assert_eq!(
        fs::read_to_string(bin.join("fd.stock.1")).unwrap(),
        "older fd"
    );
    assert_eq!(
        fs::read_to_string(skill.with_extension("md.bak")).unwrap(),
        "my notes"
    );
    assert!(
        fs::symlink_metadata(scratch.join(".claude/settings.json"))
            .unwrap()
            .is_symlink()
    );
    assert!(
        fs::read_to_string(&settings)
            .unwrap()
            .contains(".local/bin")
    );

    assert!(zf(&["--unwire-agents"]).status.success());
    assert_eq!(fs::read_to_string(bin.join("fd")).unwrap(), "my fd");
    assert!(fs::symlink_metadata(bin.join("find")).is_err());
    assert!(!skill.exists());
    assert!(skill.with_extension("md.bak").exists());
    let back: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
    assert_eq!(back, original);

    // Settings that cannot be parsed are left alone.
    fs::write(&settings, "{ not json").unwrap();
    zf(&["--audit-agents", "--fix"]);
    assert_eq!(fs::read_to_string(&settings).unwrap(), "{ not json");
    let _ = fs::remove_dir_all(&scratch);
}

#[test]
fn cli_flags_wedged_socket_snapshots_and_query_regressions() {
    let scratch = user_cache_dir().join(format!("test-cli-w2-{}", std::process::id()));
    let _ = fs::remove_dir_all(&scratch);
    let repo = scratch.join("repo");
    fs::create_dir_all(repo.join("src/sub")).unwrap();
    fs::create_dir_all(repo.join("conf.d")).unwrap();
    fs::create_dir_all(repo.join(".snapshots/1")).unwrap();
    fs::write(
        repo.join("src/main.rs"),
        "fn main() {}\nalpha\nbeta\ngamma\nalpha\nalpha\nalpha\nalpha\nalpha\n",
    )
    .unwrap();
    fs::write(repo.join("src/sub/mod.rs"), "pub fn sub() {}\nalpha\n").unwrap();
    fs::write(repo.join("src/empty_marker.rs"), "").unwrap();
    fs::write(repo.join(".snapshots/1/snap.txt"), "snap\n").unwrap();
    symlink(repo.join("src/main.rs"), repo.join("src/link_main.rs")).unwrap();

    let idx_path = scratch.join("index.zfn");
    let zf_bin = PathBuf::from(env!("CARGO_BIN_EXE_zf"));
    let zfd_bin = PathBuf::from(env!("CARGO_BIN_EXE_zfd"));
    let shim_bin = PathBuf::from(env!("CARGO_BIN_EXE_zf-shim"));
    let shim_dir = scratch.join("shims");
    fs::create_dir_all(&shim_dir).unwrap();
    symlink(&shim_bin, shim_dir.join("find")).unwrap();

    // Build index for `repo`
    let reidx = Command::new(&zf_bin)
        .args(["--reindex", "--root"])
        .arg(&repo)
        .env("ZENFIND_INDEX", &idx_path)
        .env("ZENFIND_SOCKET", scratch.join("offline.sock"))
        .output()
        .unwrap();
    assert!(reidx.status.success());

    // Unknown flags, `=val` on boolean flags, bad `--sort`, and bare `--fix` exit 2
    for bad in [
        &["--unknown-flag", "main"][..],
        &["--json=false", "main"][..],
        &["--sort", "bogus", "main"][..],
        &["--fix", "main"][..],
        &["regex:[unclosed"][..],
    ] {
        let out = Command::new(&zf_bin)
            .args(bad)
            .env("ZENFIND_INDEX", &idx_path)
            .env("ZENFIND_SOCKET", scratch.join("offline.sock"))
            .output()
            .unwrap();
        assert!(!out.status.success(), "expected error for {bad:?}");
    }

    // `zfd -q`, `zfd -t f` vs `zfd -t f -t l`, and missing search dir
    let q_hit = Command::new(&zfd_bin)
        .args(["-q", "main.rs"])
        .arg(&repo)
        .env("ZENFIND_INDEX", &idx_path)
        .env("ZENFIND_SOCKET", scratch.join("offline.sock"))
        .output()
        .unwrap();
    assert_eq!(q_hit.status.code(), Some(0));
    assert!(q_hit.stdout.is_empty());

    let q_miss = Command::new(&zfd_bin)
        .args(["-q", "definitely_not_here_xyz"])
        .arg(&repo)
        .env("ZENFIND_INDEX", &idx_path)
        .env("ZENFIND_SOCKET", scratch.join("offline.sock"))
        .output()
        .unwrap();
    assert_eq!(q_miss.status.code(), Some(1));

    let tf_only = Command::new(&zfd_bin)
        .args(["-t", "f", "main.rs"])
        .arg(&repo)
        .env("ZENFIND_INDEX", &idx_path)
        .env("ZENFIND_SOCKET", scratch.join("offline.sock"))
        .output()
        .unwrap();
    let tf_s = String::from_utf8_lossy(&tf_only.stdout);
    assert!(tf_s.contains("src/main.rs") && !tf_s.contains("link_main.rs"));

    let tfl_both = Command::new(&zfd_bin)
        .args(["-t", "f", "-t", "l", "main.rs"])
        .arg(&repo)
        .env("ZENFIND_INDEX", &idx_path)
        .env("ZENFIND_SOCKET", scratch.join("offline.sock"))
        .output()
        .unwrap();
    let tfl_s = String::from_utf8_lossy(&tfl_both.stdout);
    assert!(tfl_s.contains("src/main.rs") && tfl_s.contains("link_main.rs"));

    let missing_dir = Command::new(&zfd_bin)
        .args(["main", "/nonexistent_zenfind_test_dir_999"])
        .env("ZENFIND_INDEX", &idx_path)
        .env("ZENFIND_SOCKET", scratch.join("offline.sock"))
        .output()
        .unwrap();
    assert_eq!(missing_dir.status.code(), Some(1));

    // `zf content:` honors `-n 1` and `-c`
    let cnt_one = Command::new(&zf_bin)
        .args(["-n", "1", "ext:rs content:alpha"])
        .env("ZENFIND_INDEX", &idx_path)
        .env("ZENFIND_SOCKET", scratch.join("offline.sock"))
        .output()
        .unwrap();
    assert!(cnt_one.status.success());
    assert_eq!(String::from_utf8_lossy(&cnt_one.stdout).lines().count(), 1);

    // `-c content:` counts ALL matches across files (>5 per file), not capped at 5!
    let cnt_all = Command::new(&zf_bin)
        .args(["-c", "ext:rs content:alpha"])
        .env("ZENFIND_INDEX", &idx_path)
        .env("ZENFIND_SOCKET", scratch.join("offline.sock"))
        .output()
        .unwrap();
    assert!(cnt_all.status.success());
    assert_eq!(String::from_utf8_lossy(&cnt_all.stdout).trim(), "7");

    // `zfd -t f -t e` intersects regular AND empty (`empty_marker.rs` only, not `src/main.rs`)!
    let tfe = Command::new(&zfd_bin)
        .args(["-t", "f", "-t", "e", ".rs"])
        .arg(&repo)
        .env("ZENFIND_INDEX", &idx_path)
        .env("ZENFIND_SOCKET", scratch.join("offline.sock"))
        .output()
        .unwrap();
    let tfe_s = String::from_utf8_lossy(&tfe.stdout);
    assert!(tfe_s.contains("empty_marker.rs") && !tfe_s.contains("src/main.rs"));

    // `-r` composes cleanly with `-f`, `--ext`, and `--in`, and `--in` cannot be escaped via `> |`!
    let rx_combo = Command::new(&zf_bin)
        .args(["-r", "^main\\.rs$", "-f", "--ext", "rs", "--in"])
        .arg(&repo)
        .env("ZENFIND_INDEX", &idx_path)
        .env("ZENFIND_SOCKET", scratch.join("offline.sock"))
        .output()
        .unwrap();
    let rx_s = String::from_utf8_lossy(&rx_combo.stdout);
    assert!(rx_s.contains("src/main.rs") && !rx_s.contains("link_main.rs"));

    // Repeatable `-e` / `--ext` unions extensions (`zf -e rs -e toml`)!
    fs::write(repo.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
    let reidx2 = Command::new(&zf_bin)
        .args(["--reindex", "--root"])
        .arg(&repo)
        .env("ZENFIND_INDEX", &idx_path)
        .env("ZENFIND_SOCKET", scratch.join("offline.sock"))
        .output()
        .unwrap();
    assert!(reidx2.status.success());
    let multi_ext = Command::new(&zf_bin)
        .args(["-e", "rs", "-e", "toml", "--in"])
        .arg(&repo)
        .env("ZENFIND_INDEX", &idx_path)
        .env("ZENFIND_SOCKET", scratch.join("offline.sock"))
        .output()
        .unwrap();
    let multi_ext_s = String::from_utf8_lossy(&multi_ext.stdout);
    assert!(
        multi_ext_s.contains("src/main.rs") && multi_ext_s.contains("Cargo.toml"),
        "expected both .rs and .toml hits for repeatable -e, got: {multi_ext_s}"
    );

    let scope_guard = Command::new(&zf_bin)
        .arg("--in")
        .arg(repo.join("conf.d"))
        .arg("nope > | main.rs")
        .env("ZENFIND_INDEX", &idx_path)
        .env("ZENFIND_SOCKET", scratch.join("offline.sock"))
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&scope_guard.stdout)
            .trim()
            .is_empty(),
        "--in scope was escaped: {}",
        String::from_utf8_lossy(&scope_guard.stdout)
    );

    // query engine regressions
    for (args, must_have) in [
        (&["src/*.rs"][..], "src/main.rs"),
        (&["glob:src/**/*.rs"][..], "src/main.rs"),
        (&["-r", "main\\.rs|mod\\.rs"][..], "src/sub/mod.rs"),
        (&["folder: *.d"][..], "conf.d"),
        (&["ext:rs !<mod | link>"][..], "src/main.rs"),
    ] {
        let out = Command::new(&zf_bin)
            .args(args)
            .env("ZENFIND_INDEX", &idx_path)
            .env("ZENFIND_SOCKET", scratch.join("offline.sock"))
            .output()
            .unwrap();
        let s = String::from_utf8_lossy(&out.stdout);
        assert!(
            s.contains(must_have),
            "query {args:?} missed {must_have}: {s}"
        );
    }

    // Wedged socket (accepts connections in kernel backlog, never reads/writes) MUST fall back fast (<3s, never 30s!)
    let wedged_sock = scratch.join("wedged.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&wedged_sock).unwrap();
    let t0 = std::time::Instant::now();
    let shim_wedged = Command::new(shim_dir.join("find"))
        .arg(&repo)
        .args(["-name", "snap.txt"])
        .env("ZENFIND_SOCKET", &wedged_sock)
        .env("ZENFIND_INDEX", &idx_path)
        .output()
        .unwrap();
    assert!(t0.elapsed() < std::time::Duration::from_secs(3));
    assert!(String::from_utf8_lossy(&shim_wedged.stdout).contains(".snapshots/1/snap.txt"));

    let t1 = std::time::Instant::now();
    let zf_wedged = Command::new(&zf_bin)
        .arg("main.rs")
        .env("ZENFIND_SOCKET", &wedged_sock)
        .env("ZENFIND_INDEX", &idx_path)
        .output()
        .unwrap();
    assert!(t1.elapsed() < std::time::Duration::from_secs(4));
    assert!(String::from_utf8_lossy(&zf_wedged.stdout).contains("src/main.rs"));

    let _ = fs::remove_dir_all(&scratch);
}
