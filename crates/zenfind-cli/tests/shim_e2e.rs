//! End-to-end differential parity & live-consistency tests for `zf-shim` (`find`, `fd`, `plocate`), `zf`, and `zfd`.
// They compare with the system's own `find` and `fd`, and use FIFOs, permissions and signals throughout.
#![cfg(unix)]
// The tests that compare with GNU `find` only run where it is `/usr/bin/find`.
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use zenfind_core::TestScratchDir;
use zenfind_core::paths::ensure_private_dir;
use zenfind_core::protocol::{
    Request, Response, UNVOUCHED_PREFIX, read_frame, send_request, write_frame,
};

/// Every line, repeats included: a set would hide output printed twice.
fn sorted_lines(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut lines: Vec<Vec<u8>> = bytes.split(|&b| b == b'\n').map(<[u8]>::to_vec).collect();
    lines.sort();
    lines
}

fn mkfifo_at(path: &Path) {
    let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
}

fn real_fd_bin() -> Option<&'static str> {
    for cand in [
        "/usr/bin/fd",
        "/usr/local/bin/fd",
        "/opt/homebrew/bin/fd",
        "/usr/bin/fdfind",
    ] {
        if Path::new(cand).is_file() {
            return Some(cand);
        }
    }
    assert!(
        std::env::var_os("CI").is_none(),
        "CI=true but no system fd/fdfind binary found in standard paths"
    );
    None
}

fn write_files(base: &Path, files: &[(&str, &str)]) {
    for &(rel, body) in files {
        let dst = base.join(rel);
        fs::create_dir_all(dst.parent().unwrap()).unwrap();
        fs::write(dst, body).unwrap();
    }
}

struct TestHarness {
    scratch: PathBuf,
    idx_path: PathBuf,
    sock_path: PathBuf,
    telem_dir: PathBuf,
    shim_dir: PathBuf,
    shimmed_path: String,
    zf_bin: PathBuf,
    zfd_bin: PathBuf,
    daemon: Option<Child>,
    _scratch_guard: TestScratchDir,
}

fn newest_crate_source_mtime(dir: &Path) -> Option<std::time::SystemTime> {
    let mut newest: Option<std::time::SystemTime> = None;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            if ft.is_dir() {
                if name_s != "target" && !name_s.starts_with('.') {
                    stack.push(entry.path());
                }
            } else if (name_s == "Cargo.toml" || name_s.ends_with(".rs"))
                && let Ok(m) = entry.metadata().and_then(|m| m.modified())
            {
                newest = Some(newest.map_or(m, |prev| prev.max(m)));
            }
        }
    }
    newest
}

impl TestHarness {
    fn new(tag: &str) -> Self {
        #[cfg(unix)]
        unsafe {
            let mut rlim: libc::rlimit = std::mem::zeroed();
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) == 0 {
                let target = if rlim.rlim_max == libc::RLIM_INFINITY {
                    8192
                } else {
                    rlim.rlim_max.min(8192)
                };
                if rlim.rlim_cur < target {
                    rlim.rlim_cur = target;
                    let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &rlim);
                }
            }
        }
        let scratch_guard = TestScratchDir::new("zf-e2e", tag);
        let scratch = scratch_guard.path().to_path_buf();
        ensure_private_dir(&scratch).unwrap();

        let shim_dir = scratch.join("shims");
        fs::create_dir_all(&shim_dir).unwrap();
        let shim_bin = PathBuf::from(env!("CARGO_BIN_EXE_zf-shim"));
        for name in ["find", "fd", "plocate"] {
            symlink(&shim_bin, shim_dir.join(name)).unwrap();
        }
        let orig_path = std::env::var("PATH").unwrap_or_default();
        let shimmed_path = format!("{}:{orig_path}", shim_dir.display());

        Self {
            idx_path: scratch.join("index.zfn"),
            sock_path: scratch.join("zenfind.sock"),
            telem_dir: scratch.join("telemetry"),
            shim_dir,
            shimmed_path,
            zf_bin: PathBuf::from(env!("CARGO_BIN_EXE_zf")),
            zfd_bin: PathBuf::from(env!("CARGO_BIN_EXE_zfd")),
            scratch,
            daemon: None,
            _scratch_guard: scratch_guard,
        }
    }

    fn ensure_daemon_bin(&self) -> PathBuf {
        static BUILT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        BUILT
            .get_or_init(|| {
                let dir = self.zf_bin.parent().unwrap();
                let daemon_bin = dir.join("zenfindd");
                let ws_root = Path::new(env!("CARGO_MANIFEST_DIR"))
                    .parent()
                    .unwrap()
                    .parent()
                    .unwrap();
                let newest_src = [
                    ws_root.join("crates/zenfind-core"),
                    ws_root.join("crates/zenfind-daemon"),
                ]
                .iter()
                .filter_map(|p| newest_crate_source_mtime(p))
                .max();
                let stale = match (
                    fs::metadata(&daemon_bin).and_then(|m| m.modified()).ok(),
                    newest_src,
                ) {
                    (Some(dm), Some(sm)) => dm < sm,
                    _ => true,
                };
                if stale {
                    let manifest = ws_root.join("Cargo.toml");
                    let mut cmd = Command::new("cargo");
                    cmd.arg("build")
                        .arg("--quiet")
                        .arg("--manifest-path")
                        .arg(manifest)
                        .args(["-p", "zenfind-daemon", "--bin", "zenfindd"]);
                    if dir.ends_with("release") {
                        cmd.arg("--release");
                    }
                    assert!(cmd.status().unwrap().success());
                }
                daemon_bin
            })
            .clone()
    }

    fn wait_daemon_ready(&self) {
        let deadline = Instant::now() + Duration::from_secs(45);
        loop {
            if self.sock_path.exists()
                && let Ok(Response::Status(st)) = send_request(
                    &self.sock_path,
                    &Request::Status,
                    Duration::from_millis(500),
                )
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
    }

    fn start_daemon(&mut self, root: &Path) {
        let daemon_bin = self.ensure_daemon_bin();
        let child = Command::new(&daemon_bin)
            .arg("--socket")
            .arg(&self.sock_path)
            .arg("--index")
            .arg(&self.idx_path)
            .arg("--root")
            .arg(root)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn zenfindd");
        self.daemon = Some(child);
        self.wait_daemon_ready();
    }

    fn cmd(&self, bin: impl AsRef<OsStr>) -> Command {
        let mut c = Command::new(bin);
        c.env("PATH", &self.shimmed_path)
            .env("XDG_CONFIG_HOME", self.scratch.join("xdg_cfg"))
            .env_remove("GIT_CONFIG_COUNT")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_CONFIG_SYSTEM")
            .env("ZENFIND_INDEX", &self.idx_path)
            .env("ZENFIND_SOCKET", &self.sock_path)
            .env("ZENFIND_TELEMETRY", "1")
            .env("ZENFIND_TELEMETRY_DIR", &self.telem_dir);
        c
    }

    fn shim_cmd(&self, prog: &str) -> Command {
        self.cmd(self.shim_dir.join(prog))
    }

    fn run_zf(&self, args: &[&str]) -> Output {
        self.cmd(&self.zf_bin).args(args).output().unwrap()
    }

    fn run_zfd(&self, args: &[&str]) -> Output {
        self.cmd(&self.zfd_bin).args(args).output().unwrap()
    }

    fn zf_stdout(&self, args: &[&str]) -> String {
        String::from_utf8_lossy(&self.run_zf(args).stdout).into_owned()
    }

    fn zfd_stdout(&self, args: &[&str]) -> String {
        String::from_utf8_lossy(&self.run_zfd(args).stdout).into_owned()
    }

    fn plocate_scoped(&self, args: &[&str]) -> Output {
        self.shim_cmd("plocate")
            .args(args)
            .env("ZENFIND_PLOCATE_SCOPED_OK", "1")
            .output()
            .unwrap()
    }

    fn accelerated(&self) -> usize {
        fs::read_to_string(self.telem_dir.join("events.tsv"))
            .unwrap_or_default()
            .matches("\tdaemon_paths\t")
            .count()
    }

    fn run_pair(&self, prog: &str, sys_bin: &str, args: &[&str], cwd: &Path) {
        let shim_out = self
            .shim_cmd(prog)
            .args(args)
            .current_dir(cwd)
            .output()
            .unwrap();
        let sys_out = Command::new(sys_bin)
            .env("XDG_CONFIG_HOME", self.scratch.join("xdg_cfg"))
            .env_remove("GIT_CONFIG_COUNT")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_CONFIG_SYSTEM")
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
        if prog == "find" {
            let norm = |e: &[u8], b: &Path| {
                sorted_lines(
                    String::from_utf8_lossy(e)
                        .replace(b.to_str().unwrap(), prog)
                        .as_bytes(),
                )
            };
            assert_eq!(
                norm(&shim_out.stderr, &self.shim_dir.join(prog)),
                norm(&sys_out.stderr, Path::new(sys_bin)),
                "stderr mismatch for {prog} {args:?}"
            );
        }
    }

    fn check_find(&self, cwd: &Path, lines: &str) -> usize {
        let specs: Vec<&str> = lines.trim().lines().map(str::trim).collect();
        for spec in &specs {
            let args: Vec<&str> = spec.split_whitespace().collect();
            self.run_pair("find", "/usr/bin/find", &args, cwd);
        }
        specs.len()
    }

    fn check_fd(&self, cwd: &Path, specs: &[&str]) -> usize {
        let cases: Vec<Vec<&str>> = specs
            .iter()
            .map(|s| s.split_whitespace().collect())
            .collect();
        let refs: Vec<&[&str]> = cases.iter().map(Vec::as_slice).collect();
        self.check_fd_raw(cwd, &refs)
    }

    fn check_fd_lines(&self, cwd: &Path, lines: &str) -> usize {
        let specs: Vec<&str> = lines.trim().lines().map(str::trim).collect();
        self.check_fd(cwd, &specs)
    }

    fn check_fd_raw(&self, cwd: &Path, cases: &[&[&str]]) -> usize {
        let Some(fd_bin) = real_fd_bin() else {
            return 0;
        };
        for args in cases {
            self.run_pair("fd", fd_bin, args, cwd);
        }
        cases.len()
    }
}

impl Drop for TestHarness {
    fn drop(&mut self) {
        if let Some(ref mut child) = self.daemon {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = Command::new("chmod")
            .args(["-R", "u+rwx"])
            .arg(&self.scratch)
            .status();
        let _ = fs::remove_dir_all(&self.scratch);
    }
}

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
    // Upstream `fd` (`ignore >= 0.4.34`) hides `.dot.`, whereas older distro-packaged `fd`
    // builds linked against `ignore <= 0.4.33` had the `!ends_with(".")` bug.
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

    // 1. Differential parity across relative, `./`, trailing-slash, boolean OR, and `-path` find queries!
    h.check_find(
        &repo,
        ". -name *.rs\n./ -type f -name *.toml\nsrc -name *.rs\nsrc/ -maxdepth 2 -type f\n\
         . ( -name *.rs -o -name *.py ) -not -path */ignored_out/*",
    );
    h.check_fd(&repo, &["", "-t d"]);

    // Every one of these must be answered from the index AND match exactly.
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

    // Syntax the index cannot answer exactly is handed over.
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

    // A change is visible to the very next search, with no settling time.
    for i in 0..20 {
        let file = repo.join(format!("src/now{i}/now.rs"));
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "x").unwrap();
        h.check_find(&repo, "src -name now.rs");
        fs::remove_file(&file).unwrap();
        h.check_find(&repo, "src -name now.rs");
    }
    assert!(h.accelerated() >= expected + 40);

    // Changes deep inside folders that get no watch, old and new, alone or next to a watched target.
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

    // Nested `.snapshots` inside a subdirectory delegates cleanly so `find .` never misses snapshot files.
    write_files(&repo, &[("src/nested/.snapshots/1/snap_inside.rs", "x")]);
    h.check_find(&repo, ". -name snap_inside.rs");
    fs::remove_dir_all(repo.join("src/nested/.snapshots")).unwrap();

    // A folder this user may not open: reported like `find` does, and complete again once it opens.
    if unsafe { libc::geteuid() } != 0 {
        let nested = repo.join("src/nested");
        for mode in [0o000, 0o755, 0o000, 0o755] {
            fs::set_permissions(&nested, fs::Permissions::from_mode(mode)).unwrap();
            h.check_find(&repo, "src -name *.rs\n. -type d\nsrc -maxdepth 1 -type f");
            h.check_fd(&repo, &["-e rs"]);
        }
    }

    // Real tools started below real tools still find the real binary.
    let deep = h
        .cmd("sh")
        .args(["-c", "find . -maxdepth 0 -exec sh -c 'find . -maxdepth 0 -exec sh -c \"find . -maxdepth 0 -exec find . -maxdepth 0 \\;\" \\;' \\;"])
        .current_dir(&repo)
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&deep.stdout), ".\n", "{deep:?}");

    // 2. Live mutation test: create a brand-new folder + `.rs` file and immediately run `find` & `fd`!
    write_files(&repo, &[("src/live_new/fresh.rs", "pub fn fresh() {}\n")]);
    h.check_find(&repo, ". -name fresh.rs\n. -name *.py\n. -name *.pyc");
    h.check_fd(&repo, &["", "-t d", "-e rs", "-e py", "fresh src"]);

    // 3. Unwatched `target/` safety test!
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

    // 4. Loop-safe passthrough on `--version` even with `shim_dir` first on PATH!
    let ver = h.shim_cmd("find").arg("--version").output().unwrap();
    assert!(ver.status.success() && String::from_utf8_lossy(&ver.stdout).contains("find"));

    // 5. `plocate` acceleration & exit-code parity (0 on hit, 1 on miss)!
    let ploc_hit = h.plocate_scoped(&["-i", "-l", "10", "helper.rs"]);
    assert_eq!(ploc_hit.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ploc_hit.stdout).contains("src/nested/helper.rs"));
    let ploc_miss = h.plocate_scoped(&["__no_such_zenfind_entry_999__"]);
    assert_eq!(ploc_miss.status.code(), Some(1));

    // 6. Verify both `zf --gain --json` and unified `zf gain --json` aggregate accelerated calls cleanly!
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

    // A second user edit to SKILL.md after `.bak` already exists is preserved in `.bak.<unix_sec>`.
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

/// `install.sh` installs `zf` alone and links the other names to it.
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
    // The name to run, its standalone binary, whether the index must answer, and the arguments.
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
            // Not known to be alike in the `find` of macOS.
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
            // Each binary comes first on its own `PATH`, so finding itself again would loop.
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
                // `find` puts the path it was started as in front of its messages.
                let err = String::from_utf8_lossy(&out.stderr).replace(bin.to_str().unwrap(), name);
                let served = h.accelerated() - before;
                (out.status.code(), sorted_lines(&out.stdout), err, served)
            };
            let got = run(&dir.join(name), dir);
            let ctx = format!("{} {args:?}", dir.join(name).display());
            assert_eq!(got, run(standalone, &h.shim_dir), "{ctx}");
            assert_eq!(got.3, usize::from(from_index), "{ctx}");
        }
        // A closed stdout is only visible before the runtime starts, so this needs the early check in `zf`.
        let shut = h
            .cmd("sh")
            .args(["-c", "\"$0\" src >&-"])
            .arg(dir.join("find"))
            .current_dir(&repo)
            .output()
            .unwrap();
        assert_eq!(shut.status.code(), Some(1), "{shut:?}");
        assert!(String::from_utf8_lossy(&shut.stderr).contains("Bad file descriptor"));

        // Under its own name it is still `zf`.
        let zf = h.cmd(dir.join("zf")).arg("--version").output().unwrap();
        assert!(zf.stdout.starts_with(b"zf "), "{zf:?}");
    }
}

/// With no `zf-shim` around, the command links point at `zf`; with a hard-linked one, at that.
#[test]
fn agents_can_be_wired_to_a_single_installed_binary() {
    let h = TestHarness::new("test-wire-single");
    for with_link in [false, true] {
        let home = h.scratch.join(format!("home-{with_link}"));
        let bin = home.join(".local/bin");
        fs::create_dir_all(&bin).unwrap();
        // Hard-link rather than `fs::copy` so concurrent `fork()` calls in sibling test threads
        // never inherit an open writable executable descriptor (`ETXTBSY` on Linux).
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

    // `zfd` sharkdp/fd regex default parity + shell-glob convenience fallback (`*.rs`)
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

    // `zf find -size`: bare unitless = 512-byte blocks vs `c` = bytes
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

    // `zf --daemon` reports an error when `zenfindd` exits non-zero immediately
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

    // Wedged socket MUST fall back fast (<3s, never 30s!)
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

    // Restore non-wedged socket path for standalone `zfd` regex + root-anchored `-E` checks!
    h.sock_path = h.scratch.join("clean_unused.sock");
    let zfd_rx = String::from_utf8_lossy(&h.run_zfd(&["main.*\\.rs", repo_s]).stdout).into_owned();
    assert!(
        zfd_rx.contains("src/main.rs"),
        "zfd regex auto-detection missed src/main.rs: {zfd_rx}"
    );

    // `-E` matching an ancestor folder name above `repo_s` MUST NOT wipe out hits inside `repo_s`!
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

    // Wave 3: `zfd -g '*.{rs,toml}'` and `zfd -E '*.{rs,toml}'` brace-glob expansion!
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

    // Wave 4: `-E` glob `/` boundary (`-E 'sub*.rs'` must NOT exclude `src/sub/mod.rs`),
    // case-sensitive `-E` by default, `-p -g` `/` boundary, `\S` smart-case, and `zf grep`!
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
    // Real `fd` keeps `-E` / `--exclude` case-sensitive even when `-i` is passed for the search pattern!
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
    // Wave 5: `zf grep -F -l --in`, `zf status --json`, `zfd -p -g` bracket class `[_-]`, and multi-`-S`!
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

    // Round 1 CLI upgrades:
    // 1. `zf grep --in DIR PAT` and `zf grep --days 3 PAT` (flag before pattern!)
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

    // 2. `zf find -size` GNU ceiling-rounding parity (`-1M` == 0B only, `1M` == 1B..=1MiB)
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

    // 3. Unindexed directory stderr warnings across `zf --in`, `zf grep --in`, `zf find`, and `zfd`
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

    // 4. Local telemetry for `zf grep`, `zf tree`, `zf recent` and `zf find`, with no daemon running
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
    for expected_mode in ["content", "daemon_tree", "offline_recent", "offline_find"] {
        assert!(
            zf_events.contains(expected_mode),
            "missing telemetry mode {expected_mode} in events.tsv:\n{zf_events}"
        );
    }
}

/// `zf grep` must be usable in scripts the way `grep` is: exit codes, `-w`, and no silent cut-off.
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
        // A filename search without matches is still a success.
        (&["no_such_name"], 0, 0),
        // `-w` applies to the text, never to the filename terms (`note` is not a whole word there).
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

    // `grep PATTERN DIR` habit: the folder is taken as a file name, so say how to search inside it.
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

    // The newest 1,000 files are searched; the only match is in the oldest one.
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
        // `-c` looks at 2,000 files, so it reaches the match.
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

/// Build output is newer than the sources, so searching it would use up the 1,000-file cap first.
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
        // A filename search still covers everything.
        assert!(h.zf_stdout(&["built_0001"]).contains("built_0001.rs"));
    }
}

/// Inputs `fd` refuses must not quietly mean something else in `zfd`.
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

    // `zf` itself keeps accepting either case.
    let zf_out = h.zf_stdout(&["--within", "30M", "main.rs"]);
    assert!(zf_out.contains("src/main.rs"), "zf 30M: {zf_out}");
}

fn sorted_records(bytes: &[u8], sep: u8) -> Vec<Vec<u8>> {
    let mut recs: Vec<Vec<u8>> = bytes.split(|&b| b == sep).map(<[u8]>::to_vec).collect();
    recs.sort();
    recs
}

fn set_file_mtime_ns(path: &Path, sec: i64, nsec: i64) {
    let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    let times = [
        libc::timespec {
            tv_sec: sec,
            tv_nsec: nsec,
        },
        libc::timespec {
            tv_sec: sec,
            tv_nsec: nsec,
        },
    ];
    assert_eq!(
        unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), 0) },
        0
    );
}

fn set_file_mtime_sec(path: &Path, sec: i64) {
    set_file_mtime_ns(path, sec, 500_000_000);
}

#[cfg(target_os = "linux")]
#[test]
fn round1_find_fd_stat_prune_printf_multitype_and_sigpipe_parity() {
    use std::os::unix::fs::MetadataExt;

    let mut h = TestHarness::new("test-shim-r1");
    let ws = h.scratch.join("workspace");
    let repo = ws.join("proj");
    for d in [
        "src/sub",
        "empty_dir",
        "nonempty_dir",
        "node_modules/pkg",
        "packages/app/node_modules/react",
        ".git/objects/aa",
        "packages/app/.git/refs",
        "sizes",
        "times",
        "perms",
        "links",
    ] {
        fs::create_dir_all(repo.join(d)).unwrap();
    }

    write_files(
        &repo,
        &[
            ("src/main.rs", "fn main() {}\n"),
            ("src/sub/util.rs", "pub fn u() {}\n"),
            ("Cargo.toml", "[package]\nname = \"proj\"\n"),
            ("README.md", "# proj\n"),
            ("nonempty_dir/item.txt", "hi\n"),
            ("empty_file.txt", ""),
            ("node_modules/pkg/index.js", "module.exports = 1;\n"),
            (
                "packages/app/node_modules/react/index.js",
                "export default 2;\n",
            ),
            ("packages/app/index.js", "console.log('keep');\n"),
            (".git/HEAD", "ref: refs/heads/main\n"),
            (".git/objects/aa/bb", "blob"),
            ("packages/app/.git/refs/main", "deadbeef\n"),
        ],
    );

    // Real FIFO + symlinks (including uppercase target for -ilname and 0-len target check for -empty)
    mkfifo_at(&repo.join("fifo_entry.rs"));
    symlink("Cargo.toml", repo.join("links/cargo_ref.lnk")).unwrap();
    symlink("src/Main.RS", repo.join("links/mixed_case.lnk")).unwrap();

    // Hard link so nlink == 2
    write_files(&repo, &[("links/orig.txt", "hardlink-body\n")]);
    fs::hard_link(repo.join("links/orig.txt"), repo.join("links/hard2.txt")).unwrap();
    let orig_meta = fs::symlink_metadata(repo.join("links/orig.txt")).unwrap();
    let orig_ino = orig_meta.ino();
    let my_uid = orig_meta.uid();
    let my_gid = orig_meta.gid();

    // Controlled sizes for GNU ceiling rounding
    fs::write(repo.join("sizes/s0.bin"), b"").unwrap();
    fs::write(repo.join("sizes/s1.bin"), b"a").unwrap();
    fs::write(repo.join("sizes/s512.bin"), vec![b'b'; 512]).unwrap();
    fs::write(repo.join("sizes/s513.bin"), vec![b'c'; 513]).unwrap();
    fs::write(repo.join("sizes/s1024.bin"), vec![b'd'; 1024]).unwrap();
    fs::write(repo.join("sizes/s1m.bin"), vec![b'e'; 1_048_576]).unwrap();
    fs::write(repo.join("sizes/s1m_plus1.bin"), vec![b'f'; 1_048_577]).unwrap();

    // Controlled permissions (including low octal 0o007 for %m formatting & executable bit)
    write_files(
        &repo,
        &[
            ("perms/exec.sh", "#!/bin/sh\n"),
            ("perms/ro.txt", "ro\n"),
            ("perms/odd_seven.txt", "seven\n"),
        ],
    );
    fs::set_permissions(
        repo.join("perms/exec.sh"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::set_permissions(repo.join("perms/ro.txt"), fs::Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(
        repo.join("perms/odd_seven.txt"),
        fs::Permissions::from_mode(0o607),
    )
    .unwrap();

    // Controlled timestamps well away from second boundaries (30s, 5m, 12h, 36h, 5d ago)
    let now_sec = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    for (rel, delta) in [
        ("times/t_30s.txt", -30),
        ("times/t_5m.txt", -300),
        ("times/t_12h.txt", -43_200),
        ("times/t_36h.txt", -129_600),
        ("times/t_5d.txt", -432_000),
    ] {
        write_files(&repo, &[(rel, "time\n")]);
        set_file_mtime_sec(&repo.join(rel), now_sec + delta);
    }
    let ref_epoch = now_sec - 1_800; // 30 minutes ago (between t_5m and t_12h)
    write_files(&repo, &[("times/ref_marker.txt", "ref\n")]);
    set_file_mtime_sec(&repo.join("times/ref_marker.txt"), ref_epoch);

    h.start_daemon(&ws);

    // 1. Multi-type masks (`-type f,d`, `( -type f -o -type d )`, `fd -t f -t d`, `fd --max-results 0`)
    // MUST exclude real FIFO `fifo_entry.rs` AND MUST all be accelerated by the index!
    let before_mt = h.accelerated();
    let n_mt_find = h.check_find(
        &repo,
        ". -type f,d\n. -type f,l\n. -type d,l\n. -type f,d,l\n\
         . ( -type f -o -type d )\n. ( -type f -o -type l )",
    );
    let mt_out = h
        .shim_cmd("find")
        .args([".", "-type", "f,d"])
        .current_dir(&repo)
        .output()
        .unwrap();
    assert!(
        !String::from_utf8_lossy(&mt_out.stdout).contains("fifo_entry.rs"),
        "find -type f,d leaked FIFO!"
    );
    let n_mt_fd = h.check_fd_lines(
        &repo,
        "-I -t f -t d\n-I -t f -t l\n-I --max-results 0\n-I --max-results=0 -e rs",
    );
    assert_eq!(
        h.accelerated(),
        before_mt + n_mt_find + n_mt_fd + 1,
        "multi-type or --max-results 0 fell back unexpectedly"
    );

    // 2. Live-lstat `StatPred` differential parity (`-size`, `-mmin`, `-mtime`, `-newer`, `-newermt`,
    //    `-empty`, `-perm`, `-executable`, `-readable`, `-writable`, `-links`, `-inum`, `-uid`, `-gid`, `-lname`, `-ilname`)!
    let before_stat = h.accelerated();
    let stat_specs = format!(
        "sizes -type f -size 0\n\
         sizes -type f -size +0\n\
         sizes -type f -size -0\n\
         sizes -type f -size -1M\n\
         sizes -type f -size 1M\n\
         sizes -type f -size +1M\n\
         sizes -type f -size 1\n\
         sizes -type f -size 2\n\
         sizes -type f -size -2\n\
         sizes -type f -size +512c\n\
         times -type f -mmin -2\n\
         times -type f -mmin +2\n\
         times -type f -mmin +10\n\
         times -type f -mtime 0\n\
         times -type f -mtime -1\n\
         times -type f -mtime +0\n\
         times -type f -mtime 1\n\
         times -type f -mtime +2\n\
         times -type f -newer times/ref_marker.txt\n\
         times -type f -newermt @{ref_epoch}\n\
         times -type f -newermt 2020-01-01T00:00:00Z\n\
         times -type f -newermt 2020-01-01\n\
         . -empty\n\
         . -type f -empty\n\
         . -type d -empty\n\
         perms -perm 755\n\
         perms -perm 0644\n\
         perms -perm 607\n\
         perms -perm -111\n\
         perms -perm /111\n\
         perms -executable\n\
         perms -readable\n\
         perms -writable\n\
         links -links 2\n\
         links -links +1\n\
         links -inum {orig_ino}\n\
         links -uid {my_uid}\n\
         links -gid {my_gid}\n\
         . -lname *.toml\n\
         . -ilname *main.rs"
    );
    let n_stat = h.check_find(&repo, &stat_specs);
    assert_eq!(
        h.accelerated(),
        before_stat + n_stat,
        "a StatPred query unexpectedly fell back to /usr/bin/find"
    );

    // Also verifylive disk mutation of file size WITHOUT rename/create is seen immediately by `find -size`
    // because `StatPred` never pushes stale size/mtime into the index query!
    fs::write(repo.join("sizes/s0.bin"), vec![b'x'; 4096]).unwrap();
    h.check_find(&repo, "sizes -type f -size 0\nsizes -type f -size +2k");
    fs::write(repo.join("sizes/s0.bin"), b"").unwrap();

    // Passthrough edge cases for `-newer` (missing file), `-perm /000` (GNU warning), symbolic `-perm /u+x`,
    // relative `-newermt`, and unreadable `-empty` directory!
    h.check_find(
        &repo,
        "times -newer times/does_not_exist_xyz\n\
         perms -perm /000\n\
         perms -perm /u+x",
    );
    let rel_date_args = ["times", "-type", "f", "-newermt", "2 days ago"];
    h.run_pair("find", "/usr/bin/find", &rel_date_args, &repo);
    if unsafe { libc::geteuid() } != 0 {
        let locked = repo.join("locked_empty");
        fs::create_dir_all(&locked).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        h.check_find(&repo, ". -empty");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_dir(&locked).unwrap();
    }

    // 3. Classic `-prune` (`P -prune -o Q -print`, implicit `-print`, multi-prune, `-mindepth`)
    //    and top-level `-o` multi-print (`A -print -o B -print`, `A -o B -print`)!
    let before_pr = h.accelerated();
    let n_pr = h.check_find(
        &repo,
        ". -name node_modules -prune -o -name *.js -print\n\
         . ( -name node_modules -o -name .git ) -prune -o -type f -print\n\
         . -name node_modules -prune -o -name .git -prune -o -print\n\
         . -path */node_modules -prune -o -name *.js -print\n\
         . -name node_modules -prune -o -type f\n\
         . -mindepth 2 -name node_modules -prune -o -name *.js -print\n\
         . -name *.rs -print -o -name *.toml -print\n\
         . -name *.rs -o -name *.toml -print",
    );
    assert_eq!(
        h.accelerated(),
        before_pr + n_pr,
        "a -prune or multi-print -o query unexpectedly fell back"
    );
    // Also verify `-print0` multi-branch `-o` AND mixed `-print`/`-print0` passthrough!
    for p0_args in [
        &[
            ".", "-name", "*.rs", "-print0", "-o", "-name", "*.toml", "-print0",
        ][..],
        &[
            ".", "-name", "*.rs", "-print", "-o", "-name", "*.toml", "-print0",
        ][..],
    ] {
        let s_out = h
            .shim_cmd("find")
            .args(p0_args)
            .current_dir(&repo)
            .output()
            .unwrap();
        let g_out = Command::new("/usr/bin/find")
            .args(p0_args)
            .current_dir(&repo)
            .output()
            .unwrap();
        assert_eq!(s_out.status.code(), g_out.status.code());
        assert_eq!(
            sorted_records(&s_out.stdout, 0),
            sorted_records(&g_out.stdout, 0)
        );
    }

    // 4. Safe `-printf` byte-for-byte parity against `/usr/bin/find`!
    let before_pf = h.accelerated();
    let fmt = "%p|%f|%h|%P|%s|%d|%i|%n|%m|%y|%T@|%%\t\n";
    for root_arg in [".", "./", "src", "src/", "perms", "links"] {
        let pf_args = [root_arg, "-printf", fmt];
        h.run_pair("find", "/usr/bin/find", &pf_args, &repo);
    }
    let pf_prune_args = [
        ".",
        "-name",
        "node_modules",
        "-prune",
        "-o",
        "-name",
        "*.js",
        "-printf",
        "%P:%f\n",
    ];
    h.run_pair("find", "/usr/bin/find", &pf_prune_args, &repo);
    let pf0_args = ["src", "-printf", r"%p\0"];
    let pf0_shim = h
        .shim_cmd("find")
        .args(pf0_args)
        .current_dir(&repo)
        .output()
        .unwrap();
    let pf0_gnu = Command::new("/usr/bin/find")
        .args(pf0_args)
        .current_dir(&repo)
        .output()
        .unwrap();
    assert_eq!(
        sorted_records(&pf0_shim.stdout, 0),
        sorted_records(&pf0_gnu.stdout, 0)
    );
    assert_eq!(
        h.accelerated(),
        before_pf + 8,
        "whitelisted -printf unexpectedly fell back"
    );
    // Non-whitelisted `%TY` cleanly passes through and matches `/usr/bin/find`
    h.run_pair(
        "find",
        "/usr/bin/find",
        &["src", "-printf", "%TY:%p\n"],
        &repo,
    );

    // 5. Static telemetry reasons (zero user-string leakage!) and `exec_flag` direct exec
    let _ = fs::remove_file(h.telem_dir.join("events.tsv"));
    let _ = h
        .shim_cmd("find")
        .args([".", "-name", "no_such_file_del_xyz", "-delete"])
        .current_dir(&repo)
        .output()
        .unwrap();
    let _ = h
        .shim_cmd("find")
        .args([".", "-maxdepth", "0", "-ls"])
        .current_dir(&repo)
        .output()
        .unwrap();
    let _ = h
        .shim_cmd("find")
        .args([".", "-super_secret_unknown_flag_98765"])
        .current_dir(&repo)
        .output()
        .unwrap();
    let telem = fs::read_to_string(h.telem_dir.join("events.tsv")).unwrap_or_default();
    assert!(
        telem.contains("passthrough:exec_flag"),
        "missing exec_flag:\n{telem}"
    );
    assert!(
        telem.contains("passthrough:unsupported_predicate:-ls"),
        "missing -ls static reason:\n{telem}"
    );
    assert!(
        telem.contains("passthrough:unsupported_predicate:other"),
        "missing :other static reason:\n{telem}"
    );
    assert!(
        !telem.contains("super_secret_unknown_flag_98765"),
        "user flag string leaked into telemetry:\n{telem}"
    );

    // 6. Closed-pipe `SIGPIPE` exit-status parity (`141` under `set -o pipefail`)!
    let bulk = repo.join("bulk_pipe");
    fs::create_dir_all(&bulk).unwrap();
    for i in 0..1_800 {
        fs::write(
            bulk.join(format!(
                "long_filename_padding_for_sigpipe_buffer_flush_{i:04}.txt"
            )),
            "x",
        )
        .unwrap();
    }
    // Wait briefly so watcher incorporates `bulk_pipe` or scans cleanly
    let _ = fs::remove_file(h.telem_dir.join("events.tsv"));
    let pipe_shim = h
        .cmd("bash")
        .args([
            "-c",
            "set -o pipefail; find bulk_pipe | head -n 1 >/dev/null",
        ])
        .current_dir(&repo)
        .output()
        .unwrap();
    let pipe_gnu = Command::new("bash")
        .args([
            "-c",
            "set -o pipefail; /usr/bin/find bulk_pipe | head -n 1 >/dev/null",
        ])
        .current_dir(&repo)
        .output()
        .unwrap();
    assert_eq!(
        pipe_shim.status.code(),
        Some(141),
        "expected SIGPIPE exit 141 from shimmed find under pipefail, got {:?}",
        pipe_shim.status.code()
    );
    assert_eq!(pipe_shim.status.code(), pipe_gnu.status.code());
    let pipe_telem = fs::read_to_string(h.telem_dir.join("events.tsv")).unwrap_or_default();
    assert!(
        pipe_telem.contains("\tdaemon_paths\t"),
        "expected daemon_paths telemetry recorded before SIGPIPE exit:\n{pipe_telem}"
    );

    // 7. Round 2 parity: `fd | head -n 1` closed pipe exit `1`, `fd` static flag telemetry,
    //    `find . >&-` closed stdout exit `1`, `-type f,f` rejection, `-noleaf`/`-nowarn`,
    //    pre-1970 `%T@`, live `zf --reindex --root` via `ZENFIND_SOCKET`, `-lname` symlink
    //    narrowing over >30k files, and instant `total_matches > STAT_CAP` handoff!
    if Path::new("/usr/bin/fd").exists() {
        let _ = fs::remove_file(h.telem_dir.join("events.tsv"));
        let fd_pipe_shim = h
            .cmd("bash")
            .args([
                "-c",
                "set -o pipefail; fd -I . bulk_pipe | head -n 1 >/dev/null",
            ])
            .current_dir(&repo)
            .output()
            .unwrap();
        let fd_pipe_real = Command::new("bash")
            .args([
                "-c",
                "set -o pipefail; /usr/bin/fd -I . bulk_pipe | head -n 1 >/dev/null",
            ])
            .current_dir(&repo)
            .output()
            .unwrap();
        assert_eq!(fd_pipe_shim.status.code(), Some(1));
        assert_eq!(fd_pipe_shim.status.code(), fd_pipe_real.status.code());
        let fd_pipe_telem = fs::read_to_string(h.telem_dir.join("events.tsv")).unwrap_or_default();
        assert!(
            fd_pipe_telem.contains("fd\tdaemon_paths\t"),
            "expected fd daemon_paths telemetry on closed pipe:\n{fd_pipe_telem}"
        );

        let _ = fs::remove_file(h.telem_dir.join("events.tsv"));
        for fd_args in [
            &["-l", "main.rs"][..],
            &["-X", "true", "main.rs"],
            &["--changed-within", "1d", "main.rs"],
            &["--super_secret_fd_flag_98765"],
            &["-Z"],
        ] {
            let _ = h.shim_cmd("fd").args(fd_args).current_dir(&repo).output();
        }
        let fd_telem = fs::read_to_string(h.telem_dir.join("events.tsv")).unwrap_or_default();
        for expected in [
            "passthrough:unsupported_short:-l",
            "passthrough:unsupported_short:-X",
            "passthrough:unsupported_long:--changed-within",
            "passthrough:unsupported_long:other",
            "passthrough:unsupported_short:other",
        ] {
            assert!(
                fd_telem.contains(expected),
                "missing fd telemetry {expected}:\n{fd_telem}"
            );
        }
        assert!(
            !fd_telem.contains("super_secret_fd_flag_98765"),
            "fd user flag string leaked into telemetry:\n{fd_telem}"
        );
    }

    // Closed stdout `>&-` (`EBADF`): exit 1 + stderr on non-empty output, exit 0 on 0 matches
    let ebadf_shim = h
        .cmd("bash")
        .args(["-c", "find src >&-"])
        .current_dir(&repo)
        .output()
        .unwrap();
    let ebadf_gnu = Command::new("bash")
        .args(["-c", "/usr/bin/find src >&-"])
        .current_dir(&repo)
        .output()
        .unwrap();
    assert_eq!(ebadf_shim.status.code(), Some(1));
    assert_eq!(ebadf_shim.status.code(), ebadf_gnu.status.code());
    assert!(
        String::from_utf8_lossy(&ebadf_shim.stderr).contains("Bad file descriptor"),
        "expected Bad file descriptor on stderr for `find src >&-`, got {:?}",
        String::from_utf8_lossy(&ebadf_shim.stderr)
    );
    let ebadf_empty_shim = h
        .cmd("bash")
        .args(["-c", "find src -name __no_such_r2_file__ >&-"])
        .current_dir(&repo)
        .output()
        .unwrap();
    let ebadf_empty_gnu = Command::new("bash")
        .args(["-c", "/usr/bin/find src -name __no_such_r2_file__ >&-"])
        .current_dir(&repo)
        .output()
        .unwrap();
    assert_eq!(ebadf_empty_shim.status.code(), Some(0));
    assert_eq!(
        ebadf_empty_shim.status.code(),
        ebadf_empty_gnu.status.code()
    );
    assert!(ebadf_empty_shim.stderr.is_empty());

    // Duplicate `-type f,f` rejected identically to GNU `find`
    let _ = fs::remove_file(h.telem_dir.join("events.tsv"));
    h.run_pair("find", "/usr/bin/find", &[".", "-type", "f,f"], &repo);
    let dup_telem = fs::read_to_string(h.telem_dir.join("events.tsv")).unwrap_or_default();
    assert!(dup_telem.contains("passthrough:duplicate_type"));

    // Harmless `-noleaf` and `-nowarn` options accelerated when before predicates
    let before_nl = h.accelerated();
    let n_nl = h.check_find(
        &repo,
        ". -noleaf -name *.rs\n. -nowarn -maxdepth 2 -type f\n. -maxdepth 2 -noleaf -nowarn -name *.toml",
    );
    assert_eq!(h.accelerated(), before_nl + n_nl);

    // Pre-1970 fractional timestamps in `-printf %T@` (1969-12-31T23:59:58.5Z => -2.5000000000)
    for (rel, sec, nsec) in [
        ("times/pre70_half.txt", -2i64, 500_000_000i64),
        ("times/pre70_int.txt", -1, 0),
        ("times/pre70_neg0.txt", -1, 750_000_000),
    ] {
        write_files(&repo, &[(rel, "pre70\n")]);
        set_file_mtime_ns(&repo.join(rel), sec, nsec);
    }
    let before_p70 = h.accelerated();
    h.run_pair(
        "find",
        "/usr/bin/find",
        &["times", "-name", "pre70_*", "-printf", "%f=%T@\n"],
        &repo,
    );
    assert_eq!(h.accelerated(), before_p70 + 1);
    let p70_out = h
        .shim_cmd("find")
        .args(["times/pre70_half.txt", "-maxdepth", "0", "-printf", "%T@\n"])
        .current_dir(&repo)
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&p70_out.stdout), "-2.5000000000\n");

    // Build a >STAT_CAP (30,050-file) directory + 1 relative symlink, trigger live daemon reindex
    // via `ZENFIND_SOCKET` (`zf --reindex --root`), then verify `-lname` symlink narrowing AND
    // instant pre-`lstat` `total_matches > STAT_CAP` handoff!
    let cap_dir = repo.join("stat_cap_dir");
    fs::create_dir_all(&cap_dir).unwrap();
    thread::scope(|s| {
        for tid in 0..8usize {
            let cap_dir = &cap_dir;
            s.spawn(move || {
                let dir_c = std::ffi::CString::new(cap_dir.to_str().unwrap()).unwrap();
                let dfd = unsafe {
                    libc::open(
                        dir_c.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                    )
                };
                assert!(dfd >= 0);
                let mut i = tid;
                while i < 30_050 {
                    let name = std::ffi::CString::new(format!("f_{i:05}.dat")).unwrap();
                    let fd = unsafe {
                        libc::openat(
                            dfd,
                            name.as_ptr(),
                            libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                            0o644,
                        )
                    };
                    assert!(fd >= 0);
                    unsafe { libc::close(fd) };
                    i += 8;
                }
                unsafe { libc::close(dfd) };
            });
        }
    });
    symlink("f_00000.dat", cap_dir.join("only_sym.lnk")).unwrap();

    let reidx = h.run_zf(&["--reindex", "--root", ws.to_str().unwrap()]);
    assert!(reidx.status.success(), "reindex failed: {reidx:?}");
    assert!(
        String::from_utf8_lossy(&reidx.stdout).contains("Triggered live daemon reindex"),
        "expected zf --reindex to contact live daemon on ZENFIND_SOCKET: {:?}",
        String::from_utf8_lossy(&reidx.stdout)
    );
    h.wait_daemon_ready();

    let _ = fs::remove_file(h.telem_dir.join("events.tsv"));
    h.run_pair(
        "find",
        "/usr/bin/find",
        &["stat_cap_dir", "-lname", "f_00000*"],
        &repo,
    );
    h.run_pair(
        "find",
        "/usr/bin/find",
        &["stat_cap_dir", "-lname", "no_such_target*"],
        &repo,
    );
    assert_eq!(
        h.accelerated(),
        2,
        "-lname over 30k plain files must query only symlinks and stay accelerated!"
    );

    let _ = fs::remove_file(h.telem_dir.join("events.tsv"));
    let t_cap = Instant::now();
    let cap_fast = h
        .shim_cmd("find")
        .env("ZF_REAL_FIND", "/usr/bin/true")
        .args(["stat_cap_dir", "-size", "+0"])
        .current_dir(&repo)
        .output()
        .unwrap();
    let cap_elapsed = t_cap.elapsed();
    assert!(cap_fast.status.success());
    let cap_telem = fs::read_to_string(h.telem_dir.join("events.tsv")).unwrap_or_default();
    assert!(
        cap_telem.contains("passthrough:stat_cap"),
        "expected instant stat_cap passthrough:\n{cap_telem}"
    );
    let budget_ms = if cfg!(debug_assertions) { 250 } else { 40 };
    assert!(
        cap_elapsed < Duration::from_millis(budget_ms),
        "pre-lstat stat_cap handoff took {cap_elapsed:?} (expected <{budget_ms}ms without 30k lstats)"
    );
    h.run_pair(
        "find",
        "/usr/bin/find",
        &["stat_cap_dir", "-size", "+0"],
        &repo,
    );

    // The same when a name narrows the search first: every match still costs an `lstat`, so more than
    // 30k of them are handed over up front. The fastest of a few runs keeps a busy machine out of it.
    let _ = fs::remove_file(h.telem_dir.join("events.tsv"));
    let fastest = (0..5)
        .map(|_| {
            let t = Instant::now();
            let out = h
                .shim_cmd("find")
                .env("ZF_REAL_FIND", "/usr/bin/true")
                .args(["stat_cap_dir", "-name", "*.dat", "-size", "+0"])
                .current_dir(&repo)
                .output()
                .unwrap();
            assert!(out.status.success() && out.stdout.is_empty());
            t.elapsed()
        })
        .min()
        .unwrap();
    let named_telem = fs::read_to_string(h.telem_dir.join("events.tsv")).unwrap_or_default();
    assert_eq!(named_telem.matches("passthrough:stat_cap").count(), 5);
    assert!(
        fastest < Duration::from_millis(budget_ms),
        "name-narrowed stat_cap handoff took {fastest:?} (expected <{budget_ms}ms)"
    );
    // Over the cap by index count, under it once names are checked: still answered here.
    let before_probe = h.accelerated();
    let n_probe = h.check_find(
        &repo,
        "stat_cap_dir ! -name *.dat -size +0\n\
         stat_cap_dir -name f_0000[01234].dat -size -1\n\
         stat_cap_dir -name *0.dat ! -size +0",
    );
    h.check_find(&repo, "stat_cap_dir -name *.dat -size +0");
    assert_eq!(h.accelerated(), before_probe + n_probe);
}

/// An ignore file only the real `fd` can read, met after more than one output buffer of matches, hands the
/// whole search over; a closed folder below a repeated target is reported as often as GNU `find` does.
#[test]
fn round4_late_ignore_file_handoff_and_repeated_target_errors() {
    let mut h = TestHarness::new("test-shim-r4");
    let ws = h.scratch.join("workspace");
    let (bulk, repo) = (ws.join("bulk"), ws.join("proj"));
    write_files(
        &bulk,
        &[("zzz/kept.rs", "x"), ("zzz/.gitignore", "*.log\n")],
    );
    fs::create_dir_all(bulk.join(".git")).unwrap();
    fs::create_dir_all(bulk.join("aaa")).unwrap();
    for i in 0..2_000 {
        let name = format!("aaa/long_file_name_padding_to_fill_the_output_buffer_{i:04}.rs");
        fs::write(bulk.join(name), "").unwrap();
    }
    write_files(
        &repo,
        &[
            ("src/lib.rs", "x"),
            ("src/open/mod.rs", "x"),
            ("src/open/shut/hidden.rs", "x"),
        ],
    );
    h.start_daemon(&ws);

    if let Some(fd_bin) = real_fd_bin() {
        let run = |bin: Command| {
            let mut bin = bin;
            bin.env("XDG_CONFIG_HOME", h.scratch.join("xdg_cfg"))
                .env_remove("GIT_CONFIG_COUNT")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env_remove("GIT_CONFIG_SYSTEM")
                .args(["-e", "rs"])
                .current_dir(&bulk)
                .output()
                .unwrap()
        };
        let before = h.accelerated();
        let plain = run(h.shim_cmd("fd"));
        assert!(plain.stdout.len() > 80 * 1024, "{}", plain.stdout.len());
        assert_eq!(h.accelerated(), before + 1, "a plain ignore file fell back");

        for rules in [&b"!\n"[..], b"*.log\t\n", b"/\n", b"caf\xe9\n"] {
            fs::write(bulk.join("zzz/.gitignore"), rules).unwrap();
            let _ = fs::remove_file(h.telem_dir.join("events.tsv"));
            let shim = run(h.shim_cmd("fd"));
            let real = run(Command::new(fd_bin));
            let shown = rules.escape_ascii();
            assert_eq!(
                (shim.status.code(), real.status.code()),
                (Some(0), Some(0)),
                "{shown}"
            );
            assert_eq!(
                String::from_utf8_lossy(&shim.stderr),
                String::from_utf8_lossy(&real.stderr),
                "{shown}"
            );
            assert!(shim.stderr.is_empty(), "{shown}");
            assert!(
                sorted_lines(&shim.stdout) == sorted_lines(&real.stdout),
                "{shown}: {} bytes listed, `fd` lists {}",
                shim.stdout.len(),
                real.stdout.len()
            );
            let telem = fs::read_to_string(h.telem_dir.join("events.tsv")).unwrap_or_default();
            assert!(
                telem.contains("passthrough:unusual_ignore_file"),
                "{shown}: {telem}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    if unsafe { libc::geteuid() } != 0 {
        let shut = repo.join("src/open/shut");
        fs::set_permissions(&shut, fs::Permissions::from_mode(0o000)).unwrap();
        let denied = |args: &[&str]| {
            let out = h.shim_cmd("find").args(args).current_dir(&repo).output();
            String::from_utf8_lossy(&out.unwrap().stderr)
                .matches("Permission denied")
                .count()
        };
        let before = h.accelerated();
        assert_eq!(denied(&["src", "src"]), 2);
        assert_eq!(denied(&["src", "src", "src/open"]), 3);
        // `check_find` compares every stderr line, repeats included.
        let n = h.check_find(
            &repo,
            "src\nsrc src\nsrc src src\nsrc src/open\n. src src/open\nsrc src -name *.rs",
        );
        assert_eq!(
            h.accelerated(),
            before + 2 + n,
            "a repeated target fell back"
        );
        h.check_find(&repo, "src src -maxdepth 2");
        fs::set_permissions(&shut, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

/// `!` before an option, `-a` around options and actions, and `-xdev` across nested Btrfs subvolumes.
#[cfg(target_os = "linux")]
#[test]
fn round3_find_option_operators_and_xdev_parity() {
    let mut h = TestHarness::new("test-shim-r3");
    let ws = h.scratch.join("workspace");
    let repo = ws.join("proj");
    write_files(
        &repo,
        &[
            ("top.rs", "x"),
            ("src/lib.rs", "x"),
            ("src/deep/er/mod.rs", "x"),
            ("src/deep/notes.md", "x"),
            ("node_modules/pkg/index.js", "x"),
        ],
    );
    // A subvolume has its own `st_dev` without being a mount, so any user can make this boundary.
    let subvolume = |rel: &str| {
        Command::new("btrfs")
            .args(["subvolume", "create"])
            .arg(repo.join(rel))
            .output()
            .is_ok_and(|o| o.status.success())
    };
    let has_vols = ["vol", "src/closed_vol", "node_modules/nvol"]
        .into_iter()
        .all(subvolume);
    if has_vols {
        write_files(
            &repo,
            &[
                ("vol/v.rs", "x"),
                ("vol/inner/w.rs", "x"),
                ("vol/node_modules/q.rs", "x"),
                ("vol/shut/s.rs", "x"),
                ("src/closed_vol/c.rs", "x"),
                ("node_modules/nvol/n.rs", "x"),
            ],
        );
    }
    thread::sleep(Duration::from_millis(1_100));
    h.start_daemon(&ws);

    // Answered from the index.
    let before = h.accelerated();
    let n = h.check_find(
        &repo,
        ". -name *.rs -a -print\n. -name *.rs -and -print\n. -maxdepth 2 -a -name *.rs\n\
         . -maxdepth 3 -and -mindepth 2 -a -name *.rs -a -print\n. -noleaf -a -name *.rs\n\
         . -maxdepth 2 -a ( -name *.rs -o -name *.md )\n. -maxdepth 2 -a ! -name *.rs\n\
         . -maxdepth 2 -a -print\n. -name *.rs -a -maxdepth 2 -print\n. -name -a -print\n\
         . -name src -a -prune -o -name *.rs -a -print\n. -name *.rs -a -printf %f:%d\\n\n\
         . -name *.md -o -maxdepth 2\n. -maxdepth 2 -o -name *.rs\n. -name *.rs -print -maxdepth 2\n\
         . -name *.rs -o -maxdepth 3 -maxdepth 2 -name *.md\n. -noleaf -o -name *.md\n\
         . -maxdepth 2 -name node_modules -prune -o -name *.rs -print\n\
         . -name node_modules -maxdepth 3 -prune -o -name *.rs -print\n\
         . -name node_modules -prune -maxdepth 2 -o -name *.rs -print\n\
         . -name node_modules -prune -o -maxdepth 2 -print\n\
         . -name node_modules -prune -o -mindepth 2 -name *.rs -print\n\
         . -mindepth 2 -maxdepth 3 -name node_modules -prune -o -print\n\
         . -name node_modules -prune -o -name *.rs -a -maxdepth 2 -printf %f:%d\\n",
    );
    assert_eq!(h.accelerated(), before + n, "a joined form fell back");

    // Handed over: GNU `find` negates the next test, or refuses the expression.
    let before = h.accelerated();
    h.check_find(
        &repo,
        ". ! -maxdepth 2 -name *.rs\n. ! -mindepth 2 -name *.rs\n. -not -maxdepth 2 -name *.rs\n\
         . -name *.rs ! -maxdepth 1\n. -a -print\n. -a -name *.rs\n. -name *.rs -a\n\
         . -name *.rs -a -a -print\n. ( -a -print )\n. ! -a -print\n. -maxdepth 2 -a\n\
         . -maxdepth 2 -a -a -name *.rs\n. -maxdepth 2 -a -o -name *.rs\n\
         . -maxdepth 2 -name *.rs -o -a -name *.md\n. -noleaf -a\n. -a -xdev\n\
         . ! -xdev\n. -not -mount -name *.rs\n. ( -xdev )\n. ( -maxdepth 2 -name *.rs )\n\
         . -name src -prune -o ! -maxdepth 2 -print\n. -name *.rs -o -a -xdev\n. -maxdepth +2\n\
         . -maxdepth",
    );
    assert_eq!(h.accelerated(), before, "a refused form was accelerated");

    // The second round walks `node_modules`, `vol/node_modules` and `vol/late` from disk, with folders
    // this user may not open both on and beyond the other device.
    let xdev_specs = ". -xdev\n. -mount\n. -xdev -name *.rs\n. -xdev -a -name *.rs\n\
         . -name *.rs -a -xdev\n. -maxdepth 2 -a -xdev -a -print\n. -xdev -type d\n\
         . -xdev -name *vol\n. -xdev -type f -size +0\n. -xdev -mindepth 2 ! -name *.rs\n\
         . -xdev -path */vol*\n. -xdev -printf %p:%s:%y\\n\nsrc node_modules -xdev\n\
         . -maxdepth 0 -xdev\n. -name *.rs -o -xdev\n. -xdev -name *.md -o -name *.rs\n\
         . -xdev -name node_modules -prune -o -name *.rs -print\n\
         . -name node_modules -mount -prune -o -name *.rs -print\n\
         . -name node_modules -prune -xdev -o -name *.rs -print\n\
         . -name node_modules -prune -o -xdev -name *.rs -print\n\
         . -name node_modules -prune -o -name *.rs -print -xdev\n\
         . -xdev -name src -prune -o -print\n. -xdev -name vol -prune -o -type d -print\n\
         . -xdev -maxdepth 2 -name node_modules -prune -o -type f -size +0 -print";
    for round in 0..2 {
        if round == 1 {
            write_files(&repo, &[("node_modules/pkg/late.rs", "x")]);
            if has_vols {
                write_files(
                    &repo,
                    &[
                        ("node_modules/nvol/late.rs", "x"),
                        ("vol/node_modules/late.rs", "x"),
                        ("vol/late/l.rs", "x"),
                    ],
                );
                for shut in ["vol/shut", "src/closed_vol"] {
                    fs::set_permissions(repo.join(shut), fs::Permissions::from_mode(0o000))
                        .unwrap();
                }
            }
        }
        let before = h.accelerated();
        let n = h.check_find(&repo, xdev_specs);
        assert_eq!(h.accelerated(), before + n, "round {round} fell back");
        // Targets on both sides of the boundary, and no `-xdev` at all.
        h.check_find(&repo, ". -name *.rs");
        if has_vols {
            h.check_find(
                &repo,
                "vol -xdev\n. vol -xdev\nvol/inner . -mount -name *.rs",
            );
        }
    }
    if has_vols {
        let out = h
            .shim_cmd("find")
            .args([".", "-xdev", "-path", "*vol*"])
            .current_dir(&repo)
            .output()
            .unwrap();
        assert_eq!(
            sorted_lines(out.stdout.trim_ascii_end()),
            sorted_lines(b"./node_modules/nvol\n./src/closed_vol\n./vol")
        );
        assert!(out.stderr.is_empty(), "{out:?}");
    } else {
        eprintln!("no Btrfs subvolumes here: `-xdev` checked on a single device only");
    }
}

/// `fd -p`, `--regex`, `--base-directory` and `--strip-cwd-prefix`.
#[test]
fn round5_fd_full_path_base_directory_and_prefix_parity() {
    if real_fd_bin().is_none() {
        return;
    }
    let mut h = TestHarness::new("test-shim-r5");
    let ws = h.scratch.join("workspace");
    let repo = ws.join("Proj");
    write_files(
        &repo,
        &[
            ("top.rs", "x"),
            ("-dash.rs", "x"),
            ("src/lib.rs", "x"),
            ("src/deep/er/mod.rs", "x"),
            ("src/deep/notes.md", "x"),
            ("a/src/k.rs", "x"),
            ("we ird/lib.rs", "x"),
            (".hid/lib.rs", "x"),
            ("logs/out.rs", "x"),
            (".ignore", "logs\n"),
            ("src/.ignore", "notes.md\n"),
        ],
    );
    symlink("src", repo.join("lnk")).unwrap();
    thread::sleep(Duration::from_millis(1_100));
    h.start_daemon(&ws);

    let abs = repo.join("src").to_str().unwrap().to_string();
    let accelerated = format!(
        "-p src/lib\n-p src/lib .\n-p src/lib ./src\n-p src/lib src/\n-p SRC/LIB\n-p -i SRC/LIB\n\
         -p -s src/LIB\n-p proj/src\n-p Proj/src\n-p Proj/src$\n-p src/$\n-p /Proj/[a-z]+/[^/]+$\n\
         -p src -e md\n-p src -e md -I\n-p src/ -t d\n-p src/lib -a\n-p src/lib -0\n-p src/lib -H\n\
         -p hid/lib\n-p hid/lib -H\n-p logs/out\n-p logs/out -I\n-p er -d 2\n-p mod --min-depth 3\n\
         -p src/lib -q\n-p src/nolib -q\n-p src/lib src a\n-p src/lib {abs}\n-p er/mod ./src/deep\n\
         -p -F src/lib\n-p -F -i SRC/LIB\n-p -F src.lib\n-p -g **/*.rs\n-p -g *.rs\n-p -g **/src/*\n\
         -p -g **/{{src,a}}/*.rs\n-p -g **/deep/**/mod.rs\n-p -g /**/Proj/[st]*\n-p src/k -E a\n\
         -p . src\n--full-path src/lib\n-p\n--regex li.\\.rs\n-g --regex li.\\.rs\n--regex -g li?.rs\n\
         --regex -g --regex li.\\.rs\n-F --regex li.\n-F --regex lib\n-g --regex -F lib.rs\n\
         --base-directory src\n--base-directory src lib\n--base-directory=src . deep\n\
         --base-directory src -a lib\n--base-directory src -0 lib\n--base-directory src -p Proj/src/lib\n\
         --base-directory src lib ../a ./deep\n--base-directory src --search-path deep mod\n\
         --base-directory nope --base-directory src\n--base-directory . lib\n--base-directory lnk lib\n\
         --base-directory lnk -a lib\n--base-directory lnk -p src/lib\n--base-directory {abs} lib\n\
         --base-directory src -E deep\n--base-directory src -E src/deep\n--base-directory src/.. notes\n\
         --strip-cwd-prefix lib\n--strip-cwd-prefix -0 lib\n--strip-cwd-prefix=always -0 lib\n\
         --strip-cwd-prefix -0 dash\n--strip-cwd-prefix dash\n--strip-cwd-prefix -a lib\n\
         --strip-cwd-prefix --base-directory src -0 lib\n--strip-cwd-prefix -0 -p src/lib"
    );
    let before = h.accelerated();
    let n = h.check_fd_lines(&repo, &accelerated);
    assert_eq!(h.accelerated(), before + n, "a form `fd` accepts fell back");

    let before = h.accelerated();
    h.check_fd_lines(
        &repo,
        "src/lib\n-p src/lib lnk\n-p lnk/lib lnk\n-p src//lib src//\n-p a/../src a/../src\n\
         -p src/lib a/../src\n-p ^\\.\n-p src/lib nope\n-g -F lib\n--regex -g -F lib\n--regex=x lib\n\
         --full-path=x lib\n--base-directory nope lib\n--base-directory top.rs lib\n--base-directory=\n\
         --base-directory src lib ./missing\n--strip-cwd-prefix lib src\n\
         --strip-cwd-prefix --search-path src lib\n--strip-cwd-prefix=never lib\n\
         --strip-cwd-prefix=bad lib\n--base-directory",
    );
    assert_eq!(h.accelerated(), before, "a refused form was accelerated");
}

/// After reading the folders the daemon named, the shim asks for the rest under the same guard, with
/// only those folders exempt.
#[test]
fn second_request_still_asks_the_daemon_to_vouch_for_every_target() {
    let h = TestHarness::new("test-shim-guard");
    let repo = h.scratch.join("ws");
    write_files(
        &repo,
        &[("a/x.rs", ""), ("a/late/y.rs", ""), ("b/z.rs", "")],
    );
    let [a, b, late] = ["a", "b", "a/late"].map(|d| repo.join(d).to_str().unwrap().to_string());
    let listener = UnixListener::bind(&h.sock_path).unwrap();
    // `b` is itself unwatched, so it is read from disk whole and needs no more vouching.
    let refusals = [
        format!("{UNVOUCHED_PREFIX}?{late}\0?{b}"),
        "unwatched_or_offline".to_string(),
    ];
    let daemon = thread::spawn(move || {
        use std::os::fd::AsRawFd;
        refusals.map(|refusal| {
            let mut pfd = libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut pfd, 1, 10_000) };
            assert!(ready > 0, "timed out waiting for shim IPC request");
            let (mut stream, _) = listener.accept().unwrap();
            let req: Request = read_frame(&mut stream).unwrap();
            write_frame(&mut stream, &Response::Error(refusal)).unwrap();
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let Request::Paths {
                require_watched: Some(guard),
                ..
            } = req
            else {
                panic!("expected a guarded path request");
            };
            guard
        })
    });
    h.run_pair("find", "/usr/bin/find", &["a", "b", "-name", "*.rs"], &repo);
    let [first, second] = daemon.join().unwrap();
    assert_eq!(first.dirs, [a.clone(), b.clone()]);
    assert!(first.pruned.is_empty());
    assert_eq!(second.dirs, [a]);
    assert_eq!(second.pruned, [late, b]);
    assert_eq!(second.max_depth, first.max_depth);
    assert_eq!(second.target_dirs, first.target_dirs);
}

/// With telemetry on, the real tool runs as a child; its death by signal must reach the caller as one.
#[test]
fn passthrough_dies_of_the_signal_that_ended_the_real_tool() {
    let h = TestHarness::new("test-shim-signal");
    // Without a socket the shim becomes the real tool at once and records nothing.
    let _listener = UnixListener::bind(&h.sock_path).unwrap();
    for (name, signal) in [("PIPE", libc::SIGPIPE), ("TERM", libc::SIGTERM)] {
        let tool = h.scratch.join(format!("real-find-{name}"));
        fs::write(&tool, format!("#!/bin/sh\nkill -s {name} $$\n")).unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
        let out = h
            .shim_cmd("find")
            .args([".", "-ls"])
            .env("ZF_REAL_FIND", &tool)
            .current_dir(&h.scratch)
            .output()
            .unwrap();
        assert_eq!(out.status.signal(), Some(signal), "{name}: {out:?}");
    }
    let events = fs::read_to_string(h.telem_dir.join("events.tsv")).unwrap();
    assert_eq!(events.matches("passthrough:").count(), 2, "{events}");
}

/// Every marker of a repository ends the ignore rules above it, and lets a `.gitignore` below it count.
#[test]
fn round6_fd_ignore_rules_stop_at_repository_boundaries() {
    let Some(fd_bin) = real_fd_bin() else {
        return;
    };
    let mut h = TestHarness::new("test-shim-r6");
    let ws = h.scratch.join("workspace");
    let marker = |dir: &Path, kind: &str| {
        let name = kind.trim_end_matches("-file");
        if kind.ends_with("-file") {
            write_files(dir, &[(name, "gitdir: /nowhere\n")]);
        } else {
            fs::create_dir_all(dir.join(name)).unwrap();
        }
    };
    let kinds = [".git", ".git-file", ".jj"];
    for outer in kinds {
        for inner in kinds {
            let dir = ws.join(format!("nest/{outer}+{inner}"));
            write_files(
                &dir,
                &[
                    ("a.txt", ""),
                    ("plain/c.txt", ""),
                    ("inner/b.txt", ""),
                    ("inner/deep/txt.d/d.txt", ""),
                    ("inner/deep/e.log", ""),
                    (".gitignore", "*.txt\ntxt.d\n"),
                    ("inner/deep/.gitignore", "*.log\n"),
                ],
            );
            marker(&dir, outer);
            marker(&dir.join("inner"), inner);
        }
    }
    let exclude = ws.join("exclude");
    write_files(
        &exclude,
        &[
            (".git/info/exclude", "*.txt\n"),
            ("a.txt", ""),
            ("inner/b.txt", ""),
        ],
    );
    marker(&exclude.join("inner"), ".git");
    for kind in kinds {
        let dir = ws.join(format!("sub/{kind}"));
        write_files(
            &dir,
            &[
                ("sub/.gitignore", "*.log\nlogs/\n"),
                ("sub/x.log", ""),
                ("sub/logs/y.txt", ""),
                ("z.log", ""),
            ],
        );
        marker(&dir, kind);
    }
    // No repository at all, so no `.gitignore` counts.
    write_files(&ws, &[("bare/.gitignore", "*.log\n"), ("bare/x.log", "")]);
    h.start_daemon(&ws);

    let real = |args: &[&str], cwd: &Path| {
        let out = Command::new(fd_bin)
            .env("XDG_CONFIG_HOME", h.scratch.join("xdg_cfg"))
            .env_remove("GIT_CONFIG_COUNT")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_CONFIG_SYSTEM")
            .args(args)
            .current_dir(cwd)
            .output();
        String::from_utf8(out.unwrap().stdout).unwrap()
    };
    // The tree does show the difference: `fd` lists the inner file only, and nothing below `sub`.
    assert_eq!(real(&["-e", "txt"], &exclude), "inner/b.txt\n");
    assert_eq!(real(&["-e", "log", ".", "sub"], &ws.join("sub/.git")), "");

    let filters = "-e txt\n-e log\n-t f\n-t d\ntxt\nlog\n-g *.txt\n-H -e txt\n-H -t d\n-t f -d 2\n-t f -e log -e txt\n-I";
    let before = h.accelerated();
    let mut n = 0;
    for base in ["nest", "sub"] {
        for entry in fs::read_dir(ws.join(base)).unwrap() {
            n += h.check_fd_lines(&entry.unwrap().path(), filters);
        }
        n += h.check_fd_lines(&ws.join(base), filters);
    }
    for dir in [&exclude, &ws.join("bare"), &ws] {
        n += h.check_fd_lines(dir, filters);
    }
    // Starting inside a repository, or naming folders from outside.
    n += h.check_fd_lines(&exclude.join("inner"), filters);
    n += h.check_fd_lines(
        &ws,
        "-e txt . exclude\n-e log . sub/.git\n-e log . sub/.git/sub\n-t d . exclude sub\ntxt exclude/inner",
    );
    assert_eq!(h.accelerated(), before + n, "a repository fell back");
}

/// Overlapping folders with a depth limit, depths beyond the index's range, and names that are not
/// UTF-8 or not ASCII.
#[test]
fn round6_overlap_deep_trees_and_odd_names_match_the_real_tools() {
    use std::os::unix::ffi::OsStrExt as _;

    let mut h = TestHarness::new("test-shim-r6b");
    let ws = h.scratch.join("workspace");
    write_files(
        &ws,
        &[
            ("src/a/b/c/four.rs", ""),
            ("src/a/one.rs", ""),
            ("srcs/x/two.rs", ""),
            ("other/y/z/three.rs", ""),
            ("node_modules/a/b/c/five.rs", ""),
            ("names/École.txt", ""),
            ("names/école.TXT", ""),
            ("names/plain.txt", ""),
            ("re/fooobar", ""),
            ("re/foo+bar", ""),
        ],
    );
    // APFS takes no names that are not UTF-8.
    #[cfg(target_os = "linux")]
    for name in [
        &b"bad\xff.txt"[..],
        b"a\xffb.txt",
        b"cut\xe2\x82.txt",
        b"line\n.txt",
        b"\xe2\x82\xac.txt",
        b"\xff.txt",
        b".txt",
    ] {
        fs::write(ws.join("names").join(OsStr::from_bytes(name)), "").unwrap();
    }
    let chain = ws.join("deep").join(vec!["d"; 270].join("/"));
    fs::create_dir_all(&chain).unwrap();
    fs::write(chain.join("end.rs"), "").unwrap();
    h.start_daemon(&ws);

    let before = h.accelerated();
    // `node_modules` is read from disk, only as deep as the first folder needs it.
    h.check_find(
        &ws,
        ". node_modules/a/b -maxdepth 2\nnode_modules/a/b . -maxdepth 2 -name *.rs\n\
         . node_modules/a -mindepth 2 -maxdepth 3",
    );
    h.check_find(
        &ws,
        "src src/a -maxdepth 2\nsrc/a src -maxdepth 2\nsrc src -maxdepth 1\nsrc src/a -mindepth 2\n\
         src src/a/b -mindepth 1 -maxdepth 3 -name *.rs\n. src -maxdepth 2 -type d\n\
         other src src/a/ -maxdepth 2\n./src src/a/../a -mindepth 3",
    );
    h.check_find(
        &ws,
        "deep -maxdepth 260 -name d\ndeep -mindepth 260\ndeep -mindepth 270 -name *.rs\n\
         deep -mindepth 255 -maxdepth 265 -type d",
    );
    h.check_fd_lines(&ws, "-I -d 260 . deep\n-I --min-depth 260 . deep");
    h.check_find(
        &ws,
        "names -iname É*\nnames -iname *É*.txt\nnames -ipath *École*",
    );
    assert_eq!(h.accelerated(), before, "one of these must be handed over");

    let before = h.accelerated();
    let n = h.check_find(
        &ws,
        "src srcs -maxdepth 2\nsrc other -mindepth 2\nsrc src/a\nsrc src/a -maxdepth 0\n\
         deep -maxdepth 200 -name d\ndeep -name end.rs\nnames -iname PLAIN*\nnames -name É*",
    );
    let n_fd = h.check_fd_lines(
        &ws,
        "-I -e txt . names\n-I -H -e txt . names\n-I -e TXT . names\n-I txt names\n-I -g *.txt names\n\
         -I -t f . names",
    );
    assert_eq!(h.accelerated(), before + n + n_fd, "one of these fell back");

    // The real tools search the system's own database, so what they would print is spelled out here.
    let re = ws.join("re");
    let found = |args: &[&str]| {
        let out = h.plocate_scoped(args);
        let text = String::from_utf8(out.stdout).unwrap();
        let mut names: Vec<String> = text
            .lines()
            .filter_map(|l| {
                Some(
                    l.strip_prefix(re.to_str()?)?
                        .trim_start_matches('/')
                        .to_string(),
                )
            })
            .collect();
        names.sort();
        names
    };
    for args in [
        &["-b", "--regex", "-r", "^foo+bar$"][..],
        &["-b", "-r", "--regex", "^foo+bar$"],
        &["-b", "--regex", "^foo+bar$", "-r"],
        &["-b", "--regex", "^foo+bar$"],
    ] {
        assert_eq!(found(args), ["fooobar"], "{args:?}");
    }
    assert_eq!(found(&["-b", "-r", "^foo+bar$"]), ["foo+bar"]);

    for (pattern, from_index) in [("PLAIN.TXT", 1), ("ÉCOLE", 0)] {
        let before = h.accelerated();
        let out = h
            .shim_cmd("plocate")
            .args(["-i", pattern])
            .env("ZENFIND_PLOCATE_SCOPED_OK", "1")
            .env("ZF_REAL_PLOCATE", "/usr/bin/true")
            .output()
            .unwrap();
        assert!(out.status.success(), "{pattern}: {out:?}");
        assert_eq!(h.accelerated() - before, from_index, "{pattern}");
    }
}

/// `zf find` reads its folder and its patterns the way `find` does.
#[test]
fn zf_find_takes_folders_and_patterns_like_find() {
    let mut h = TestHarness::new("test-zf-find");
    h.sock_path = h.scratch.join("offline.sock");
    let ws = h.scratch.join("ws");
    write_files(
        &ws,
        &[
            ("[slug]/page.rs", ""),
            ("[slug]/foo/page.rs", ""),
            ("s/page.rs", ""),
            ("{a,b}/one.rs", ""),
            ("a/one.rs", ""),
            ("b/one.rs", ""),
            ("foo", ""),
            ("x/foo", ""),
            ("x/{a,b}.rs", ""),
            ("x/a.rs", ""),
            ("st*r/k.rs", ""),
            ("star/k.rs", ""),
            ("back\\slash/k.rs", ""),
        ],
    );
    let chain = ws.join("deep").join(vec!["d"; 260].join("/"));
    fs::create_dir_all(&chain).unwrap();
    assert!(
        h.run_zf(&["--reindex", "--root", ws.to_str().unwrap()])
            .status
            .success()
    );

    for (dir, spec) in [
        ("[slug]", "-path ./*.rs"),
        ("[slug]", "-path ./page.rs"),
        ("[slug]", "-name *.rs"),
        ("{a,b}", "-path ./*"),
        ("st*r", "-path ./k.rs"),
        ("back\\slash", "-path ./k.rs"),
        ("", "-path ./foo"),
        ("", "-path ./x/*"),
        ("", "-path ./x/{a,b}.rs"),
        ("", "-path */{a,b}*"),
        ("", "-path ./\\[slug\\]/*"),
        ("", "-name {a,b}.rs"),
        ("", "-name {a,b}"),
        ("", "-name {a,*"),
        ("", "-path ./**/page.rs"),
        ("", "-maxdepth 1 -maxdepth 2 -name *.rs"),
        ("", "-maxdepth 3 -maxdepth 1 -type f"),
        ("", "-mindepth 3 -mindepth 2 -maxdepth 2 -name *.rs"),
        ("", "-maxdepth 999 -name *.rs"),
        ("deep", "-maxdepth 256 -name d"),
        ("deep", "-mindepth 258 -name d"),
        ("deep", "-mindepth 250 -maxdepth 258 -name d"),
    ] {
        let dir = ws.join(dir);
        let dir = dir.to_str().unwrap().trim_end_matches('/');
        let args: Vec<&str> = spec.split_whitespace().collect();
        let zf = h.run_zf(&[&["find", dir][..], &args].concat());
        // `find .` prints and matches `./x` where `zf find` has the full path.
        let real = Command::new("/usr/bin/find")
            .arg(".")
            .args(&args)
            .current_dir(dir)
            .output()
            .unwrap();
        let real = String::from_utf8(real.stdout).unwrap();
        let expected: String = real
            .lines()
            .map(|l| format!("{dir}{}\n", l.trim_start_matches('.')))
            .collect();
        assert!(!expected.is_empty(), "{dir} {spec}");
        assert_eq!(
            String::from_utf8_lossy(&zf.stdout)
                .lines()
                .collect::<std::collections::BTreeSet<_>>(),
            expected.lines().collect(),
            "{dir} {spec}"
        );
    }
}

/// `zf -l` prints local times exactly as `date` does, on both sides of a clock change.
#[test]
fn long_listing_times_match_date_in_every_time_zone() {
    let mut h = TestHarness::new("test-zf-times");
    h.sock_path = h.scratch.join("offline.sock");
    let ws = h.scratch.join("ws");
    // Clock changes in New York, Lord Howe and Berlin, a leap day, and the first and last second of years.
    let times = [
        1_i64,
        951_782_400,
        1_709_164_799,
        1_709_251_199,
        1_710_053_999,
        1_710_054_000,
        1_712_415_599,
        1_712_415_600,
        1_711_846_799,
        1_711_846_800,
        1_735_689_599,
        1_735_689_600,
        4_102_444_800,
    ];
    for t in times {
        write_files(&ws, &[(&format!("t{t}.stamp"), "")]);
        set_file_mtime_ns(&ws.join(format!("t{t}.stamp")), t, 0);
    }
    assert!(
        h.run_zf(&["--reindex", "--root", ws.to_str().unwrap()])
            .status
            .success()
    );
    for tz in [
        "UTC",
        "America/New_York",
        "Australia/Lord_Howe",
        "Europe/Berlin",
        "Asia/Kathmandu",
    ] {
        let long = h
            .cmd(&h.zf_bin)
            .args(["-l", "ext:stamp"])
            .env("TZ", tz)
            .output();
        let long = String::from_utf8(long.unwrap().stdout).unwrap();
        for t in times {
            #[cfg(target_os = "macos")]
            let when = ["-r", &t.to_string()];
            #[cfg(not(target_os = "macos"))]
            let when = ["-d", &format!("@{t}")];
            let date = Command::new("date")
                .args(when)
                .arg("+%Y-%m-%d %H:%M")
                .env("TZ", tz)
                .output()
                .unwrap();
            assert!(date.status.success(), "{date:?}");
            let date = String::from_utf8(date.stdout).unwrap();
            let name = format!("t{t}.stamp");
            let line = long.lines().find(|l| l.contains(&name)).unwrap();
            assert!(line.contains(date.trim()), "{tz}: {line:?} lacks {date}");
        }
    }
}

#[test]
fn daemonless_and_excluded_direct_walk_accelerates_find_and_fd_with_exact_parity() {
    let mut h = TestHarness::new("test-direct-walk");
    h.sock_path = h.scratch.join("offline.sock");

    let repo = h.scratch.join("cloud-repo");
    write_files(
        &repo,
        &[
            ("Cargo.toml", "[package]\nname = \"demo\"\n"),
            (".gitignore", "*.log\nbuild/\n"),
            (".git/HEAD", "ref: refs/heads/main\n"),
            (".hidden.rs", "pub fn hidden() {}\n"),
            ("src/lib.rs", "pub mod a;\npub mod b;\n"),
            ("src/a/mod.rs", "pub fn a() {}\n"),
            ("src/a/helper.rs", "pub fn help() {}\n"),
            ("src/b/mod.rs", "pub fn b() {}\n"),
            ("tests/smoke.rs", "#[test] fn ok() {}\n"),
            ("docs/guide.md", "# Guide\n"),
            ("build/gen.rs", "pub fn gen() {}\n"),
            ("debug.log", "noise\n"),
            ("node_modules/pkg/index.js", "module.exports = {};\n"),
            ("node_modules/pkg/extra.rs", "// vendored\n"),
        ],
    );
    symlink("a/helper.rs", repo.join("src/helper_link.rs")).unwrap();

    // 1. Daemon completely offline (`offline.sock` missing): parallel `direct_walk` accelerates `find` & `fd`!
    let n_find = h.check_find(
        &repo,
        ". -name *.rs\n\
         . -maxdepth 2 -type f\n\
         src tests -mindepth 1 -name *.rs\n\
         src src/a -name *.rs\n\
         . -name node_modules -prune -o -name *.rs -print\n\
         . -not -path */node_modules/* -type f\n\
         . -type l",
    );
    assert_eq!(n_find, 7);

    let mut n_fd = 0;
    if real_fd_bin().is_some() {
        n_fd = h.check_fd_lines(&repo, "-e rs\n-t f\n-H -I -e log\n-d 2\nhelper src");
        assert_eq!(n_fd, 5);
    }

    let events = fs::read_to_string(h.telem_dir.join("events.tsv")).unwrap();
    let direct_count = events
        .lines()
        .filter(|l| l.contains("\tdirect_walk\t"))
        .count();
    assert_eq!(
        direct_count,
        n_find + n_fd,
        "expected all offline calls on direct_walk:\n{events}"
    );
    assert!(
        !events.contains("passthrough:"),
        "unexpected passthrough:\n{events}"
    );

    let gain = h.run_zf(&["--gain", "--json"]);
    assert!(gain.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&gain.stdout).unwrap();
    assert_eq!(
        parsed["accelerated_calls"].as_u64(),
        Some((n_find + n_fd) as u64),
        "{parsed}"
    );
    assert_eq!(parsed["passthrough_calls"].as_u64(), Some(0), "{parsed}");

    // 2. Virtual/tmpfs root (`/dev/shm`) is refused by `can_direct_walk` and passes through safely.
    if Path::new("/dev/shm").is_dir() {
        h.run_pair(
            "find",
            "/usr/bin/find",
            &[
                "/dev/shm",
                "-maxdepth",
                "1",
                "-name",
                "zf-definitely-nonexistent-*",
            ],
            &repo,
        );
        let events2 = fs::read_to_string(h.telem_dir.join("events.tsv")).unwrap();
        assert!(events2.contains("passthrough:"), "{events2}");
    }

    // 3. With live daemon running on `watched` and `ZENFIND_EXCLUDE` excluding `repo`, `repo` still hits `direct_walk`!
    let watched = h.scratch.join("watched");
    write_files(&watched, &[("ok.rs", "")]);
    h.sock_path = h.scratch.join("live.sock");
    h.start_daemon(&watched);
    let out = h
        .shim_cmd("find")
        .args([repo.to_str().unwrap(), "-name", "*.rs"])
        .env("ZENFIND_EXCLUDE", &repo)
        .current_dir(&h.scratch)
        .output()
        .unwrap();
    let real = Command::new("/usr/bin/find")
        .args([repo.to_str().unwrap(), "-name", "*.rs"])
        .current_dir(&h.scratch)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), real.status.code());
    let norm = |b: &[u8]| -> std::collections::BTreeSet<String> {
        String::from_utf8_lossy(b)
            .lines()
            .map(str::to_string)
            .collect()
    };
    assert_eq!(norm(&out.stdout), norm(&real.stdout));
    let events3 = fs::read_to_string(h.telem_dir.join("events.tsv")).unwrap();
    assert!(
        events3
            .lines()
            .filter(|l| l.contains("\tdirect_walk\t"))
            .count()
            > direct_count,
        "expected ZENFIND_EXCLUDE target to accelerate via direct_walk:\n{events3}"
    );
}

#[test]
fn install_sh_wires_agents_ssh_bashrc_and_usr_local_bin_with_clean_uninstall() {
    let h = TestHarness::new("test-install-sh");
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap();
    let script = repo_root.join("scripts/install.sh");

    let stage = h.scratch.join("prebuilt");
    fs::create_dir_all(&stage).unwrap();
    fs::copy(&h.zf_bin, stage.join("zf")).unwrap();
    fs::write(stage.join("zenfindd"), "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(stage.join("zenfindd"), fs::Permissions::from_mode(0o755)).unwrap();

    let home = h.scratch.join("home");
    fs::create_dir_all(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    for d in [".claude", ".grok", ".codex", ".cursor", ".agents"] {
        fs::create_dir_all(home.join(d)).unwrap();
    }
    fs::write(
        home.join(".bashrc"),
        "# existing rc\n[[ $- == *i* ]] || return\nexport FOO=1\n",
    )
    .unwrap();

    let sys_root = h.scratch.join("usr-local");
    let sys_bin = sys_root.join("bin");
    fs::create_dir_all(&sys_bin).unwrap();
    fs::write(sys_bin.join("fd"), "#!/bin/sh\necho foreign-fd\n").unwrap();
    fs::set_permissions(sys_bin.join("fd"), fs::Permissions::from_mode(0o755)).unwrap();
    let etc_manifest = h.scratch.join("etc/zenfind/usr_local_manifest.tsv");

    // Stubs, so that `install.sh` never touches the real services of this user.
    let fake_sysbin = h.scratch.join("fake-sysbin");
    fs::create_dir_all(&fake_sysbin).unwrap();
    for name in ["systemctl", "launchctl"] {
        let stub = fake_sysbin.join(name);
        fs::write(&stub, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let run_install = |args: &[&str]| {
        Command::new("bash")
            .arg(&script)
            .args(args)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .env("XDG_CACHE_HOME", home.join(".cache"))
            .env("ZENFIND_SOCKET", h.scratch.join("none.sock"))
            .env("ZF_PREBUILT_DIR", &stage)
            .env("ZF_SYS_BIN_DIR", &sys_bin)
            .env("ZF_ETC_MANIFEST", &etc_manifest)
            .env("ZF_EFFECTIVE_EUID", "0")
            .env("PATH", format!("{}:/usr/bin:/bin", fake_sysbin.display()))
            .output()
            .unwrap()
    };

    // 1. `--no-wire-agents` installs binaries without wiring `~/.local/bin/find` or `~/.bashrc`.
    let out_no = run_install(&["--no-gui", "--no-wire-agents"]);
    assert!(out_no.status.success(), "{out_no:?}");
    assert!(home.join(".local/bin/zf").exists());
    assert!(!home.join(".local/bin/find").exists());
    assert!(
        !fs::read_to_string(home.join(".bashrc"))
            .unwrap()
            .contains("zenfind-path")
    );
    assert!(sys_bin.join("zf").is_file() && !sys_bin.join("zf").is_symlink());
    assert!(!sys_bin.join("find").exists());

    // 2. Default `install.sh` (without `--wire-agents`) wires shims, SSH `.bashrc`, skills, and `/usr/local/bin`!
    let out_def = run_install(&["--no-gui"]);
    assert!(out_def.status.success(), "{out_def:?}");
    for cmd in ["find", "fd", "fdfind", "plocate", "locate"] {
        assert!(
            home.join(".local/bin").join(cmd).is_symlink(),
            "missing {cmd}"
        );
    }
    for root in [".claude", ".grok", ".codex", ".cursor", ".agents"] {
        assert!(
            home.join(root).join("skills/zenfind/SKILL.md").is_file(),
            "missing skill in {root}"
        );
    }
    // Non-interactive `bash -c 'source ~/.bashrc; command -v find'` resolves `~/.local/bin/find`!
    let non_inter = Command::new("bash")
        .args(["-c", ". \"$HOME/.bashrc\"; command -v find"])
        .env("HOME", &home)
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&non_inter.stdout).trim(),
        home.join(".local/bin/find").to_string_lossy()
    );
    // Foreign `/usr/local/bin/fd` preserved; `/usr/local/bin/zf` is a standalone binary copy (NEVER a symlink into `$HOME`)!
    assert_eq!(
        fs::read_to_string(sys_bin.join("fd")).unwrap(),
        "#!/bin/sh\necho foreign-fd\n"
    );
    assert!(sys_bin.join("zf").is_file() && !sys_bin.join("zf").is_symlink());
    assert!(sys_bin.join("find").is_symlink());
    assert_eq!(
        fs::read_link(sys_bin.join("find")).unwrap(),
        Path::new("zf-shim")
    );
    assert_eq!(
        fs::read_link(sys_bin.join("zf-shim")).unwrap(),
        Path::new("zf")
    );
    assert!(!sys_root.join("libexec/zenfind/zf").exists());

    // 3. `--uninstall` removes everything cleanly while preserving foreign `/usr/local/bin/fd` and `.bashrc` body!
    let out_un = run_install(&["--uninstall"]);
    assert!(out_un.status.success(), "{out_un:?}");
    assert!(!home.join(".local/bin/find").exists());
    assert!(!sys_bin.join("find").exists());
    assert!(!sys_bin.join("zf").exists());
    assert!(!sys_root.join("libexec/zenfind/zf").exists());
    assert_eq!(
        fs::read_to_string(sys_bin.join("fd")).unwrap(),
        "#!/bin/sh\necho foreign-fd\n"
    );
    let rc_after = fs::read_to_string(home.join(".bashrc")).unwrap();
    assert!(!rc_after.contains("zenfind-path"));
    assert!(rc_after.contains("export FOO=1"));
}

#[test]
fn self_update_verifies_sha256_and_atomically_upgrades_binaries() {
    let dir = TestScratchDir::new("zenfind-e2e", "self_update");
    let home = dir.join("home");
    let cfg = home.join(".config");
    let cache = home.join(".cache");
    let bin_dir = home.join(".local/bin");
    let feed = dir.join("feed");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&feed).unwrap();

    let zf_exe = env!("CARGO_BIN_EXE_zf");
    let run_zf = |args: &[&str], tag: &str| -> Output {
        Command::new(zf_exe)
            .args(args)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &cfg)
            .env("XDG_CACHE_HOME", &cache)
            .env("ZENFIND_UPDATE_INSTALL_DIR", &bin_dir)
            .env(
                "ZENFIND_UPDATE_BASE_URL",
                format!("file://{}", feed.display()),
            )
            .env("ZENFIND_UPDATE_LATEST_TAG", tag)
            .output()
            .unwrap()
    };

    // 1. `--auto-update on|status|off` persists cleanly.
    let au_on = run_zf(&["--auto-update", "on"], "v0.0.1");
    assert!(au_on.status.success(), "{au_on:?}");
    let au_st = run_zf(&["--auto-update", "status"], "v0.0.1");
    assert!(String::from_utf8_lossy(&au_st.stdout).contains("enabled"));
    let au_off = run_zf(&["--auto-update", "off"], "v0.0.1");
    assert!(au_off.status.success());
    let au_st2 = run_zf(&["--auto-update", "status"], "v0.0.1");
    assert!(String::from_utf8_lossy(&au_st2.stdout).contains("disabled"));

    // 2. Older/equal tag is a fast no-op.
    let up_noop = run_zf(&["--update"], "v0.0.1");
    assert!(up_noop.status.success(), "{up_noop:?}");
    assert!(String::from_utf8_lossy(&up_noop.stdout).contains("already up to date"));

    // 3. Stage a synthetic `v99.0.0` release archive for the active Unix target.
    let triple = if cfg!(target_os = "macos") {
        let arm64 = cfg!(target_arch = "aarch64")
            || Command::new("sysctl")
                .args(["-n", "hw.optional.arm64"])
                .output()
                .ok()
                .is_some_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "1");
        if arm64 {
            "aarch64-apple-darwin"
        } else {
            "x86_64-apple-darwin"
        }
    } else if cfg!(all(target_arch = "aarch64", target_env = "musl")) {
        "aarch64-unknown-linux-musl"
    } else if cfg!(target_arch = "aarch64") {
        "aarch64-unknown-linux-gnu"
    } else if cfg!(target_env = "musl") {
        "x86_64-unknown-linux-musl"
    } else {
        "x86_64-unknown-linux-gnu"
    };
    let stage_name = format!("zenfind-99.0.0-{triple}");
    let stage_dir = dir.join(&stage_name);
    fs::create_dir_all(&stage_dir).unwrap();
    fs::write(stage_dir.join("zf"), b"#!/bin/sh\necho zf-99\n").unwrap();
    fs::write(stage_dir.join("zenfindd"), b"#!/bin/sh\necho zenfindd-99\n").unwrap();
    let archive_name = format!("{stage_name}.tar.gz");
    let archive_path = feed.join(&archive_name);
    assert!(
        Command::new("tar")
            .args([
                "-czf",
                archive_path.to_str().unwrap(),
                "-C",
                dir.to_str().unwrap(),
                &stage_name
            ])
            .status()
            .unwrap()
            .success()
    );

    // 4. Tampered SHA256SUMS is rejected BEFORE unpacking!
    fs::write(
        feed.join("SHA256SUMS"),
        format!(
            "0000000000000000000000000000000000000000000000000000000000000000  {archive_name}\n"
        ),
    )
    .unwrap();
    let bad = run_zf(&["--update"], "v99.0.0");
    assert!(!bad.status.success(), "tampered archive must fail");
    assert!(!bin_dir.join("zf").exists());

    // 5. Valid SHA256SUMS succeeds and atomically installs `zf`, `zfd`, `zf-shim`, and `zenfindd`!
    let sha_out = if Command::new("sha256sum").arg("--version").output().is_ok() {
        Command::new("sha256sum")
            .arg(&archive_path)
            .output()
            .unwrap()
    } else {
        Command::new("shasum")
            .args(["-a", "256"])
            .arg(&archive_path)
            .output()
            .unwrap()
    };
    let real_hex = String::from_utf8_lossy(&sha_out.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    fs::write(
        feed.join("SHA256SUMS"),
        format!("{real_hex}  {archive_name}\n"),
    )
    .unwrap();

    let preview = run_zf(&["--update", "--check"], "v99.0.0");
    assert!(preview.status.success(), "{preview:?}");
    assert!(String::from_utf8_lossy(&preview.stdout).contains("Update available"));
    assert!(!bin_dir.join("zf").exists());

    let ok = run_zf(&["--update"], "v99.0.0");
    assert!(ok.status.success(), "{ok:?}");
    assert!(String::from_utf8_lossy(&ok.stdout).contains("99.0.0"));
    assert_eq!(
        fs::read_to_string(bin_dir.join("zf")).unwrap(),
        "#!/bin/sh\necho zf-99\n"
    );
    assert_eq!(
        fs::read_to_string(bin_dir.join("zenfindd")).unwrap(),
        "#!/bin/sh\necho zenfindd-99\n"
    );
    assert!(bin_dir.join("zfd").exists());
    assert!(bin_dir.join("zf-shim").exists());
}
