//! Wave 10–11 differential parity tests: symbolic `-perm` & `/0`, `find -H <symlink_to_dir>`,
//! multi-target `O(T log N + N)` `walked` slicing & partial `walk_direct` dedup, `fd -I` hidden-dir
//! pruning, `zf --doctor` checksum + embedded-table verification, and `direct_walk` worker parity.
#![cfg(unix)]
// The tests that compare with GNU `find` only run where it is `/usr/bin/find`.
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use zenfind_core::TestScratchDir;
use zenfind_core::paths::ensure_private_dir;
use zenfind_core::protocol::{Request, Response, read_frame, send_request, write_frame};

fn sorted_lines(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut lines: Vec<Vec<u8>> = bytes.split(|&b| b == b'\n').map(<[u8]>::to_vec).collect();
    lines.sort();
    lines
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
        let scratch_guard = TestScratchDir::new("zf-e2e-w11", tag);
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
        let deadline = Instant::now() + Duration::from_secs(10);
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

    fn accelerated_total(&self) -> usize {
        fs::read_to_string(self.telem_dir.join("events.tsv"))
            .unwrap_or_default()
            .lines()
            .filter(|l| l.contains("\tdaemon_paths\t") || l.contains("\tdirect_walk\t"))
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

    fn check_fd_raw(&self, cwd: &Path, cases: &[&[&str]]) -> usize {
        if !Path::new("/usr/bin/fd").exists() {
            return 0;
        }
        for args in cases {
            self.run_pair("fd", "/usr/bin/fd", args, cwd);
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

#[test]
fn find_unwatched_not_path_chmod_000_delegates_permission_denied() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let mut h = TestHarness::new("test-h3-not-path-perm");
    let watched = h.scratch.join("watched");
    write_files(&watched, &[("ok.rs", "fn main() {}")]);
    h.start_daemon(&watched);

    let unwatched = h.scratch.join("unwatched");
    let locked = unwatched.join("locked");
    let locked_nm = unwatched.join("node_modules");
    fs::create_dir_all(&locked).unwrap();
    fs::create_dir_all(&locked_nm).unwrap();
    write_files(
        &unwatched,
        &[
            ("visible.rs", "pub fn visible() {}"),
            ("locked/secret.rs", "pub fn secret() {}"),
            ("node_modules/pkg.rs", "pub fn pkg() {}"),
        ],
    );

    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let u_str = unwatched.to_str().unwrap();

    let args_locked = [u_str, "-not", "-path", "*/locked/*", "-name", "*.rs"];
    h.run_pair("find", "/usr/bin/find", &args_locked, &h.scratch);
    let shim_out = h.shim_cmd("find").args(args_locked).output().unwrap();
    assert_eq!(shim_out.status.code(), Some(1));
    assert!(!shim_out.stderr.is_empty());

    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&locked_nm, fs::Permissions::from_mode(0o000)).unwrap();
    let args_nm = [u_str, "-not", "-path", "*/node_modules/*", "-name", "*.rs"];
    h.run_pair("find", "/usr/bin/find", &args_nm, &h.scratch);
    let shim_nm = h.shim_cmd("find").args(args_nm).output().unwrap();
    assert_eq!(shim_nm.status.code(), Some(1));
    assert!(!shim_nm.stderr.is_empty());

    let args_pr = [
        u_str,
        "-path",
        "*/node_modules",
        "-prune",
        "-o",
        "-name",
        "*.rs",
        "-print",
    ];
    h.run_pair("find", "/usr/bin/find", &args_pr, &h.scratch);
    let shim_pr = h.shim_cmd("find").args(args_pr).output().unwrap();
    assert_eq!(shim_pr.status.code(), Some(0));

    fs::set_permissions(&locked_nm, fs::Permissions::from_mode(0o700)).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn direct_walk_worker_pool_printf_extensions_shallow_maxdepth_and_streaming_json_parity() {
    let mut h = TestHarness::new("wave10-parity");
    let root = h.scratch.join("lopsided");
    write_files(
        &root,
        &[
            ("a/b/c/d/leaf1.rs", "fn a() {}\n"),
            ("a/b/c/d/leaf2.toml", "[package]\nname = \"x\"\n"),
            ("a/b/e/f/leaf3.rs", "pub fn e() {}\n"),
            (".hidden_dir/secret.rs", "fn hidden() {}\n"),
            ("top.rs", "fn top() {}\n"),
        ],
    );
    symlink("top.rs", root.join("link_top.rs")).unwrap();
    let denied = root.join("a/b/locked_sub");
    fs::create_dir_all(&denied).unwrap();
    fs::write(denied.join("inside.rs"), "nope").unwrap();
    fs::set_permissions(&denied, fs::Permissions::from_mode(0o000)).unwrap();

    let r_str = root.to_str().unwrap();
    let r_slash = format!("{r_str}///");

    h.run_pair(
        "find",
        "/usr/bin/find",
        &[r_str, "-name", "*.rs"],
        &h.scratch,
    );
    h.check_fd_raw(&root, &[&["."], &[".", "-H"], &["-e", "rs"]]);
    h.run_pair(
        "find",
        "/usr/bin/find",
        &[r_str, "-maxdepth", "1", "-printf", "%P|%k|%10s|%-12f|%l\n"],
        &h.scratch,
    );

    fs::set_permissions(&denied, fs::Permissions::from_mode(0o700)).unwrap();
    h.run_pair(
        "find",
        "/usr/bin/find",
        &[&r_slash, "-printf", "%T+|%A@|%C@|%k|%8s|%-18P|%l\n"],
        &h.scratch,
    );
    let quit_shim = h
        .shim_cmd("find")
        .args([&r_slash, "-name", "*.rs", "-printf", "%P\n", "-quit"])
        .output()
        .unwrap();
    assert_eq!(quit_shim.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&quit_shim.stdout).lines().count(),
        1
    );

    h.start_daemon(&root);
    let zf_out = h.run_zf(&["*.rs", "--json"]);
    assert!(zf_out.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&zf_out.stdout).unwrap();
    assert!(parsed["total_matches"].as_u64().unwrap() >= 4);
    assert!(!parsed["hits"].as_array().unwrap().is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn symbolic_perm_slash_zero_and_find_h_symlink_root_match_gnu_find() {
    let mut h = TestHarness::new("wave11-perm-and-H");
    let root = h.scratch.join("ws");
    fs::create_dir_all(root.join("perms")).unwrap();
    fs::create_dir_all(root.join("real_dir/nested")).unwrap();
    write_files(
        &root,
        &[
            ("real_dir/nested/mod.rs", "pub mod x;\n"),
            ("real_dir/top.toml", "[package]\n"),
        ],
    );
    symlink("nested/mod.rs", root.join("real_dir/inner_link")).unwrap();
    symlink("real_dir", root.join("sym_dir")).unwrap();
    symlink("real_dir/top.toml", root.join("sym_file")).unwrap();
    symlink("does_not_exist", root.join("sym_broken")).unwrap();

    for m in [
        0o644u32, 0o666, 0o755, 0o700, 0o711, 0o111, 0o4755, 0o2755, 0o1755,
    ] {
        let p = root.join("perms").join(format!("f_{m:04o}"));
        fs::write(&p, b"x").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(m)).unwrap();
    }

    h.start_daemon(&root);

    let accelerated_cases: &[&[&str]] = &[
        &["perms", "-type", "f", "-perm", "/0"],
        &["perms", "-type", "f", "-perm", "/000"],
        &["perms", "-type", "f", "-perm", "/0000"],
        &["perms", "-type", "f", "-perm", "/u-rwx"],
        &["perms", "-type", "f", "-perm", "u=rwx,go=rx"],
        &["perms", "-type", "f", "-perm", "a=rx,u+w"],
        &["perms", "-type", "f", "-perm", "-a+r"],
        &["perms", "-type", "f", "-perm", "/u+x,g+x"],
        &["perms", "-type", "f", "-perm", "/+x"],
        &["perms", "-type", "f", "-perm", "-+x"],
        &["perms", "-type", "f", "-perm", "+x"],
        &["perms", "-type", "f", "-perm", "=rw"],
        &["perms", "-type", "f", "-perm", "u=rw,+x"],
        &["perms", "-type", "f", "-perm", "/u+s,g+s"],
        &["perms", "-type", "f", "-perm", "-o+t"],
        &["-H", "sym_dir"],
        &["-H", "sym_dir/", "-name", "*.rs"],
        &["-H", "sym_dir", "-type", "d"],
        &["-H", "sym_dir", "-type", "l"],
        &[
            "-H",
            "sym_dir",
            "-xdev",
            "-printf",
            "%p|%P|%f|%h|%d|%y|%l\n",
        ],
    ];
    let before = h.accelerated_total();
    for args in accelerated_cases {
        h.run_pair("find", "/usr/bin/find", args, &root);
    }
    assert_eq!(
        h.accelerated_total(),
        before + accelerated_cases.len(),
        "expected all symbolic -perm, /0, and find -H sym_dir cases to accelerate"
    );

    // Delegated edge cases (`X`, legacy `+0111`, `-P sym_dir`, `-H sym_file`, `-H sym_broken`):
    for delegated in [
        &["perms", "-type", "f", "-perm", "u+X"][..],
        &["perms", "-type", "f", "-perm", "+0111"],
        &["sym_dir"],
        &["-H", "sym_file"],
        &["-H", "sym_broken"],
    ] {
        h.run_pair("find", "/usr/bin/find", delegated, &root);
    }
}

#[test]
fn multi_target_partial_fallback_skips_rewalking_served_targets_and_fd_no_ignore_prunes_hidden() {
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;

    let mut h = TestHarness::new("wave11-partial-walk-and-fd-I");
    let ws = h.scratch.join("ws");
    write_files(
        &ws,
        &[
            ("a/indexed_only.rs", "fn a() {}\n"),
            ("b/on_disk_b.rs", "fn b() {}\n"),
            ("c/on_disk_c.rs", "fn c() {}\n"),
            ("repo/src/lib.rs", "pub fn lib() {}\n"),
            ("repo/target/gen.rs", "pub fn gen() {}\n"),
            ("repo/.git/objects/pack.idx", "idx"),
        ],
    );
    fs::write(ws.join("repo/.gitignore"), "target/\n").unwrap();

    // Start real `zenfindd` on `real.sock`, and bind a proxy at `h.sock_path`:
    // - 1st request (`target = a`) forwards to real `zenfindd` and succeeds via `daemon_paths`.
    // - Before replying to 2nd request (`target = b`), create a `0o000` subdir inside `a/` and return
    //   `unwatched_verify_budget` so `Listing::run` calls `walk_direct_from(1)` (`&targets[1..]`).
    //   If `a` were re-walked, `find` would hit `Permission denied` (`rc = 1`) on `a/locked_if_rewalked`!
    let proxy_sock = h.scratch.join("proxy.sock");
    h.start_daemon(&ws);
    let real_sock = h.sock_path.clone();
    let locked_in_a = ws.join("a/locked_if_rewalked");

    let listener = UnixListener::bind(&proxy_sock).unwrap();
    let locked_clone = locked_in_a.clone();
    let srv = thread::spawn(move || {
        let (mut s1, _) = listener.accept().unwrap();
        let mut up1 = UnixStream::connect(&real_sock).unwrap();
        let mut s1_r = s1.try_clone().unwrap();
        let mut up1_w = up1.try_clone().unwrap();
        let c2s = thread::spawn(move || {
            let _ = std::io::copy(&mut s1_r, &mut up1_w);
            let _ = up1_w.shutdown(Shutdown::Write);
        });
        let _ = std::io::copy(&mut up1, &mut s1);
        let _ = s1.shutdown(Shutdown::Both);
        c2s.join().unwrap();

        let (mut s2, _) = listener.accept().unwrap();
        let _req2: Request = read_frame(&mut s2).unwrap();
        if unsafe { libc::geteuid() } != 0 {
            fs::create_dir_all(&locked_clone).unwrap();
            fs::set_permissions(&locked_clone, fs::Permissions::from_mode(0o000)).unwrap();
        }
        write_frame(&mut s2, &Response::Error("unwatched_verify_budget".into())).unwrap();
    });

    let out = h
        .shim_cmd("find")
        .env("ZENFIND_SOCKET", &proxy_sock)
        .args(["a", "b", "c", "-name", "*.rs"])
        .current_dir(&ws)
        .output()
        .unwrap();
    srv.join().unwrap();
    if locked_in_a.exists() {
        let _ = fs::set_permissions(&locked_in_a, fs::Permissions::from_mode(0o700));
    }
    assert!(out.status.success(), "{out:?}");
    assert!(
        out.stderr.is_empty(),
        "unexpected stderr: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
    assert_eq!(
        lines,
        ["a/indexed_only.rs", "b/on_disk_b.rs", "c/on_disk_c.rs"]
    );

    // Stop daemon so `fd -I` runs offline via `direct_walk`, and verify `fd -I` (without `-H`)
    // prunes hidden `.git/` directories without opening `.git/objects/locked_pack`:
    if let Some(mut child) = h.daemon.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = fs::remove_file(&h.sock_path);

    let fd_bin_opt = [
        "/usr/bin/fd",
        "/usr/local/bin/fd",
        "/opt/homebrew/bin/fd",
        "/usr/bin/fdfind",
    ]
    .into_iter()
    .find(|p| Path::new(p).is_file());
    assert!(
        fd_bin_opt.is_some() || std::env::var_os("CI").is_none(),
        "CI=true but no system fd/fdfind binary found in standard paths"
    );
    if let Some(fd_bin) = fd_bin_opt
        && unsafe { libc::geteuid() } != 0
    {
        let locked_git_sub = ws.join("repo/.git/objects/locked_pack");
        fs::create_dir_all(&locked_git_sub).unwrap();
        fs::set_permissions(&locked_git_sub, fs::Permissions::from_mode(0o000)).unwrap();
        let repo = ws.join("repo");
        let before = h.accelerated_total();
        h.run_pair("fd", fd_bin, &["-I", "-e", "rs"], &repo);
        assert_eq!(
            h.accelerated_total(),
            before + 1,
            "`fd -I` should prune `.git` without hitting `.git/objects/locked_pack` and accelerate via direct_walk"
        );
        fs::set_permissions(&locked_git_sub, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

#[test]
fn doctor_verifies_embedded_tables_and_body_checksum_and_reports_honest_rss() {
    let mut h = TestHarness::new("wave11-doctor");
    let root = h.scratch.join("doc_root");
    write_files(
        &root,
        &[
            ("src/main.rs", "fn main() {}\n"),
            ("src/lib.rs", "pub fn hi() {}\n"),
        ],
    );

    // 1. Missing index -> non-zero exit + MISSING/INVALID diagnostic:
    let miss = h.run_zf(&["--doctor"]);
    assert!(
        !miss.status.success(),
        "doctor must fail when index is missing"
    );
    assert!(
        String::from_utf8_lossy(&miss.stdout).contains("MISSING/INVALID"),
        "{miss:?}"
    );

    // 2. Valid index + live daemon -> exit 0, embedded tables verified, heap/cache RSS + live changes:
    h.start_daemon(&root);
    let ok = h.run_zf(&["--doctor"]);
    assert!(ok.status.success(), "{ok:?}");
    let ok_out = String::from_utf8_lossy(&ok.stdout);
    assert!(
        ok_out.contains("OK (embedded tables verified"),
        "expected embedded tables verified in:\n{ok_out}"
    );
    // Only Linux tells the two apart.
    #[cfg(target_os = "linux")]
    assert!(
        ok_out.contains("heap (") && ok_out.contains("with index cache)"),
        "expected honest heap vs cached RSS in:\n{ok_out}"
    );
    assert!(
        ok_out.contains("live changes"),
        "expected live changes count in:\n{ok_out}"
    );

    // 3. Corrupt a byte inside the `ZFNIDX04` body (right after the header) -> `zf --doctor`
    //    fails non-zero with `CORRUPT` (`body checksum mismatch`)!
    if let Some(mut child) = h.daemon.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = fs::remove_file(&h.sock_path);
    let mut bytes = fs::read(&h.idx_path).unwrap();
    bytes[160] ^= 0xff;
    fs::write(&h.idx_path, &bytes).unwrap();

    let bad = h.run_zf(&["--doctor"]);
    assert!(
        !bad.status.success(),
        "doctor must fail non-zero on corrupted index body:\n{}",
        String::from_utf8_lossy(&bad.stdout)
    );
    let bad_out = String::from_utf8_lossy(&bad.stdout);
    assert!(
        bad_out.contains("CORRUPT") || bad_out.contains("MISSING/INVALID"),
        "expected CORRUPT/INVALID diagnostic in:\n{bad_out}"
    );
}
