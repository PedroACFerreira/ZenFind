//! Shared Unix E2E test harness for `zf-shim`, `zf`, and `zfd`.
#![allow(dead_code)]

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use zenfind_core::TestScratchDir;
use zenfind_core::paths::ensure_private_dir;
use zenfind_core::protocol::{Request, Response, send_request};

/// Every line, repeats included: a set would hide output printed twice.
pub fn sorted_lines(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut lines: Vec<Vec<u8>> = bytes.split(|&b| b == b'\n').map(<[u8]>::to_vec).collect();
    lines.sort();
    lines
}

pub fn sorted_records(bytes: &[u8], sep: u8) -> Vec<Vec<u8>> {
    let mut recs: Vec<Vec<u8>> = bytes.split(|&b| b == sep).map(<[u8]>::to_vec).collect();
    recs.sort();
    recs
}

pub fn mkfifo_at(path: &Path) {
    let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
}

pub fn real_fd_bin() -> Option<&'static str> {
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

pub fn write_files(base: &Path, files: &[(&str, &str)]) {
    for &(rel, body) in files {
        let dst = base.join(rel);
        fs::create_dir_all(dst.parent().unwrap()).unwrap();
        fs::write(dst, body).unwrap();
    }
}

pub fn set_file_mtime_ns(path: &Path, sec: i64, nsec: i64) {
    let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    let times = [
        libc::timespec {
            tv_sec: sec as libc::time_t,
            tv_nsec: nsec as libc::c_long,
        },
        libc::timespec {
            tv_sec: sec as libc::time_t,
            tv_nsec: nsec as libc::c_long,
        },
    ];
    assert_eq!(
        unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), 0) },
        0
    );
}

pub fn set_file_mtime_sec(path: &Path, sec: i64) {
    set_file_mtime_ns(path, sec, 500_000_000);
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

pub struct TestHarness {
    pub scratch: PathBuf,
    pub idx_path: PathBuf,
    pub sock_path: PathBuf,
    pub telem_dir: PathBuf,
    pub shim_dir: PathBuf,
    pub shimmed_path: String,
    pub zf_bin: PathBuf,
    pub zfd_bin: PathBuf,
    pub daemon: Option<Child>,
    _scratch_guard: TestScratchDir,
}

impl TestHarness {
    pub fn new(tag: &str) -> Self {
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

    pub fn ensure_daemon_bin(&self) -> PathBuf {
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

    pub fn wait_daemon_ready(&self) {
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

    pub fn start_daemon(&mut self, root: &Path) {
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

    pub fn cmd(&self, bin: impl AsRef<OsStr>) -> Command {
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

    pub fn shim_cmd(&self, prog: &str) -> Command {
        self.cmd(self.shim_dir.join(prog))
    }

    pub fn run_zf(&self, args: &[&str]) -> Output {
        self.cmd(&self.zf_bin).args(args).output().unwrap()
    }

    pub fn run_zfd(&self, args: &[&str]) -> Output {
        self.cmd(&self.zfd_bin).args(args).output().unwrap()
    }

    pub fn zf_stdout(&self, args: &[&str]) -> String {
        String::from_utf8_lossy(&self.run_zf(args).stdout).into_owned()
    }

    pub fn zfd_stdout(&self, args: &[&str]) -> String {
        String::from_utf8_lossy(&self.run_zfd(args).stdout).into_owned()
    }

    pub fn plocate_scoped(&self, args: &[&str]) -> Output {
        self.shim_cmd("plocate")
            .args(args)
            .env("ZENFIND_PLOCATE_SCOPED_OK", "1")
            .output()
            .unwrap()
    }

    pub fn accelerated(&self) -> usize {
        fs::read_to_string(self.telem_dir.join("events.tsv"))
            .unwrap_or_default()
            .lines()
            .filter(|l| l.contains("\tdaemon_paths\t") || l.contains("\tdaemon_settled_walk\t"))
            .count()
    }

    pub fn accelerated_total(&self) -> usize {
        fs::read_to_string(self.telem_dir.join("events.tsv"))
            .unwrap_or_default()
            .lines()
            .filter(|l| {
                l.contains("\tdaemon_paths\t")
                    || l.contains("\tdaemon_settled_walk\t")
                    || l.contains("\tdirect_walk\t")
            })
            .count()
    }

    pub fn run_pair(&self, prog: &str, sys_bin: &str, args: &[&str], cwd: &Path) {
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

    pub fn check_find(&self, cwd: &Path, lines: &str) -> usize {
        let specs: Vec<&str> = lines.trim().lines().map(str::trim).collect();
        for spec in &specs {
            let args: Vec<&str> = spec.split_whitespace().collect();
            self.run_pair("find", "/usr/bin/find", &args, cwd);
        }
        specs.len()
    }

    pub fn check_fd(&self, cwd: &Path, specs: &[&str]) -> usize {
        let cases: Vec<Vec<&str>> = specs
            .iter()
            .map(|s| s.split_whitespace().collect())
            .collect();
        let refs: Vec<&[&str]> = cases.iter().map(Vec::as_slice).collect();
        self.check_fd_raw(cwd, &refs)
    }

    pub fn check_fd_lines(&self, cwd: &Path, lines: &str) -> usize {
        let specs: Vec<&str> = lines.trim().lines().map(str::trim).collect();
        self.check_fd(cwd, &specs)
    }

    pub fn check_fd_raw(&self, cwd: &Path, cases: &[&[&str]]) -> usize {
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
