//! Differential parity rounds 1–6, `zf find`, timezones, `direct_walk`, and `install.sh` E2E tests.
#![cfg(unix)]
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

mod common;

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use common::{
    TestHarness, mkfifo_at, real_fd_bin, set_file_mtime_ns, set_file_mtime_sec, sorted_lines,
    sorted_records, write_files,
};
use zenfind_core::protocol::{Request, Response, UNVOUCHED_PREFIX, read_frame, write_frame};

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

    fs::write(repo.join("sizes/s0.bin"), vec![b'x'; 4096]).unwrap();
    h.check_find(&repo, "sizes -type f -size 0\nsizes -type f -size +2k");
    fs::write(repo.join("sizes/s0.bin"), b"").unwrap();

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

    // 3. Classic `-prune` and top-level `-o` multi-print!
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

    // 7. Round 2 parity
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
            &["--list-details", "main.rs"],
            &["--super_secret_fd_flag_98765"],
            &["-Z"],
        ] {
            let _ = h.shim_cmd("fd").args(fd_args).current_dir(&repo).output();
        }
        let fd_telem = fs::read_to_string(h.telem_dir.join("events.tsv")).unwrap_or_default();
        for expected in [
            "passthrough:unsupported_short:-l",
            "passthrough:unsupported_short:-X",
            "passthrough:unsupported_long:--list-details",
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

    let _ = fs::remove_file(h.telem_dir.join("events.tsv"));
    h.run_pair("find", "/usr/bin/find", &[".", "-type", "f,f"], &repo);
    let dup_telem = fs::read_to_string(h.telem_dir.join("events.tsv")).unwrap_or_default();
    assert!(dup_telem.contains("passthrough:duplicate_type"));

    let before_nl = h.accelerated();
    let n_nl = h.check_find(
        &repo,
        ". -noleaf -name *.rs\n. -nowarn -maxdepth 2 -type f\n. -maxdepth 2 -noleaf -nowarn -name *.toml",
    );
    assert_eq!(h.accelerated(), before_nl + n_nl);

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

    // With STAT_CAP = 200,000 by default, 30,050 files now complete in-process without handoff:
    let before_cap_200k = h.accelerated();
    h.run_pair(
        "find",
        "/usr/bin/find",
        &["stat_cap_dir", "-size", "+0"],
        &repo,
    );
    assert_eq!(
        h.accelerated(),
        before_cap_200k + 1,
        "30k-file -size +0 must stay accelerated under raised 200k STAT_CAP"
    );

    // Lowering the cap via ZENFIND_SHIM_STAT_CAP=30000 exercises the instant pre-lstat handoff:
    let _ = fs::remove_file(h.telem_dir.join("events.tsv"));
    let t_cap = Instant::now();
    let cap_fast = h
        .shim_cmd("find")
        .env("ZENFIND_SHIM_STAT_CAP", "30000")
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

    let _ = fs::remove_file(h.telem_dir.join("events.tsv"));
    let fastest = (0..5)
        .map(|_| {
            let t = Instant::now();
            let out = h
                .shim_cmd("find")
                .env("ZENFIND_SHIM_STAT_CAP", "30000")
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
    let before_probe = h.accelerated();
    let n_probe = h.check_find(
        &repo,
        "stat_cap_dir ! -name *.dat -size +0\n\
         stat_cap_dir -name f_0000[01234].dat -size -1\n\
         stat_cap_dir -name *0.dat ! -size +0",
    );
    h.check_find(&repo, "stat_cap_dir -name *.dat -size +0");
    assert_eq!(h.accelerated(), before_probe + n_probe + 1);
}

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

        // Benign IDE Git env (`core.quotePath=false`) stays on the fast path, while
        // `core.excludesFile` in `GIT_CONFIG_COUNT` safely falls back to real `fd`.
        let mut ide_env = h.shim_cmd("fd");
        ide_env
            .env("XDG_CONFIG_HOME", h.scratch.join("xdg_cfg"))
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "core.quotePath")
            .env("GIT_CONFIG_VALUE_0", "false")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_CONFIG_SYSTEM")
            .args(["-e", "rs"])
            .current_dir(&bulk);
        let ide_out = ide_env.output().unwrap();
        assert_eq!(ide_out.stdout, plain.stdout);
        assert_eq!(
            h.accelerated(),
            before + 2,
            "benign GIT_CONFIG_COUNT bailed"
        );

        let custom_excl = h.scratch.join("custom_excl");
        fs::write(&custom_excl, "*.rs\n").unwrap();
        let _ = fs::remove_file(h.telem_dir.join("events.tsv"));
        let mut excl_env = h.shim_cmd("fd");
        excl_env
            .env("XDG_CONFIG_HOME", h.scratch.join("xdg_cfg"))
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "core.excludesFile")
            .env("GIT_CONFIG_VALUE_0", &custom_excl)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_CONFIG_SYSTEM")
            .args(["-e", "rs"])
            .current_dir(&bulk);
        let excl_out = excl_env.output().unwrap();
        assert!(excl_out.status.success());
        let excl_telem = fs::read_to_string(h.telem_dir.join("events.tsv")).unwrap_or_default();
        assert!(
            excl_telem.contains("passthrough:fd_config"),
            "expected fd_config fallback: {excl_telem}"
        );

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
         --strip-cwd-prefix --base-directory src -0 lib\n\
         --strip-cwd-prefix -0 -p src/lib\n\
         --strip-cwd-prefix=never lib"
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
         --strip-cwd-prefix --search-path src lib\n\
         --strip-cwd-prefix=bad lib\n--base-directory",
    );
    assert_eq!(h.accelerated(), before, "a refused form was accelerated");
}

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

#[test]
fn passthrough_dies_of_the_signal_that_ended_the_real_tool() {
    let h = TestHarness::new("test-shim-signal");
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
    n += h.check_fd_lines(&exclude.join("inner"), filters);
    n += h.check_fd_lines(
        &ws,
        "-e txt . exclude\n-e log . sub/.git\n-e log . sub/.git/sub\n-t d . exclude sub\ntxt exclude/inner",
    );
    assert_eq!(h.accelerated(), before + n, "a repository fell back");
}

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
    assert_eq!(h.accelerated(), before, "one of these must be handed over");

    let before = h.accelerated();
    let n = h.check_find(
        &ws,
        "src srcs -maxdepth 2\nsrc other -mindepth 2\nsrc src/a\nsrc src/a -maxdepth 0\n\
         deep -maxdepth 200 -name d\ndeep -name end.rs\nnames -iname PLAIN*\nnames -name É*\n\
         names -iname É*\nnames -iname *É*.txt\nnames -ipath *École*",
    );
    let n_fd = h.check_fd_lines(
        &ws,
        "-I -e txt . names\n-I -H -e txt . names\n-I -e TXT . names\n-I txt names\n-I -g *.txt names\n\
         -I -t f . names",
    );
    assert_eq!(h.accelerated(), before + n + n_fd, "one of these fell back");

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

#[test]
fn long_listing_times_match_date_in_every_time_zone() {
    let mut h = TestHarness::new("test-zf-times");
    h.sock_path = h.scratch.join("offline.sock");
    let ws = h.scratch.join("ws");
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

#[cfg(target_os = "linux")]
#[test]
fn round7_nondir_symlink_roots_find_predicates_printf_and_fd_filters_parity() {
    let mut h = TestHarness::new("test-shim-r7");
    let ws = h.scratch.join("workspace");
    let repo = ws.join("proj");
    let git_target = ws.join("external_git");
    let plain_target = ws.join("external_plain");

    write_files(
        &repo,
        &[
            ("a.txt", "alpha\n"),
            ("b.txt", "bravo-longer-than-ten\n"),
            ("single_sub/only.txt", "middle\n"),
            (".hidden_top.txt", "dot\n"),
            ("ignored.log", "ignored\n"),
            (".gitignore", "*.log\n"),
            (".git/HEAD", "ref: refs/heads/main\n"),
            ("links/orig.txt", "hardlink-target-payload\n"),
            ("times/skewed.txt", "skew\n"),
            ("times/ref_f.txt", "ref\n"),
            ("times/dst_probe.txt", "dst\n"),
            ("modes/m_suid_x", "x"),
            ("modes/m_suid_nox", "x"),
            ("modes/m_sgid_x", "x"),
            ("modes/m_sgid_nox", "x"),
            ("modes/m_sticky_x", "x"),
            ("modes/m_sticky_nox", "x"),
            ("modes/m_zero", "x"),
        ],
    );
    fs::create_dir_all(repo.join("sizes")).unwrap();
    fs::write(repo.join("sizes/s0.bin"), b"").unwrap();
    fs::write(repo.join("sizes/s10.bin"), vec![b'x'; 10]).unwrap();
    fs::write(repo.join("sizes/s1000.bin"), vec![b'y'; 1_000]).unwrap();
    fs::write(repo.join("sizes/s1024.bin"), vec![b'z'; 1_024]).unwrap();

    fs::hard_link(repo.join("links/orig.txt"), repo.join("links/hard2.txt")).unwrap();
    symlink("orig.txt", repo.join("links/sym_to_orig")).unwrap();
    symlink(
        "../sizes/s1000.bin",
        repo.join("links/sym_to_s1000_long_target_name"),
    )
    .unwrap();
    symlink("no_such_target_anywhere", repo.join("links/sym_broken")).unwrap();
    symlink("sym_loop_b", repo.join("links/sym_loop_a")).unwrap();
    symlink("sym_loop_a", repo.join("links/sym_loop_b")).unwrap();
    mkfifo_at(&repo.join("modes/fifo_p"));

    for (rel, mode) in [
        ("modes/m_suid_x", 0o4755),
        ("modes/m_suid_nox", 0o4644),
        ("modes/m_sgid_x", 0o2755),
        ("modes/m_sgid_nox", 0o2644),
        ("modes/m_sticky_x", 0o1755),
        ("modes/m_sticky_nox", 0o1644),
        ("modes/m_zero", 0o0000),
    ] {
        let c = std::ffi::CString::new(repo.join(rel).to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::chmod(c.as_ptr(), mode) }, 0);
    }

    write_files(
        &git_target,
        &[
            (".git/HEAD", "ref: refs/heads/main\n"),
            (".gitignore", "*.tmp\n"),
            ("keep.rs", "pub fn k() {}\n"),
            ("skip.tmp", "ignored\n"),
            ("sub/nested.rs", "pub fn n() {}\n"),
        ],
    );
    write_files(
        &plain_target,
        &[("one.rs", "1\n"), ("sub/two.txt", "22222222222\n")],
    );
    symlink(&git_target, repo.join("sym_git")).unwrap();
    symlink(&plain_target, repo.join("sym_plain")).unwrap();
    symlink(repo.join("a.txt"), repo.join("sym_file")).unwrap();

    let now_sec = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let set_atime_mtime = |path: &Path, asec: i64, msec: i64| {
        let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        let ts = [
            libc::timespec {
                tv_sec: asec as libc::time_t,
                tv_nsec: 250_000_000 as libc::c_long,
            },
            libc::timespec {
                tv_sec: msec as libc::time_t,
                tv_nsec: 250_000_000 as libc::c_long,
            },
        ];
        assert_eq!(
            unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), ts.as_ptr(), 0) },
            0
        );
    };
    // skewed.txt: atime = now - 60s (recent), mtime = now - 7200s (old), ctime = now (just utimensat'd)
    // ref_f.txt:  atime = now - 3600s, mtime = now - 1800s
    set_atime_mtime(
        &repo.join("times/skewed.txt"),
        now_sec - 60,
        now_sec - 7_200,
    );
    set_atime_mtime(
        &repo.join("times/ref_f.txt"),
        now_sec - 3_600,
        now_sec - 1_800,
    );
    // 65 * 86400 + 1800s ago straddles DST when local TZ had a 25-hour fall-back day:
    set_file_mtime_ns(
        &repo.join("times/dst_probe.txt"),
        now_sec - 65 * 86_400 - 1_800,
        123_456_789,
    );

    let subvol_ok = Command::new("btrfs")
        .args(["subvolume", "create"])
        .arg(repo.join("xdev_vol"))
        .output()
        .is_ok_and(|o| o.status.success());
    if subvol_ok {
        write_files(&repo, &[("xdev_vol/inside_vol.rs", "vol\n")]);
    }

    h.start_daemon(&ws);

    // 1. Exact argv-order check on mixed non-dir + dir + non-dir roots & sym vs sym/ vs sym/sub:
    let before_ord = h.accelerated();
    for exact_args in [
        &["a.txt", "single_sub/", "b.txt", "-type", "f"][..],
        &["b.txt", "single_sub", "a.txt", "-name", "*.txt"],
        &["sym_plain"],
        &["sym_file", "-name", "sym_*"],
        &["links/sym_broken"],
    ] {
        let shim_out = h
            .shim_cmd("find")
            .args(exact_args)
            .current_dir(&repo)
            .output()
            .unwrap();
        let sys_out = Command::new("/usr/bin/find")
            .args(exact_args)
            .current_dir(&repo)
            .output()
            .unwrap();
        assert_eq!(shim_out.status.code(), sys_out.status.code());
        assert_eq!(
            shim_out.stdout, sys_out.stdout,
            "exact byte order mismatch for {exact_args:?}"
        );
    }
    assert_eq!(
        h.accelerated(),
        before_ord + 5,
        "non-dir / symlink leaf targets fell back unexpectedly"
    );

    // 2. Symlinked directory roots (`sym/`, `sym/sub`, `-H sym`), `-samefile`, `-xtype`, `-anewer`/`-cnewer`/`-newerXY`, and rich `-printf`:
    let before_find = h.accelerated();
    let cutoff_epoch = format!("@{}", now_sec - 1_800);
    let find_specs = format!(
        "sym_plain/\n\
         sym_plain/ -type f\n\
         sym_plain/ -printf %p|%f|%h|%P|%d\\n\n\
         sym_plain/sub -type f\n\
         sym_git/ -name *.rs\n\
         -H sym_plain -type d\n\
         -H sym_plain -maxdepth 0 -xtype l\n\
         -H sym_plain/ -maxdepth 0 -xtype d\n\
         -H sym_file -type f -xtype l -printf %p|%y|[%l]\\n\n\
         links -samefile links/orig.txt\n\
         links -samefile links/sym_to_orig\n\
         -H links -samefile links/sym_to_orig\n\
         links -xtype f\n\
         links -xtype l\n\
         links -xtype d\n\
         sym_plain -xtype d\n\
         times -newer times/ref_f.txt\n\
         times -anewer times/ref_f.txt\n\
         times -cnewer times/ref_f.txt\n\
         times -neweram times/ref_f.txt\n\
         times -neweraa times/ref_f.txt\n\
         times -newermm times/ref_f.txt\n\
         times -newerca times/ref_f.txt\n\
         times -newerat {cutoff_epoch}\n\
         times -newerct {cutoff_epoch}\n\
         times -newermt now\n\
         times -newermt 2023-11-14T17:13:20-05:00\n\
         modes -printf %f|%M|%04m|%.4m|%.0m|%06d|%.0d|%08.4d|%08s|%.4p|%.4i|%b|%u|%U|%g|%G\\r\\n\n\
         times -printf %f|%TY-%Tm-%Td|%TH:%TM:%TS|%TF|%TR|%TT\\n"
    );
    let n_find = h.check_find(&repo, &find_specs);
    assert_eq!(
        h.accelerated(),
        before_find + n_find,
        "a find root/predicate/printf case fell back unexpectedly"
    );

    // Multi-word `-newermt` + multi-TZ `-printf` & DST relative days:
    let before_tz = h.accelerated();
    let mut expected_tz_accel = 0usize;
    for tz in ["UTC", "America/New_York", "Asia/Kathmandu"] {
        for find_args in [
            &["times", "-newermt", "30 minutes ago"][..],
            &["times", "-newermt", "2 hours ago"],
            &["times", "-newermt", "65 days ago"],
            &[
                "times/dst_probe.txt",
                "-printf",
                "%TY|%Tm|%Td|%TH|%TM|%TS|%TF|%TR|%TT|%T+\n",
            ],
        ] {
            let shim_out = h
                .shim_cmd("find")
                .env("TZ", tz)
                .args(find_args)
                .current_dir(&repo)
                .output()
                .unwrap();
            let sys_out = Command::new("/usr/bin/find")
                .env("TZ", tz)
                .args(find_args)
                .current_dir(&repo)
                .output()
                .unwrap();
            assert_eq!(shim_out.status.code(), sys_out.status.code());
            assert_eq!(
                sorted_lines(&shim_out.stdout),
                sorted_lines(&sys_out.stdout),
                "TZ={tz} find {find_args:?} mismatch"
            );
            expected_tz_accel += 1;
        }
    }
    assert_eq!(h.accelerated(), before_tz + expected_tz_accel);

    // Broken symlink under `-H` delegates cleanly and matches GNU `find` exit code + stderr:
    h.run_pair("find", "/usr/bin/find", &["-H", "links/sym_broken"], &repo);
    fs::set_permissions(repo.join("modes/m_zero"), fs::Permissions::from_mode(0o600)).unwrap();

    // 3. `fd` symlinked roots, `-S`/`--size`, `--changed-within`/`--changed-before`, and benign flags:
    if let Some(fd_bin) = real_fd_bin() {
        let before_fd = h.accelerated();
        let fd_specs = format!(
            ". sym_git\n\
             -a . sym_git\n\
             -e rs . sym_git\n\
             -I . sym_plain\n\
             -I -a . sym_plain\n\
             -I -S +1b . sizes\n\
             -I -S -10b . sizes\n\
             -I -S 1k . sizes\n\
             -I -S 1ki . sizes\n\
             -I -S +10b -S -1k . sizes\n\
             -I -S +1b . links\n\
             -I -t d -S +0b . sizes\n\
             -I --changed-within 10m . times\n\
             -I --change-newer-than {cutoff_epoch} . times\n\
             -I --newer 2023-11-14 . times\n\
             -I --changed-after 2023-11-14T22:13:20Z . times\n\
             -I --changed-before 10m . times\n\
             -I --change-older-than {cutoff_epoch} . times\n\
             -I --older 2099-01-01 . times\n\
             -I --changed-within 1h . links\n\
             -H --no-hidden\n\
             -u --no-hidden\n\
             -I --ignore\n\
             -u --ignore\n\
             -L --no-follow -e txt\n\
             --follow --no-follow -e txt\n\
             --one-file-system\n\
             --mount -e rs\n\
             --xdev -t f"
        );
        let n_fd = h.check_fd_lines(&repo, &fd_specs);
        assert_eq!(
            h.accelerated(),
            before_fd + n_fd,
            "an fd filter or symlinked-git-root case fell back unexpectedly"
        );

        let before_fd_tz = h.accelerated();
        for tz in ["UTC", "America/New_York"] {
            for fd_args in [
                &["-I", "--changed-within", "65d", ".", "times"][..],
                &["-I", "--changed-within", "1h 30m", ".", "times"],
            ] {
                let shim_out = h
                    .shim_cmd("fd")
                    .env("TZ", tz)
                    .args(fd_args)
                    .current_dir(&repo)
                    .output()
                    .unwrap();
                let sys_out = Command::new(fd_bin)
                    .env("TZ", tz)
                    .env("XDG_CONFIG_HOME", h.scratch.join("xdg_cfg"))
                    .env_remove("GIT_CONFIG_COUNT")
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .env_remove("GIT_CONFIG_SYSTEM")
                    .args(fd_args)
                    .current_dir(&repo)
                    .output()
                    .unwrap();
                assert_eq!(shim_out.status.code(), sys_out.status.code());
                assert_eq!(
                    sorted_lines(&shim_out.stdout),
                    sorted_lines(&sys_out.stdout),
                    "TZ={tz} fd {fd_args:?} mismatch"
                );
            }
        }
        assert_eq!(h.accelerated(), before_fd_tz + 4);
    }

    // 4. Verify offline `direct_walk` mode handles mixed leaf+dir targets, symlinked roots, and new filters too:
    h.sock_path = h.scratch.join("offline_r7.sock");
    let before_dw = h.accelerated_total();
    let n_dw_find = h.check_find(
        &repo,
        "a.txt single_sub/ b.txt -type f\n\
         sym_plain/ -type f\n\
         links -samefile links/orig.txt\n\
         links -xtype f\n\
         times -anewer times/ref_f.txt\n\
         modes -printf %f|%M|%08s|%.4m\\n",
    );
    let mut n_dw_fd = 0;
    if real_fd_bin().is_some() {
        n_dw_fd = h.check_fd_lines(
            &repo,
            ". sym_git\n\
             -I -S +10b -S -1k . sizes\n\
             -I --changed-within 10m . times\n\
             --one-file-system -e rs",
        );
    }
    assert_eq!(
        h.accelerated_total(),
        before_dw + n_dw_find + n_dw_fd,
        "offline direct_walk fell back unexpectedly"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn round_eight_zero_handoff_parity() {
    let mut h = TestHarness::new("test-shim-r8");
    let ws = h.scratch.join("workspace");
    let repo = ws.join("repo");
    let ext_dir = ws.join("ext_dir");

    write_files(
        &repo,
        &[
            ("my-item-1.rs", "fn a() {}\n"),
            ("my-item-2.rs", "fn b() {}\n"),
            ("my-item-x.toml", "[package]\n"),
            ("empty_sub/.keep", ""),
            ("sub/alpha_1.txt", "alpha\n"),
            ("sub/deep/beta_2.txt", "beta\n"),
            ("exec_dir/run.sh", "#!/bin/sh\necho hi\n"),
        ],
    );
    fs::remove_file(repo.join("empty_sub/.keep")).unwrap();
    fs::write(repo.join("empty_file.txt"), b"").unwrap();
    fs::set_permissions(
        repo.join("exec_dir/run.sh"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    mkfifo_at(&repo.join("sub/pipe_fifo"));

    write_files(
        &ext_dir,
        &[
            ("linked_a.rs", "pub fn la() {}\n"),
            ("nested/linked_b.txt", "lb\n"),
        ],
    );
    fs::create_dir_all(repo.join("follow_tree")).unwrap();
    symlink(&ext_dir, repo.join("follow_tree/dir_link")).unwrap();
    symlink(
        repo.join("my-item-1.rs"),
        repo.join("follow_tree/file_link.rs"),
    )
    .unwrap();
    symlink("missing_leaf_target", repo.join("follow_tree/broken_leaf")).unwrap();

    fs::create_dir_all(repo.join("cycle_tree")).unwrap();
    symlink("..", repo.join("cycle_tree/self_parent")).unwrap();

    h.start_daemon(&ws);

    let uid_num = unsafe { libc::geteuid() }.to_string();
    let gid_num = unsafe { libc::getegid() }.to_string();

    // 1. GNU `find` new capabilities (100% accelerated):
    let before_find = h.accelerated_total();
    let find_specs = format!(
        "-O2 . -name my-item-[0-9].rs\n\
         -O3 . -iname MY-ITEM-[12].RS\n\
         . -name [[:alpha:]]*-[0-9].rs\n\
         . -type p\n\
         . -type f,p\n\
         . -regex .*/my-item-[0-9]+\\.rs\n\
         . -regextype posix-extended -regex .*/(my-item-[0-9]|alpha_[0-9])\\.(rs|txt)\n\
         . -regextype posix-basic -regex .*/my-item-[0-9]\\{{1,\\}}\\.rs\n\
         . -regextype posix-extended -iregex .*/MY-ITEM-[0-9]\\.RS\n\
         . -user {uid_num} -name my-item-1.rs\n\
         . -group {gid_num} -name my-item-2.rs\n\
         . -nouser\n\
         . -nogroup\n\
         -L follow_tree\n\
         -L follow_tree -type f\n\
         -L follow_tree -type l\n\
         -L follow_tree -xtype l"
    );
    let n_find = h.check_find(&repo, &find_specs);
    assert_eq!(
        h.accelerated_total(),
        before_find + n_find,
        "a zero-handoff find case fell back unexpectedly"
    );

    // Symlink loop under `-L` delegates cleanly with 0 partial stdout corruption and identical exit code:
    h.run_pair("find", "/usr/bin/find", &["-L", "cycle_tree"], &repo);

    // 2. `fd` new capabilities (100% accelerated):
    if real_fd_bin().is_some() {
        let before_fd = h.accelerated_total();
        let fd_specs = format!(
            "-d 0\n\
             -t e\n\
             -t f -t e\n\
             -t d -t e\n\
             -t x\n\
             -t p\n\
             --prune sub\n\
             --and item --and [0-9] my\n\
             -o {uid_num}:{gid_num} my-item\n\
             -o !999999 my-item\n\
             --strip-cwd-prefix=never my-item\n\
             --hyperlink=never my-item"
        );
        let n_fd = h.check_fd_lines(&repo, &fd_specs);
        assert_eq!(
            h.accelerated_total(),
            before_fd + n_fd,
            "a zero-handoff fd case fell back unexpectedly"
        );
    }

    // 3. `plocate` POSIX bracket globs and POSIX character-class regexes:
    let before_ploc = h.accelerated_total();
    for args in [
        &["-b", "my-item-[0-9].rs"][..],
        &["-i", "-b", "MY-ITEM-[12].RS"],
        &["-r", "/my-item-[[:digit:]]\\.rs$"],
        &["--regex", "/(alpha|beta)_[[:digit:]]\\.txt$"],
    ] {
        let out = h.plocate_scoped(args);
        assert_eq!(out.status.code(), Some(0), "plocate {args:?} failed");
        assert!(
            !out.stdout.is_empty(),
            "plocate {args:?} returned empty stdout"
        );
    }
    assert_eq!(
        h.accelerated_total(),
        before_ploc + 4,
        "a zero-handoff plocate case fell back unexpectedly"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn wave2_fd_ignore_scopes_and_find_depth_daystart_perm_parity() {
    use std::os::unix::fs::PermissionsExt;

    let mut h = TestHarness::new("test-shim-wave2");
    let ws = h.scratch.join("workspace");
    let outer = ws.join("outer");
    let inner = outer.join("inner");
    let nogit = ws.join("nogit");
    fs::create_dir_all(outer.join(".git/info")).unwrap();
    fs::create_dir_all(inner.join("b/sub")).unwrap();
    fs::create_dir_all(inner.join("b-sib")).unwrap();
    fs::create_dir_all(inner.join("b.dot")).unwrap();
    fs::create_dir_all(&nogit).unwrap();

    write_files(
        &outer,
        &[
            (".git/info/exclude", "*.excl\n"),
            (".gitignore", "*.pgit\n"),
            (".fdignore", "*.pfd\n"),
            ("inner/.gitignore", "*.cgit\n"),
            ("inner/.fdignore", "*.cfd\n"),
            ("inner/1.pgit", "x"),
            ("inner/2.pfd", "x"),
            ("inner/3.cgit", "x"),
            ("inner/4.cfd", "x"),
            ("inner/5.excl", "x"),
            ("inner/6.ok", "x"),
            ("inner/b/leaf.rs", "x"),
            ("inner/b/sub/deep.rs", "x"),
            ("inner/b-sib/sib.rs", "x"),
            ("inner/b.dot/dot.rs", "x"),
            ("inner/b0.rs", "x"),
        ],
    );
    write_files(
        &nogit,
        &[
            (".gitignore", "*.ngit\n"),
            (".fdignore", "*.nfd\n"),
            ("keep.rs", "x"),
            ("drop.ngit", "x"),
            ("drop.nfd", "x"),
        ],
    );

    fs::set_permissions(inner.join("6.ok"), fs::Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(inner.join("b0.rs"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(inner.join("b-sib"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(inner.join("b.dot"), fs::Permissions::from_mode(0o700)).unwrap();

    h.start_daemon(&ws);

    // 1. `fd` ignore-scope flags + benign `GIT_CONFIG_PARAMETERS` must 100% accelerate with exact parity:
    if let Some(fd_bin) = real_fd_bin() {
        let before_fd = h.accelerated_total();
        let n_inner = h.check_fd_lines(
            &inner,
            "--no-ignore-parent\n\
             --no-ignore-parent --ignore-parent\n\
             --no-ignore-vcs\n\
             --no-ignore-vcs --ignore-vcs\n\
             --no-ignore-parent --no-ignore-vcs",
        );
        let n_nogit = h.check_fd_lines(
            &nogit,
            "--no-require-git\n\
             --no-require-git --require-git\n\
             --no-require-git --no-ignore-vcs",
        );
        assert_eq!(
            h.accelerated_total(),
            before_fd + n_inner + n_nogit,
            "an fd ignore-scope flag fell back unexpectedly"
        );

        let before_git_param = h.accelerated_total();
        let mut benign_param = h.shim_cmd("fd");
        benign_param
            .env("XDG_CONFIG_HOME", h.scratch.join("empty_xdg"))
            .env(
                "GIT_CONFIG_PARAMETERS",
                "'color.ui=false' 'safe.directory=*'",
            )
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_CONFIG_SYSTEM")
            .args([".", inner.to_str().unwrap()]);
        let shim_p = benign_param.output().unwrap();
        let real_p = Command::new(fd_bin)
            .env("XDG_CONFIG_HOME", h.scratch.join("empty_xdg"))
            .env(
                "GIT_CONFIG_PARAMETERS",
                "'color.ui=false' 'safe.directory=*'",
            )
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_CONFIG_SYSTEM")
            .args([".", inner.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(sorted_lines(&shim_p.stdout), sorted_lines(&real_p.stdout));
        assert_eq!(
            h.accelerated_total(),
            before_git_param + 1,
            "benign GIT_CONFIG_PARAMETERS triggered fd_config fallback"
        );
    }

    // 2. GNU `find` `-depth`, `-d`, `-daystart`, `-perm` (`X` + copy-bits), `-ignore_readdir_race`, `-follow`, `-quit`:
    let before_find = h.accelerated_total();
    let n_find = h.check_find(
        &inner,
        ". -ignore_readdir_race -name *.rs\n\
         . -noignore_readdir_race -name *.rs\n\
         . -daystart -mtime 0\n\
         . -daystart -mtime -1\n\
         . -daystart -mmin -1440\n\
         . -perm -a+rX\n\
         . -perm /u+X\n\
         . -perm -u=r,g=u,o=g\n\
         . -follow -name *.rs\n\
         . -nowarn -d -name *.rs",
    );
    assert_eq!(
        h.accelerated_total(),
        before_find + n_find,
        "a wave2 find predicate fell back unexpectedly"
    );

    // Verify `-depth` post-order invariant strictly: every child path appears BEFORE its parent directory!
    let before_depth = h.accelerated_total();
    let depth_out = h
        .shim_cmd("find")
        .args([".", "-depth"])
        .current_dir(&inner)
        .output()
        .unwrap();
    let real_depth = Command::new("/usr/bin/find")
        .args([".", "-depth"])
        .current_dir(&inner)
        .output()
        .unwrap();
    assert_eq!(depth_out.status.code(), Some(0));
    assert_eq!(
        sorted_lines(&depth_out.stdout),
        sorted_lines(&real_depth.stdout)
    );
    let lines: Vec<String> = String::from_utf8_lossy(&depth_out.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(lines.last().map(String::as_str), Some("."));
    for (idx, line) in lines.iter().enumerate() {
        if let Some((parent, _)) = line.rsplit_once('/') {
            let parent_pos = lines
                .iter()
                .position(|x| x == parent)
                .unwrap_or_else(|| panic!("missing parent {parent} for {line}"));
            assert!(
                idx < parent_pos,
                "`find -depth` emitted parent {parent} (at {parent_pos}) before child {line} (at {idx}): {lines:?}"
            );
        }
    }

    // Verify standalone `-quit` exits 0 with empty stdout and 100% acceleration:
    let quit_out = h
        .shim_cmd("find")
        .args([".", "-type", "f", "-quit"])
        .current_dir(&inner)
        .output()
        .unwrap();
    assert_eq!(quit_out.status.code(), Some(0));
    assert!(quit_out.stdout.is_empty());
    assert_eq!(h.accelerated_total(), before_depth + 2);
}

#[test]
fn round1_fd_calendar_time_and_find_printf_parity() {
    let mut h = TestHarness::new("test-shim-round1");
    let dir = h.scratch.join("round1_sub");
    fs::create_dir_all(&dir).unwrap();
    let f_rs = dir.join("alpha.rs");
    let f_toml = dir.join("Cargo.toml");
    fs::write(&f_rs, b"fn alpha() {}\n").unwrap();
    fs::write(&f_toml, b"[package]\n").unwrap();
    h.start_daemon(&dir);

    // 1. `fd` `--changed-within` / `--changed-before` on `ns`, `us`, `µs`, `mo`/`months`, `y`/`years`,
    // and sub-day fractional durations (`1.5h`, `0.25s`, `2.5min`), plus rejecting `1.5d` / `1.5mo` / `1.5y` / `1M`.
    if let Some(real_fd) = real_fd_bin() {
        let before_fd = h.accelerated_total();
        let valid_specs = [
            "500ns",
            "500us",
            "500µs",
            "2months",
            "1mo",
            "1year",
            "2yrs",
            "1.5h",
            "2.5min",
            "0.25s",
            "1year 2months 3days 1.5h",
        ];
        for spec in valid_specs {
            let zf = h
                .shim_cmd("fd")
                .args(["--changed-within", spec, ".", dir.to_str().unwrap()])
                .output()
                .unwrap();
            let rf = Command::new(real_fd)
                .args(["--changed-within", spec, ".", dir.to_str().unwrap()])
                .output()
                .unwrap();
            assert_eq!(zf.status.code(), rf.status.code(), "fd spec={spec}");
            assert_eq!(
                sorted_lines(&zf.stdout),
                sorted_lines(&rf.stdout),
                "fd stdout spec={spec}"
            );
        }
        assert_eq!(
            h.accelerated_total(),
            before_fd + valid_specs.len(),
            "expected all valid fd calendar/fractional time filters to accelerate natively"
        );

        for bad in ["1.5d", "1.5mo", "1.5y", "1M"] {
            let zf = h
                .shim_cmd("fd")
                .args(["--changed-within", bad, ".", dir.to_str().unwrap()])
                .output()
                .unwrap();
            let rf = Command::new(real_fd)
                .args(["--changed-within", bad, ".", dir.to_str().unwrap()])
                .output()
                .unwrap();
            assert_eq!(zf.status.code(), rf.status.code(), "bad fd spec={bad}");
            assert_ne!(zf.status.code(), Some(0), "bad fd spec={bad}");
        }
    }

    // 2. `find -printf` `%D`, `%A`/`%C` full sub-specifiers, `\a\b\f\v`, octal `\101\012`/`\401`, `\c`, and multi-branch `-printf`.
    let before_printf = h.accelerated_total();
    let fmts = [
        "%D %f\\n",
        "%AY-%Am-%Ad %AH:%AM %CF %CR %f\\n",
        "\\a\\b\\f\\v\\101\\401 %f\\n",
        "%f\\cIGNORED\\n",
    ];
    for fmt in fmts {
        let zf = h
            .shim_cmd("find")
            .args([".", "-maxdepth", "1", "-type", "f", "-printf", fmt])
            .current_dir(&dir)
            .output()
            .unwrap();
        let rf = Command::new("/usr/bin/find")
            .args([".", "-maxdepth", "1", "-type", "f", "-printf", fmt])
            .current_dir(&dir)
            .output()
            .unwrap();
        assert_eq!(zf.status.code(), rf.status.code(), "printf fmt={fmt:?}");
        if fmt.contains("\\c") {
            assert_eq!(zf.stdout.len(), rf.stdout.len(), "printf \\c len");
            assert!(!String::from_utf8_lossy(&zf.stdout).contains("IGNORED"));
        } else {
            assert_eq!(
                sorted_lines(&zf.stdout),
                sorted_lines(&rf.stdout),
                "printf stdout fmt={fmt:?}"
            );
        }
    }

    // Multi-branch identical `-printf`:
    let multi_args = [
        ".", "(", "-name", "*.rs", "-printf", "%f\\n", ")", "-o", "(", "-name", "*.toml",
        "-printf", "%f\\n", ")",
    ];
    let zf_m = h
        .shim_cmd("find")
        .args(multi_args)
        .current_dir(&dir)
        .output()
        .unwrap();
    let rf_m = Command::new("/usr/bin/find")
        .args(multi_args)
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(zf_m.status.code(), rf_m.status.code());
    assert_eq!(sorted_lines(&zf_m.stdout), sorted_lines(&rf_m.stdout));
    assert_eq!(
        h.accelerated_total(),
        before_printf + fmts.len() + 1,
        "expected all round1 find -printf queries to accelerate natively"
    );
}
