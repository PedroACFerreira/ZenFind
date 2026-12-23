//! End-to-end checks against the real `zenfindd` binary on a private socket, index, and root.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use zenfind_core::protocol::{DaemonStatus, Request, Response, send_request};
use zenfind_core::query::{QueryModes, SortBy};

struct Daemon {
    child: Child,
    sock: PathBuf,
}

impl Daemon {
    fn start(dir: &Path, max_watches: Option<&str>) -> Self {
        let sock = dir.join("run/z.sock");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_zenfindd"));
        cmd.arg("--socket")
            .arg(&sock)
            .arg("--index")
            .arg(dir.join("state/index.zfn"))
            .arg("--root")
            .arg(dir.join("root"))
            .stderr(Stdio::null());
        if let Some(n) = max_watches {
            cmd.env("ZENFIND_MAX_WATCHES", n);
        }
        let d = Self {
            child: cmd.spawn().unwrap(),
            sock,
        };
        wait_until("daemon socket", || d.try_status().is_some());
        d
    }

    fn try_status(&self) -> Option<DaemonStatus> {
        // A deadlocked daemon answers nothing, so this timeout is the deadlock detector.
        match send_request(&self.sock, &Request::Status, Duration::from_secs(10)) {
            Ok(Response::Status(st)) => Some(st),
            _ => None,
        }
    }

    fn status(&self) -> DaemonStatus {
        self.try_status().expect("status must answer")
    }

    fn matches(&self, query: &str) -> u64 {
        let req = Request::Query {
            query: query.into(),
            modes: QueryModes::default(),
            sort: SortBy::PathAsc,
            limit: 10,
            offset: 0,
            include_hidden: true,
            skip_ignored: false,
        };
        match send_request(&self.sock, &req, Duration::from_secs(10)) {
            Ok(Response::Query(r)) => r.total_matches,
            other => panic!("query failed: {other:?}"),
        }
    }

    fn wait_settled(&self) {
        wait_until("catch-up rescan", || {
            let st = self.status();
            !st.indexing_in_progress && !st.watcher.needs_reconcile && !st.watcher.arming
        });
    }

    fn stop(mut self) {
        let _ = send_request(&self.sock, &Request::Shutdown, Duration::from_secs(10));
        wait_until("daemon exit", || self.child.try_wait().unwrap().is_some());
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        // Only ever our own child, and only if a failed assertion skipped `stop`.
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let t0 = Instant::now();
    while !cond() {
        assert!(t0.elapsed() < Duration::from_secs(30), "timed out: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn scratch(tag: &str) -> PathBuf {
    let base = std::env::var_os("TMPDIR").map_or_else(
        || PathBuf::from(std::env::var_os("HOME").unwrap()).join(".cache/scratch"),
        PathBuf::from,
    );
    let dir = base.join(format!("zfd-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("root/sub")).unwrap();
    dir
}

#[test]
fn restart_catches_up_on_offline_changes_and_reports_coverage() {
    let dir = scratch("restart");
    let root = dir.join("root");
    fs::write(root.join("sub/deleted_offline.txt"), "x").unwrap();

    let d = Daemon::start(&dir, None);
    d.wait_settled();
    assert_eq!(d.matches("deleted_offline.txt"), 1);
    let w = d.status().watcher;
    assert!(w.active && !w.watch_cap_hit, "{w:?}");
    d.stop();

    fs::remove_file(root.join("sub/deleted_offline.txt")).unwrap();
    fs::create_dir_all(root.join("made_offline")).unwrap();
    fs::write(root.join("made_offline/created_offline.txt"), "x").unwrap();

    let d = Daemon::start(&dir, Some("2"));
    d.wait_settled();
    assert_eq!(d.matches("deleted_offline.txt"), 0);
    assert_eq!(d.matches("created_offline.txt"), 1);
    // root + sub + made_offline exceeds a limit of 2 (whole-drive mode has no such limit).
    let w = d.status().watcher;
    if !w.mode.starts_with("fanotify") {
        assert_eq!((w.watched_dirs, w.watch_cap_hit), (2, true), "{w:?}");
    }
    d.stop();
    let _ = fs::remove_dir_all(&dir);
}

/// Status, reindex with new roots, and live events contend for the watcher and index locks.
#[test]
fn status_never_deadlocks_against_reindex_with_changing_roots() {
    let dir = scratch("locks");
    let root = dir.join("root");
    let other = dir.join("other");
    fs::create_dir_all(&other).unwrap();
    let d = Daemon::start(&dir, None);
    let done = AtomicBool::new(false);

    std::thread::scope(|s| {
        for t in 0..2 {
            let (root, done) = (&root, &done);
            s.spawn(move || {
                let mut i = 0u32;
                while !done.load(Ordering::Relaxed) {
                    let f = root.join(format!("sub/churn_{t}_{}", i % 64));
                    let _ = fs::write(&f, "x");
                    let _ = fs::remove_file(&f);
                    i += 1;
                }
            });
        }
        for _ in 0..3 {
            let (d, done) = (&d, &done);
            s.spawn(move || {
                while !done.load(Ordering::Relaxed) {
                    d.status();
                }
            });
        }
        // Stop the helper threads even if an assertion below panics, or the scope never ends.
        struct Finish<'a>(&'a AtomicBool);
        impl Drop for Finish<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        let _finish = Finish(&done);
        for i in 0..20 {
            let target = if i % 2 == 0 { &other } else { &root };
            let roots = vec![target.to_string_lossy().into_owned()];
            wait_until("reindex accepted", || {
                let req = Request::Reindex {
                    roots: roots.clone(),
                };
                matches!(
                    send_request(&d.sock, &req, Duration::from_secs(10)),
                    Ok(Response::Ack(m)) if m == "reindex started"
                )
            });
        }
    });

    wait_until("last reindex", || !d.status().indexing_in_progress);
    assert_eq!(d.status().roots[0].path, root.to_string_lossy());
    fs::write(root.join("sub/after_swap.txt"), "x").unwrap();
    wait_until("new watcher is live", || d.matches("after_swap.txt") == 1);
    d.stop();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn offline_root_preserved_while_online_root_catches_up_without_log_flood() {
    let dir = zenfind_core::paths::user_cache_dir()
        .join(format!("test-daemon-offline-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let online_root = dir.join("online");
    let usb_root = dir.join("usb_drive");
    let empty_stub_root = dir.join("mnt/vault");
    let nonempty_nested_root = dir.join("mnt/data/projects");
    fs::create_dir_all(online_root.join("sub")).unwrap();
    fs::create_dir_all(&usb_root).unwrap();
    fs::create_dir_all(&empty_stub_root).unwrap();
    fs::create_dir_all(&nonempty_nested_root).unwrap();
    fs::write(online_root.join("sub/keep_online.txt"), "1").unwrap();
    fs::write(usb_root.join("keep_usb_archive.txt"), "2").unwrap();
    fs::write(empty_stub_root.join("keep_vault_doc.txt"), "3").unwrap();
    fs::write(nonempty_nested_root.join("keep_project.txt"), "4").unwrap();

    let sock = dir.join("run/z.sock");
    let idx = dir.join("state/index.zfn");
    let err_log = dir.join("daemon_stderr.log");
    fs::create_dir_all(dir.join("run")).unwrap();
    fs::create_dir_all(dir.join("state")).unwrap();

    // 1. Initial index across all 4 roots, then stop the daemon cleanly.
    {
        let child = Command::new(env!("CARGO_BIN_EXE_zenfindd"))
            .arg("--socket")
            .arg(&sock)
            .arg("--index")
            .arg(&idx)
            .arg("--root")
            .arg(&online_root)
            .arg("--root")
            .arg(&usb_root)
            .arg("--root")
            .arg(&empty_stub_root)
            .arg("--root")
            .arg(&nonempty_nested_root)
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let d = Daemon {
            child,
            sock: sock.clone(),
        };
        wait_until("daemon socket", || d.try_status().is_some());
        d.wait_settled();
        assert_eq!(d.matches("keep_online.txt"), 1);
        assert_eq!(d.matches("keep_usb_archive.txt"), 1);
        assert_eq!(d.matches("keep_vault_doc.txt"), 1);
        assert_eq!(d.matches("keep_project.txt"), 1);
        d.stop();
    }

    // 2. While daemon is stopped:
    // - unplug `usb_root` (missing dir)
    // - unmount `empty_stub_root` (empty stub dir sharing parent `st_dev`)
    // - add new files to both `online_root` AND `nonempty_nested_root` (non-empty dir sharing parent `st_dev`)!
    fs::remove_dir_all(&usb_root).unwrap();
    fs::remove_file(empty_stub_root.join("keep_vault_doc.txt")).unwrap();
    fs::write(online_root.join("sub/added_while_stopped.txt"), "5").unwrap();
    fs::write(nonempty_nested_root.join("added_in_projects.txt"), "6").unwrap();

    // 3. Restart daemon without `--root` (loads existing 4-root `.zfn` index).
    let log_file = fs::File::create(&err_log).unwrap();
    let child2 = Command::new(env!("CARGO_BIN_EXE_zenfindd"))
        .arg("--socket")
        .arg(&sock)
        .arg("--index")
        .arg(&idx)
        .stderr(Stdio::from(log_file))
        .spawn()
        .unwrap();
    let d2 = Daemon {
        child: child2,
        sock: sock.clone(),
    };
    wait_until("daemon restart socket", || d2.try_status().is_some());

    // Both online roots MUST catch up, while both offline roots preserve their indexed entries!
    wait_until(
        "online roots catch up while offline roots preserved",
        || {
            d2.matches("added_while_stopped.txt") == 1
                && d2.matches("added_in_projects.txt") == 1
                && d2.matches("keep_usb_archive.txt") == 1
                && d2.matches("keep_vault_doc.txt") == 1
        },
    );
    std::thread::sleep(Duration::from_millis(1200));

    // 4. Plug `usb_root` and `empty_stub_root` back in -> 5s background probe catches up automatically!
    fs::create_dir_all(&usb_root).unwrap();
    fs::write(usb_root.join("keep_usb_archive.txt"), "2").unwrap();
    fs::write(usb_root.join("returned_usb_new.txt"), "7").unwrap();
    fs::write(empty_stub_root.join("keep_vault_doc.txt"), "3").unwrap();
    fs::write(empty_stub_root.join("returned_vault_new.txt"), "8").unwrap();
    wait_until("returning offline drives catch up automatically", || {
        d2.matches("returned_usb_new.txt") == 1
            && d2.matches("returned_vault_new.txt") == 1
            && d2.matches("added_while_stopped.txt") == 1
            && d2.matches("added_in_projects.txt") == 1
    });
    d2.stop();

    let logs = fs::read_to_string(&err_log).unwrap_or_default();
    let skip_or_preserve_lines = logs
        .lines()
        .filter(|l| l.contains("currently offline") || l.contains("skipping background rescan"))
        .count();
    assert_eq!(
        skip_or_preserve_lines, 1,
        "expected exactly 1 deduplicated offline notice, got {skip_or_preserve_lines}:\n{logs}"
    );
    let _ = fs::remove_dir_all(&dir);
}
