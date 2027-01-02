//! End-to-end checks against the real `zenfindd` binary on a private socket, index, and root.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use zenfind_core::TestScratchDir;
use zenfind_core::index::{LiveIndex, MmapIndex, build_index_with_logging};
use zenfind_core::paths::canonicalize;
use zenfind_core::protocol::{
    DaemonStatus, QueryParams, Request, Response, WatchedGuard, connect_ipc, read_frame,
    send_request, send_request_cancellable, write_frame,
};
use zenfind_core::query::{ParsedQuery, QueryModes, SortBy};
use zenfind_core::search::{SearchOptions, execute_mmap_search};

struct ScratchDir(TestScratchDir);

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let dir = TestScratchDir::new("zfd-daemon", tag);
        fs::create_dir_all(dir.join("root/sub")).unwrap();
        Self(dir)
    }

    fn join(&self, p: &str) -> PathBuf {
        self.0.join(p)
    }
}

struct Daemon {
    child: Child,
    sock: PathBuf,
}

impl Daemon {
    fn spawn_custom(
        sock: PathBuf,
        idx: &Path,
        roots: &[&Path],
        max_watches: Option<&str>,
        stderr: Stdio,
    ) -> Self {
        let hermetic_cfg = idx.parent().unwrap_or(Path::new(".")).join("xdg_cfg");
        let _ = fs::create_dir_all(&hermetic_cfg);
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_zenfindd"));
        cmd.arg("--socket")
            .arg(&sock)
            .arg("--index")
            .arg(idx)
            .env("XDG_CONFIG_HOME", &hermetic_cfg)
            .env("ZF_TELEMETRY", "0")
            .stderr(stderr);
        for r in roots {
            cmd.arg("--root").arg(r);
        }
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

    fn start(dir: &Path, max_watches: Option<&str>) -> Self {
        let root = dir.join("root");
        Self::spawn_custom(
            dir.join("run/z.sock"),
            &dir.join("state/index.zfn"),
            &[&root],
            max_watches,
            Stdio::null(),
        )
    }

    fn send(&self, req: &Request) -> std::io::Result<Response> {
        send_request(&self.sock, req, Duration::from_secs(10))
    }

    fn try_status(&self) -> Option<DaemonStatus> {
        match self.send(&Request::Status) {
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
        match self.send(&req) {
            Ok(Response::Query(r)) => r.total_matches,
            other => panic!("query failed: {other:?}"),
        }
    }

    fn has_all(&self, words: &str) -> bool {
        words.split_whitespace().all(|q| self.matches(q) == 1)
    }

    fn wait_settled(&self) {
        wait_until("catch-up rescan", || {
            let st = self.status();
            !st.indexing_in_progress && !st.watcher.needs_reconcile && !st.watcher.arming
        });
    }

    fn stop(mut self) {
        let _ = self.send(&Request::Shutdown);
        wait_until("daemon exit", || self.child.try_wait().unwrap().is_some());
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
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

/// `when_synced` is the reason once the watcher can sync; polling is never sure enough to vouch for anything.
fn assert_refused(d: &Daemon, req: &Request, when_synced: &str) {
    let want = if d.status().watcher.mode == "polling" {
        "daemon watcher not ready"
    } else {
        when_synced
    };
    let resp = d.send(req).unwrap();
    assert!(
        matches!(&resp, Response::Error(msg) if msg == want),
        "{resp:?}"
    );
}

/// The way the index spells `path`.
fn indexed(path: &Path) -> String {
    path.to_string_lossy()
        .replace(std::path::MAIN_SEPARATOR, "/")
}

fn put_lines(base: &Path, spec: &str) {
    for line in spec.lines() {
        let (rel, body) = line.trim().split_once('=').unwrap();
        let p = base.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }
}

#[test]
fn restart_catches_up_on_offline_changes_and_reports_coverage() {
    let dir = ScratchDir::new("restart");
    let root = dir.join("root");
    put_lines(&root, "sub/deleted_offline.txt=x");

    let d = Daemon::start(&dir.0, None);
    d.wait_settled();
    assert_eq!(d.matches("deleted_offline.txt"), 1);
    // The compact form of a search gives what the JSON one does.
    let opts = SearchOptions::default();
    let params = QueryParams::new("txt | folder:", QueryModes::default(), &opts);
    let hits = |req: Request| {
        let wait = Duration::from_secs(10);
        match send_request_cancellable(&d.sock, &req, wait, &|| false) {
            Ok(Response::Query(r)) => format!("{:?}", r.hits),
            other => panic!("query failed: {other:?}"),
        }
    };
    let json = hits(Request::Query {
        query: params.query.clone(),
        modes: params.modes,
        sort: params.sort,
        limit: params.limit,
        offset: params.offset,
        include_hidden: params.include_hidden,
        skip_ignored: params.skip_ignored,
    });
    assert!(json.contains("deleted_offline.txt") && json.contains("is_dir: true"));
    assert_eq!(hits(Request::QueryRawHits(params)), json);
    let w = d.status().watcher;
    assert!(w.active && !w.watch_cap_hit, "{w:?}");
    d.stop();

    fs::remove_file(root.join("sub/deleted_offline.txt")).unwrap();
    put_lines(&root, "made_offline/created_offline.txt=x");

    let d = Daemon::start(&dir.0, Some("2"));
    d.wait_settled();
    assert_eq!(d.matches("deleted_offline.txt"), 0);
    assert_eq!(d.matches("created_offline.txt"), 1);
    let w = d.status().watcher;
    if w.mode.starts_with("inotify") {
        assert_eq!((w.watched_dirs, w.watch_cap_hit), (2, true), "{w:?}");
    }

    let bad_wl = d.send(&Request::SetWatchLimit {
        spec: "bogus".into(),
    });
    assert!(matches!(bad_wl, Ok(Response::Error(_))));
    for (spec, expected_cap) in [("50", 50usize), ("5", 5usize)] {
        let resp = d
            .send(&Request::SetWatchLimit { spec: spec.into() })
            .unwrap();
        assert!(matches!(resp, Response::Ack(_)), "unexpected {resp:?}");
        d.wait_settled();
        let w = d.status().watcher;
        if w.mode.starts_with("inotify") {
            assert_eq!(w.watch_cap, expected_cap, "{w:?}");
            assert_eq!((w.watched_dirs, w.watch_cap_hit), (3, false), "{w:?}");
        }
    }

    let whole_fs_req = Request::Paths {
        query: String::new(),
        modes: QueryModes::default(),
        sort: SortBy::PathAsc,
        limit: 5,
        offset: 0,
        include_hidden: true,
        skip_ignored: false,
        require_watched: Some(WatchedGuard {
            require_whole_fs: Some(true),
            ..WatchedGuard::default()
        }),
    };
    assert_refused(&d, &whole_fs_req, "daemon does not cover whole filesystem");

    d.stop();
}

/// Status, reindex with new roots, and live events contend for the watcher and index locks.
#[test]
fn status_never_deadlocks_against_reindex_with_changing_roots() {
    let dir = ScratchDir::new("locks");
    let root = dir.join("root");
    let other = dir.join("other");
    fs::create_dir_all(&other).unwrap();
    let d = Daemon::start(&dir.0, None);
    assert_eq!(d.status().build_generation, 1);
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
        struct Finish<'a>(&'a AtomicBool);
        impl Drop for Finish<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        let _finish = Finish(&done);
        for i in 0..20 {
            let target = if i % 2 == 0 { &other } else { &root };
            let req = Request::Reindex {
                roots: vec![target.to_string_lossy().into_owned()],
                excludes: Vec::new(),
            };
            wait_until(
                "reindex accepted",
                || matches!(d.send(&req), Ok(Response::Ack(m)) if m == "reindex started"),
            );
        }
    });

    wait_until("last reindex", || !d.status().indexing_in_progress);
    assert_eq!(d.status().build_generation, 21);
    assert_eq!(d.status().roots[0].path, indexed(&root));
    fs::write(root.join("sub/after_swap.txt"), "x").unwrap();
    wait_until("new watcher is live", || d.matches("after_swap.txt") == 1);
    d.stop();
}

#[test]
fn offline_root_preserved_while_online_root_catches_up_without_log_flood() {
    let dir = ScratchDir::new("offline");
    let (online, usb, volume, projects) = (
        dir.join("online"),
        dir.join("usb_drive"),
        dir.join("mnt/volume"),
        dir.join("mnt/data/projects"),
    );
    put_lines(
        &dir.0,
        "online/sub/keep_online.txt=1\nusb_drive/keep_usb_archive.txt=2\n\
         mnt/volume/keep_volume_doc.txt=3\nmnt/data/projects/keep_project.txt=4",
    );

    let (sock, idx, err_log) = (
        dir.join("run/z.sock"),
        dir.join("state/index.zfn"),
        dir.join("daemon_stderr.log"),
    );
    fs::create_dir_all(dir.join("run")).unwrap();
    fs::create_dir_all(dir.join("state")).unwrap();

    {
        let roots = [
            online.as_path(),
            usb.as_path(),
            volume.as_path(),
            projects.as_path(),
        ];
        let d = Daemon::spawn_custom(sock.clone(), &idx, &roots, None, Stdio::null());
        d.wait_settled();
        assert!(
            d.has_all("keep_online.txt keep_usb_archive.txt keep_volume_doc.txt keep_project.txt")
        );
        d.stop();
    }

    fs::remove_dir_all(&usb).unwrap();
    fs::remove_file(volume.join("keep_volume_doc.txt")).unwrap();
    put_lines(
        &dir.0,
        "online/sub/added_while_stopped.txt=5\nmnt/data/projects/added_in_projects.txt=6",
    );

    let log_file = fs::File::create(&err_log).unwrap();
    let d2 = Daemon::spawn_custom(sock, &idx, &[], None, Stdio::from(log_file));

    wait_until(
        "online roots catch up while offline roots preserved",
        || {
            d2.has_all("added_while_stopped.txt added_in_projects.txt keep_usb_archive.txt keep_volume_doc.txt")
        },
    );
    std::thread::sleep(Duration::from_millis(1200));

    put_lines(
        &dir.0,
        "usb_drive/keep_usb_archive.txt=2\nusb_drive/returned_usb_new.txt=7\n\
         mnt/volume/keep_volume_doc.txt=3\nmnt/volume/returned_volume_new.txt=8",
    );
    wait_until("returning offline drives catch up automatically", || {
        d2.has_all("returned_usb_new.txt returned_volume_new.txt added_while_stopped.txt added_in_projects.txt")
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
}

#[test]
fn silent_stalled_ipc_client_does_not_block_concurrent_queries() {
    let dir = ScratchDir::new("stalled_ipc");
    let root = dir.join("root");
    fs::create_dir_all(dir.join("run")).unwrap();
    fs::create_dir_all(dir.join("state")).unwrap();
    put_lines(&root, "src/fast_probe.rs=1");
    let d = Daemon::start(&dir.0, None);
    d.wait_settled();

    // Client 1 connects and stalls without sending any request bytes.
    let _silent = connect_ipc(&d.sock).unwrap();
    std::thread::sleep(Duration::from_millis(40));

    // Client 2 must be served by another IPC worker without waiting on Client 1's 2s read timeout.
    let t0 = std::time::Instant::now();
    assert_eq!(d.matches("fast_probe.rs"), 1);
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(450),
        "silent client stalled concurrent IPC query for {elapsed:?}"
    );

    // Far more silent clients than there are IPC threads or queue slots.
    let mut crowd: Vec<_> = (0..400).map(|_| connect_ipc(&d.sock).unwrap()).collect();
    for _ in 0..10 {
        let t0 = std::time::Instant::now();
        assert_eq!(d.matches("fast_probe.rs"), 1);
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(250),
            "silent crowd stalled concurrent IPC query for {elapsed:?}"
        );
    }
    // One of them speaking up late is still served, and the others are let go in the end.
    let mut late = crowd.pop().unwrap();
    write_frame(&mut late, &Request::Status).unwrap();
    assert!(matches!(
        read_frame(&mut late).unwrap(),
        Response::Status(_)
    ));
    let last = crowd.last_mut().unwrap();
    last.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut probe = [0u8; 1];
    if last.read(&mut probe).unwrap() != 0 {
        // On Windows, `connect_ipc` sends the 32-byte auth handshake up front, so excess sockets
        // receive an explicit `Response::Error("daemon busy")` frame before closing cleanly.
        let mut rest = Vec::from(&probe[..]);
        last.read_to_end(&mut rest).unwrap();
        let text = String::from_utf8_lossy(&rest);
        assert!(
            text.contains("daemon busy"),
            "expected EOF or daemon busy rejection, got: {text:?}"
        );
    }

    // A client sending an oversized/malformed frame gets an explicit `Response::Error` before close.
    {
        use std::io::Write;
        let mut bad = connect_ipc(&d.sock).unwrap();
        bad.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let over = (zenfind_core::protocol::MAX_REQUEST_BYTES as u32 + 64).to_le_bytes();
        bad.write_all(&over).unwrap();
        bad.flush().unwrap();
        match read_frame::<Response>(&mut bad).unwrap() {
            Response::Error(msg) => assert!(msg.contains("malformed"), "got {msg:?}"),
            other => panic!("expected explicit Response::Error, got {other:?}"),
        }
    }
    d.stop();
}

#[test]
fn startup_reindex_sweeps_stale_tmps_and_preserves_offline_roots() {
    let dir = ScratchDir::new("reindex_offline");
    let online = dir.join("online");
    let usb = dir.join("usb_offline");
    put_lines(
        &dir.0,
        "online/keep_online.rs=1\nusb_offline/keep_usb_saved.txt=2",
    );
    let sock = dir.join("run/z.sock");
    let idx = dir.join("state/index.zfn");
    fs::create_dir_all(dir.join("run")).unwrap();
    fs::create_dir_all(dir.join("state")).unwrap();

    let canon_online = canonicalize(&online).unwrap();
    let canon_usb = canonicalize(&usb).unwrap();
    {
        let d1 = Daemon::spawn_custom(
            sock.clone(),
            &idx,
            &[&canon_online, &canon_usb],
            None,
            Stdio::null(),
        );
        d1.wait_settled();
        assert!(d1.has_all("keep_online.rs keep_usb_saved.txt"));
        d1.stop();
    }

    // Unplug `usb_offline`, add a new online file, and leave an orphaned `.tmp.` beside `index.zfn`.
    fs::remove_dir_all(&canon_usb).unwrap();
    fs::write(canon_online.join("added_for_reindex.rs"), "3").unwrap();
    let orphan_tmp = dir.join("state/index.zfn.tmp.999999.0");
    fs::write(&orphan_tmp, b"stale").unwrap();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_zenfindd"));
    cmd.arg("--reindex")
        .arg("--socket")
        .arg(&sock)
        .arg("--index")
        .arg(&idx)
        .arg("--root")
        .arg(&canon_online)
        .arg("--root")
        .arg(&canon_usb)
        .stderr(Stdio::null());
    let d2 = Daemon {
        child: cmd.spawn().unwrap(),
        sock,
    };
    wait_until("reindexed daemon socket", || d2.try_status().is_some());
    d2.wait_settled();

    assert!(!orphan_tmp.exists(), "startup must sweep stale .tmp. files");
    assert!(
        d2.has_all("keep_online.rs added_for_reindex.rs keep_usb_saved.txt"),
        "--reindex must preserve offline roots instead of deleting index.zfn beforehand"
    );
    d2.stop();
}

#[test]
fn watched_guard_reports_unwatched_or_offline_for_outside_paths() {
    let dir = ScratchDir::new("watched_guard_codes");
    let root = dir.join("root");
    put_lines(&root, "sub/ok.txt=1");

    let d = Daemon::start(&dir.0, None);
    d.wait_settled();

    let outside = dir.join("not_indexed_outside");
    fs::create_dir_all(&outside).unwrap();
    let req = Request::Paths {
        query: String::new(),
        modes: QueryModes::default(),
        sort: SortBy::PathAsc,
        limit: 10,
        offset: 0,
        include_hidden: true,
        skip_ignored: false,
        require_watched: Some(WatchedGuard {
            dirs: vec![outside.to_string_lossy().into_owned()],
            ..WatchedGuard::default()
        }),
    };
    assert_refused(&d, &req, "unwatched_or_offline");

    d.stop();
}

#[test]
fn build_worker_in_memory_delta_compaction_and_preserved_manifest_work_end_to_end() {
    let dir = ScratchDir::new("worker_delta_compact");
    let root_a = dir.join("root_a");
    let offline_b = dir.join("offline_b");
    put_lines(&root_a, "src/keep.rs=1\nsrc/drop.rs=2");
    put_lines(&offline_b, "archive/saved.txt=3");

    let idx = dir.join("state/index.zfn");
    fs::create_dir_all(dir.join("state")).unwrap();
    let roots = vec![root_a.clone(), offline_b.clone()];
    build_index_with_logging(&roots, Some(&idx), false).unwrap();

    let canon_a = canonicalize(&root_a).unwrap();
    let canon_b = canonicalize(&offline_b).unwrap();
    let live = LiveIndex::new(MmapIndex::open(&idx).unwrap());

    // Mutate `root_a` in `LiveIndex` while taking `offline_b` offline!
    fs::remove_file(canon_a.join("src/drop.rs")).unwrap();
    live.remove_path(&canon_a.join("src/drop.rs"));
    fs::write(canon_a.join("src/new_fast.rs"), "pub fn ok() {}").unwrap();
    live.upsert_path(&canon_a.join("src/new_fast.rs"));
    fs::remove_dir_all(&canon_b).unwrap();

    let delta_path = dir.join("state/index.zfn.delta.test");
    let pres_path = dir.join("state/index.zfn.preserved.test");
    live.write_delta_snapshot(&delta_path).unwrap();

    let status = Command::new(env!("CARGO_BIN_EXE_zenfindd"))
        .arg("--build-worker")
        .arg("--in-memory-compact")
        .arg("--index")
        .arg(&idx)
        .arg("--delta-file")
        .arg(&delta_path)
        .arg("--preserved-out")
        .arg(&pres_path)
        .arg("--root")
        .arg(&canon_a)
        .arg("--root")
        .arg(&canon_b)
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());

    let pres_manifest = fs::read_to_string(&pres_path).unwrap();
    assert_eq!(pres_manifest.trim(), format!("?{}", canon_b.display()));

    let compacted = MmapIndex::open(&idx).unwrap();
    let has = |q: &str| {
        execute_mmap_search(
            &compacted,
            &ParsedQuery::parse(q),
            &SearchOptions::default(),
        )
        .total_matches
    };
    assert_eq!(has("keep.rs"), 1);
    assert_eq!(has("new_fast.rs"), 1);
    assert_eq!(has("drop.rs"), 0);
    assert_eq!(has("saved.txt"), 1);

    // Non-UTF-8 live entries flag `has_lossy_paths()` so the daemon schedules a real disk crawl
    // instead of baking U+FFFD into `.zfn`, preserving exact raw bytes for `zf-shim` / `find`.
    #[cfg(target_os = "linux")]
    raw_names_survive_a_worker_crawl(compacted, &canon_a, &idx);
}

#[cfg(target_os = "linux")]
fn raw_names_survive_a_worker_crawl(compacted: MmapIndex, canon_a: &Path, idx: &Path) {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let live2 = LiveIndex::new(compacted);
    assert!(!live2.has_lossy_paths());
    let raw_leaf = OsStr::from_bytes(b"odd_\xff.rs");
    let raw_file = canon_a.join("src").join(raw_leaf);
    fs::write(&raw_file, "raw").unwrap();
    live2.upsert_path(&raw_file);
    assert!(live2.has_lossy_paths());
    let status2 = Command::new(env!("CARGO_BIN_EXE_zenfindd"))
        .arg("--build-worker")
        .arg("--index")
        .arg(idx)
        .arg("--scan-root")
        .arg(canon_a)
        .arg("--root")
        .arg(canon_a)
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status2.success());
    let crawled = MmapIndex::open(idx).unwrap();
    let raw_paths = zenfind_core::search::execute_mmap_paths_raw(
        &crawled,
        &ParsedQuery::parse("ext:rs"),
        &SearchOptions::default(),
    );
    assert!(
        raw_paths
            .data
            .split(|&b| b == 0)
            .any(|p| p.ends_with(b"/src/odd_\xff.rs")),
        "real crawl must preserve raw non-UTF-8 filename bytes"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn graceful_restart_lease_replays_delta_and_skips_slow_root_recrawl() {
    let dir = ScratchDir::new("restart-lease");
    let fast_root = dir.join("fast_nvme");
    let slow_root = dir.join("usb_exfat");
    fs::create_dir_all(&fast_root).unwrap();
    fs::create_dir_all(&slow_root).unwrap();
    fs::write(fast_root.join("init_fast.txt"), "fast").unwrap();
    fs::write(slow_root.join("init_slow.txt"), "slow").unwrap();
    fs::create_dir_all(dir.join("run")).unwrap();
    fs::create_dir_all(dir.join("state")).unwrap();

    let mut scanned =
        zenfind_core::scanner::scan_roots(&[fast_root.clone(), slow_root.clone()], &[], None)
            .unwrap();
    let canon_fast = PathBuf::from(&scanned[0].meta.path);
    let canon_slow = PathBuf::from(&scanned[1].meta.path);
    scanned[0].meta.fstype = "ext4".into();
    scanned[0].meta.btrfs_transid = 0;
    scanned[1].meta.fstype = "exfat".into();
    scanned[1].meta.btrfs_transid = 0;

    let idx = dir.join("state/index.zfn");
    let built_mmap = zenfind_core::index::build_and_write_index(scanned, &idx).unwrap();
    let sock = dir.join("run/z.sock");

    // Seed clean lease so `d1` preserves our synthetic `exfat` fstype on `canon_slow` (on `/home`
    // a cold crawl would re-detect the host filesystem `btrfs`), then test `d1.stop() -> d2`!
    {
        let raw_boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
        let hex: Vec<u8> = raw_boot.bytes().filter(u8::is_ascii_hexdigit).collect();
        let mut boot_id = [0u8; 16];
        for (i, slot) in boot_id.iter_mut().enumerate() {
            *slot = u8::from_str_radix(std::str::from_utf8(&hex[i * 2..i * 2 + 2]).unwrap(), 16)
                .unwrap();
        }
        let mut rbuf = Vec::new();
        for r in &built_mmap.roots {
            rbuf.extend_from_slice(&(r.path.len() as u64).to_le_bytes());
            rbuf.extend_from_slice(r.path.as_bytes());
            rbuf.extend_from_slice(&r.dev_id.to_le_bytes());
            rbuf.push(1);
        }
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let mut meta = [0u8; 64];
        meta[0..8].copy_from_slice(b"ZFRST001");
        meta[8..24].copy_from_slice(&boot_id);
        meta[24..32].copy_from_slice(&now_ms.to_le_bytes());
        meta[32..40].copy_from_slice(&built_mmap.header().checksum.to_le_bytes());
        meta[40..48].copy_from_slice(&zenfind_core::format::fx_checksum(&rbuf).to_le_bytes());
        meta[48..52].copy_from_slice(&(built_mmap.roots.len() as u32).to_le_bytes());
        let csum = zenfind_core::format::fx_checksum(&meta[..56]);
        meta[56..64].copy_from_slice(&csum.to_le_bytes());
        fs::write(dir.join("state/index.zfn.restart.meta"), meta).unwrap();
    }

    let d1 = Daemon::spawn_custom(
        sock.clone(),
        &idx,
        &[&canon_fast, &canon_slow],
        None,
        Stdio::null(),
    );
    d1.wait_settled();

    fs::write(canon_fast.join("live_fast_keep.txt"), "1").unwrap();
    fs::write(canon_slow.join("live_slow_keep.txt"), "2").unwrap();
    wait_until("live edits observed", || {
        d1.has_all("live_fast_keep.txt live_slow_keep.txt")
    });
    d1.stop();

    let meta_path = dir.join("state/index.zfn.restart.meta");
    let delta_path = dir.join("state/index.zfn.restart.delta");
    assert_eq!(fs::metadata(&meta_path).unwrap().len(), 64);
    assert!(delta_path.exists());

    // Offline changes during the brief service restart window:
    fs::write(canon_fast.join("offline_fast_new.txt"), "3").unwrap();
    fs::write(canon_slow.join("offline_slow_skipped.txt"), "4").unwrap();

    let d2 = Daemon::spawn_custom(sock, &idx, &[&canon_fast, &canon_slow], None, Stdio::null());
    d2.wait_settled();
    assert!(!meta_path.exists() && !delta_path.exists());
    assert!(d2.has_all(
        "init_fast.txt init_slow.txt live_fast_keep.txt live_slow_keep.txt offline_fast_new.txt"
    ));
    assert_eq!(
        d2.matches("offline_slow_skipped.txt"),
        0,
        "slow exfat root must not be recrawled across a clean <30s service restart"
    );
    d2.stop();
}

#[test]
fn zero_query_hibernation_ignores_status_wakes_on_first_query_and_honors_exclude() {
    let dir = ScratchDir::new("zq_hib");
    let root = dir.join("root");
    let cli_excl = root.join("cli_excluded_scratch");
    let env_excl = root.join("env_excluded_build");
    let churn = root.join("active_src");
    fs::create_dir_all(&cli_excl).unwrap();
    fs::create_dir_all(&env_excl).unwrap();
    fs::create_dir_all(&churn).unwrap();
    fs::write(root.join("keep_me.rs"), "fn main() {}\n").unwrap();
    fs::write(cli_excl.join("hidden_cli.o"), "obj").unwrap();
    fs::write(env_excl.join("hidden_env.o"), "obj").unwrap();

    let canon_root = canonicalize(&root).unwrap();
    let canon_cli_excl = canonicalize(&cli_excl).unwrap();
    let canon_env_excl = canonicalize(&env_excl).unwrap();
    let idx = dir.join("state/index.zfn");
    fs::create_dir_all(idx.parent().unwrap()).unwrap();

    // Pre-build initial `.zfn` via `--build-worker` with `--exclude` and `ZENFIND_EXCLUDE` so the
    // daemon loads an existing index (`last_rebuild_ms == 0`, `gap_ok == true`) with 0 queries!
    let hermetic_cfg = dir.join("xdg_cfg");
    fs::create_dir_all(&hermetic_cfg).unwrap();
    let st = Command::new(env!("CARGO_BIN_EXE_zenfindd"))
        .arg("--build-worker")
        .arg("--index")
        .arg(&idx)
        .arg("--root")
        .arg(&canon_root)
        .arg("--exclude")
        .arg(&canon_cli_excl)
        .env("XDG_CONFIG_HOME", &hermetic_cfg)
        .env("ZF_TELEMETRY", "0")
        .env("ZENFIND_EXCLUDE", &canon_env_excl)
        .status()
        .unwrap();
    assert!(st.success());

    let sock = dir.join("run/zf.sock");
    fs::create_dir_all(sock.parent().unwrap()).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_zenfindd"));
    cmd.arg("--socket")
        .arg(&sock)
        .arg("--index")
        .arg(&idx)
        .arg("--root")
        .arg(&canon_root)
        .arg("--exclude")
        .arg(&canon_cli_excl)
        .env("XDG_CONFIG_HOME", &hermetic_cfg)
        .env("ZF_TELEMETRY", "0")
        .env("ZENFIND_EXCLUDE", &canon_env_excl)
        .env("ZENFIND_TEST_RESCAN_GAP_MS", "50")
        .env("ZENFIND_TEST_COMPACT_DIRTY", "300")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();

    let send_req = |req: &Request| -> Response {
        let mut s = connect_ipc(&sock).unwrap();
        write_frame(&mut s, req).unwrap();
        read_frame(&mut s).unwrap()
    };
    wait_until("daemon status ready", || {
        connect_ipc(&sock).is_ok()
            && matches!(send_req(&Request::Status), Response::Status(st) if st.watcher.active && !st.watcher.arming && !st.indexing_in_progress)
    });

    // Clear initial startup catch-up reconcile if any, waiting for idle `indexing_in_progress == false`.
    wait_until(
        "daemon settled",
        || matches!(send_req(&Request::Status), Response::Status(st) if !st.indexing_in_progress),
    );
    let gen_before = match send_req(&Request::Status) {
        Response::Status(st) => st.build_generation,
        other => panic!("unexpected: {other:?}"),
    };

    // Live writes inside `--exclude` and `ZENFIND_EXCLUDE` must be ignored; 350 live file creates
    // in `active_src` cross `ZENFIND_TEST_COMPACT_DIRTY` (300), yet with ZERO queries (`Request::Status` only!),
    // zero-query hibernation MUST NOT spawn a background compaction worker!
    fs::write(canon_cli_excl.join("late_cli.o"), "x").unwrap();
    fs::write(canon_env_excl.join("late_env.o"), "x").unwrap();
    for b in 0..5 {
        let sub = churn.join(format!("b{b:02}"));
        fs::create_dir_all(&sub).unwrap();
        for i in 0..70 {
            fs::write(sub.join(format!("f_{i:03}.txt")), "x").unwrap();
        }
    }

    wait_until(
        "350 live delta entries observed via Status",
        || matches!(send_req(&Request::Status), Response::Status(st) if st.live_delta_entries >= 350),
    );
    // Poll `Request::Status` repeatedly for 400ms: `Status` MUST NOT count as a query or wake compaction!
    for _ in 0..8 {
        std::thread::sleep(Duration::from_millis(50));
        let Response::Status(st) = send_req(&Request::Status) else {
            panic!("expected status");
        };
        assert_eq!(
            st.build_generation, gen_before,
            "daemon must hibernate background compaction while zero queries have arrived"
        );
        assert!(!st.indexing_in_progress);
    }

    // Now send the VERY FIRST real query: verifies excluded files are absent AND immediately wakes
    // background delta compaction (`build_generation` advances to `gen_before + 1`)!
    let q_req = |q: &str| Request::Query {
        query: q.into(),
        modes: Default::default(),
        sort: SortBy::Relevance,
        limit: 10,
        offset: 0,
        include_hidden: true,
        skip_ignored: false,
    };
    let Response::Query(r_keep) = send_req(&q_req("keep_me.rs")) else {
        panic!("expected query response");
    };
    assert_eq!(r_keep.total_matches, 1);
    for hidden in ["hidden_cli.o", "hidden_env.o", "late_cli.o", "late_env.o"] {
        let Response::Query(r_ex) = send_req(&q_req(hidden)) else {
            panic!("expected query response");
        };
        assert_eq!(r_ex.total_matches, 0, "{hidden} must be excluded");
    }

    wait_until(
        "first real query wakes background compaction",
        || matches!(send_req(&Request::Status), Response::Status(st) if st.build_generation > gen_before && !st.indexing_in_progress),
    );

    let _ = send_req(&Request::Shutdown);
    let _ = child.wait();
}
