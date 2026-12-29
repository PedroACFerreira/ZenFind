//! Unit and integration tests for portable polling/change-applier and Linux `inotify` watchers.

mod polling_tests {
    use super::super::*;
    use std::fs;

    /// Path below `root`, size and kind of everything the index holds there.
    fn rows(live: &LiveIndex, root: &str) -> std::collections::BTreeSet<String> {
        let (base, delta) = live.snapshot_state();
        let mut out = std::collections::BTreeSet::new();
        let mut add = |path: &str, is_dir: bool, size: u64| {
            if let Some(rel) = path.strip_prefix(root).filter(|r| !r.is_empty()) {
                let size = if is_dir { 0 } else { size };
                out.insert(format!("{rel} {is_dir} {size}"));
            }
        };
        let mut path = String::new();
        for id in 0..base.entry_count() as u32 {
            if !delta.is_base_deleted(id) {
                base.reconstruct_path(id, &mut path);
                add(
                    &path,
                    base.entries()[id as usize].is_dir(),
                    base.size_of(id),
                );
            }
        }
        for le in delta.added.iter().filter(|le| le.alive) {
            add(&le.full_path, le.is_dir, le.size);
        }
        out
    }

    #[test]
    fn polling_brings_the_index_in_line_with_the_disk() {
        let d = crate::test_scratch_dir("zenfind-test", "polling");
        let root = d.join("mnt/disk");
        for sub in ["keep/deep", "gone/inner", "old/inner"] {
            fs::create_dir_all(root.join(sub)).unwrap();
            fs::write(root.join(sub).join("f.txt"), b"1").unwrap();
        }
        fs::write(root.join("file_to_dir"), b"x").unwrap();
        fs::write(root.join("case.txt"), b"x").unwrap();
        let scan = |to: &str| {
            let scanned =
                crate::scanner::scan_roots(std::slice::from_ref(&root), &[], None).unwrap();
            crate::index::build_and_write_index(scanned, &d.join(to)).unwrap()
        };
        let live = Arc::new(LiveIndex::new(scan("a.zfn")));
        let root_str = live.snapshot_base().roots[0].path.clone();
        let mut watcher = LiveWatcher::start_polling(
            vec![PathBuf::from(&root_str)],
            Arc::clone(&live),
            true,
            false,
            Duration::from_millis(20),
        );
        let matches_disk = |what: &str| {
            let want = rows(&LiveIndex::new(scan("b.zfn")), &root_str);
            // One round that stalls for a second is followed by a rest of twenty.
            let until = Instant::now() + Duration::from_secs(90);
            while rows(&live, &root_str) != want {
                assert!(
                    Instant::now() < until,
                    "{what}: {:?} instead of {want:?}",
                    rows(&live, &root_str)
                );
                thread::sleep(Duration::from_millis(10));
            }
        };

        fs::create_dir_all(root.join("new/a/b")).unwrap();
        fs::write(root.join("new/a/b/n.txt"), b"new").unwrap();
        fs::write(root.join("keep/deep/g.txt"), b"22").unwrap();
        fs::remove_dir_all(root.join("gone")).unwrap();
        fs::rename(root.join("old"), root.join("renamed")).unwrap();
        fs::remove_file(root.join("file_to_dir")).unwrap();
        fs::create_dir(root.join("file_to_dir")).unwrap();
        fs::rename(root.join("case.txt"), root.join("Case.txt")).unwrap();
        matches_disk("first changes");

        // Inside a folder only polling knows of, and in the same second as its last change.
        fs::write(root.join("new/a/b/again.txt"), b"4444").unwrap();
        fs::remove_file(root.join("new/a/b/n.txt")).unwrap();
        fs::remove_dir_all(root.join("file_to_dir")).unwrap();
        fs::write(root.join("file_to_dir"), b"back").unwrap();
        matches_disk("later changes");
        assert!(watcher.is_armed() && !watcher.needs_reconcile());

        // An empty folder in place of the root means an unplugged drive, not deleted files.
        fs::rename(&root, d.join("unplugged")).unwrap();
        fs::create_dir(&root).unwrap();
        let until = Instant::now() + Duration::from_secs(90);
        while !watcher.needs_reconcile() {
            assert!(Instant::now() < until, "nobody noticed the missing root");
            thread::sleep(Duration::from_millis(10));
        }
        thread::sleep(Duration::from_millis(100));
        assert!(
            rows(&live, &root_str)
                .iter()
                .any(|r| r.contains("again.txt"))
        );

        let began = Instant::now();
        watcher.stop();
        assert!(began.elapsed() < Duration::from_secs(5));
        let _ = fs::remove_dir_all(&d);
    }

    struct Fixture {
        dir: PathBuf,
        root: PathBuf,
        root_str: String,
        live: Arc<LiveIndex>,
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            let dir = crate::test_scratch_dir("zenfind-test", tag);
            let root = dir.join("root");
            for sub in ["keep/deep", "gone/inner", "old/inner", "node_modules/pkg"] {
                fs::create_dir_all(root.join(sub)).unwrap();
                fs::write(root.join(sub).join("f.txt"), b"1").unwrap();
            }
            for file in ["edit.txt", "case.txt", "file_to_dir"] {
                fs::write(root.join(file), b"x").unwrap();
            }
            let live = Arc::new(LiveIndex::new(Self::scan(&dir, &root, "a.zfn")));
            let root_str = live.snapshot_base().roots[0].path.clone();
            Self {
                dir,
                root,
                root_str,
                live,
            }
        }

        fn scan(dir: &Path, root: &Path, to: &str) -> MmapIndex {
            let root = root.to_path_buf();
            let scanned = crate::scanner::scan_roots(&[root], &[], None).unwrap();
            crate::index::build_and_write_index(scanned, &dir.join(to)).unwrap()
        }

        fn on_disk(&self) -> std::collections::BTreeSet<String> {
            let fresh = LiveIndex::new(Self::scan(&self.dir, &self.root, "b.zfn"));
            rows(&fresh, &self.root_str)
        }

        fn assert_matches_disk(&self, what: &str) {
            assert_eq!(rows(&self.live, &self.root_str), self.on_disk(), "{what}");
        }
    }

    /// Tells nothing by itself: the test reports what it did.
    struct Told;

    impl ChangeSource for Told {
        fn flush(&self) -> bool {
            true
        }
    }

    #[test]
    fn reported_changes_bring_the_index_in_line_with_the_disk() {
        use change::*;
        let f = Fixture::new("reported");
        let root = PathBuf::from(&f.root_str);
        let mut feed = None;
        let roots = [root.clone()];
        let kind = WatcherMode::FsEvents;
        let watcher =
            LiveWatcher::start_recursive(kind, &roots, &f.live, true, false, |_, theirs| {
                feed = Some(theirs);
                Some(Told)
            })
            .unwrap();
        let feed = feed.unwrap();
        while !watcher.is_armed() {
            thread::sleep(Duration::from_millis(1));
        }
        let tell = |changes: &[(&str, u8)]| {
            let path = |p: &str| crate::paths::index_path(&root.join(p)).into_owned();
            feed.report(changes.iter().map(|(p, what)| (path(p), *what)));
            // Gives up after a moment, which a busy test machine can take.
            let until = Instant::now() + Duration::from_secs(20);
            while !watcher.sync() {
                assert!(Instant::now() < until, "never up to date");
            }
        };

        // Only the outermost new folder is reported, as for a tree that was moved in.
        fs::create_dir_all(root.join("new/a/b")).unwrap();
        fs::write(root.join("new/a/b/n.txt"), b"new").unwrap();
        fs::write(root.join("edit.txt"), b"longer").unwrap();
        fs::remove_dir_all(root.join("gone")).unwrap();
        fs::rename(root.join("old"), root.join("renamed")).unwrap();
        fs::remove_file(root.join("file_to_dir")).unwrap();
        fs::create_dir(root.join("file_to_dir")).unwrap();
        fs::write(root.join("file_to_dir/in.txt"), b"in").unwrap();
        tell(&[
            ("new", NEW),
            ("edit.txt", EDITED),
            ("gone", GONE),
            ("old", GONE),
            ("renamed", NEW),
            ("file_to_dir", GONE),
            ("file_to_dir", NEW),
        ]);
        f.assert_matches_disk("first changes");

        // Another folder in the place of an indexed one, with a subfolder of the same name.
        fs::remove_dir_all(root.join("keep")).unwrap();
        fs::create_dir_all(root.join("keep/deep")).unwrap();
        fs::write(root.join("keep/deep/other.txt"), b"22").unwrap();
        // The folder of this one was never reported.
        fs::create_dir_all(root.join("unseen/x")).unwrap();
        fs::write(root.join("unseen/x/y.txt"), b"1").unwrap();
        tell(&[("keep", GONE | NEW), ("unseen/x/y.txt", NEW)]);
        f.assert_matches_disk("replaced and unseen folders");

        let vouched = |sub: &str| {
            let dir = root.join(sub);
            watcher.vouch_for(&dir, &f.live, &Exempt::default()) == Some(vec![])
        };
        assert_eq!([vouched("keep"), vouched("new")], [cfg!(unix); 2]);

        // Many changes in a build/cache folder only make it be listed again now and then.
        fs::write(root.join("node_modules/pkg/late.js"), b"1").unwrap();
        tell(&[("node_modules/pkg/late.js", NEW)]);
        let until = Instant::now() + Duration::from_secs(20);
        while rows(&f.live, &f.root_str) != f.on_disk() {
            assert!(Instant::now() < until, "cache folder never listed");
            thread::sleep(Duration::from_millis(20));
        }

        assert!(!watcher.needs_reconcile());
        tell(&[("keep", LOST)]);
        assert!(watcher.needs_reconcile() && !watcher.is_blind());
        assert_eq!([vouched("keep"), vouched("new")], [false, cfg!(unix)]);
        drop(watcher);
        let _ = fs::remove_dir_all(&f.dir);
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn native_watcher_shows_changes_at_once() {
        let f = Fixture::new("native");
        let root = f.root.clone();
        let roots = vec![PathBuf::from(&f.root_str)];
        let mut watcher = LiveWatcher::start(roots, Arc::clone(&f.live), true);
        assert_ne!(watcher.kind, WatcherMode::Polling);
        while !watcher.is_armed() {
            thread::sleep(Duration::from_millis(1));
        }
        let shows = |what: &str| {
            let began = Instant::now();
            let want = f.on_disk();
            let scan_took = began.elapsed();
            while rows(&f.live, &f.root_str) != want {
                assert!(
                    began.elapsed() < Duration::from_secs(5),
                    "{what}: {:?} instead of {want:?}",
                    rows(&f.live, &f.root_str)
                );
                thread::sleep(Duration::from_millis(2));
            }
            eprintln!("{what}: {:?} (scan {scan_took:?})", began.elapsed());
            // Shared test machines stall at times; what counts is that no 2-second polling is at work.
            assert!(began.elapsed() < Duration::from_millis(1_500), "{what}");
        };

        fs::write(root.join("made.txt"), b"12345").unwrap();
        shows("created file");
        fs::write(root.join("made.txt"), b"1234567890").unwrap();
        shows("modified file");
        let file = fs::OpenOptions::new()
            .write(true)
            .open(root.join("made.txt"))
            .unwrap();
        file.set_len(3).unwrap();
        drop(file);
        shows("truncated file");
        fs::rename(root.join("made.txt"), root.join("moved.txt")).unwrap();
        shows("renamed file");
        fs::remove_file(root.join("moved.txt")).unwrap();
        shows("deleted file");
        fs::create_dir_all(root.join("a/b/c")).unwrap();
        fs::write(root.join("a/b/c/deep.txt"), b"1").unwrap();
        shows("new folders with a file at once");
        fs::write(root.join("a/b/c/later.txt"), b"1").unwrap();
        shows("file in a new folder");
        fs::rename(root.join("old"), root.join("renamed")).unwrap();
        fs::rename(root.join("case.txt"), root.join("Case.txt")).unwrap();
        shows("renamed folder and case");
        fs::remove_dir_all(root.join("gone")).unwrap();
        shows("deleted folder");

        for i in 0..2_000 {
            fs::write(root.join(format!("keep/{i}.txt")), b"x").unwrap();
        }
        // A barrier: nothing written before it is missing after it.
        let until = Instant::now() + Duration::from_secs(20);
        while !watcher.sync() {
            assert!(Instant::now() < until, "never up to date");
        }
        assert!(!watcher.needs_reconcile());
        #[cfg(windows)]
        f.assert_matches_disk("after sync");
        shows("2,000 files");

        let began = Instant::now();
        watcher.stop();
        assert!(began.elapsed() < Duration::from_secs(1));
        let _ = fs::remove_dir_all(&f.dir);
    }
}

#[cfg(target_os = "linux")]
mod linux_tests {
    use super::super::fs_ops::{
        FdGuard, classify_watch_mask, drain_ignored_queue, gone_child_probe, lstat_below_root,
        open_dir_nofollow, open_no_symlinks, open_walk_no_symlinks, out_of_fds,
        revive_surviving_deletes, safe_lstat_nofollow, upsert_children_collecting_ignored,
        upsert_subtree_bounded_opts, with_cstr_path,
    };
    use super::super::linux_backend::{Inotify, QueueMark, WD_EMPTY, WD_EXTRA_BIT};
    use super::super::*;
    use std::fs;
    use std::os::unix::io::FromRawFd;
    use std::time::{Duration, Instant};

    fn scratch(tag: &str) -> PathBuf {
        let dir = crate::test_scratch_dir("zenfind-watch", tag);
        fs::create_dir_all(dir.join("root")).unwrap();
        dir
    }

    fn index(dir: &Path) -> MmapIndex {
        let scanned = crate::scanner::scan_roots(&[dir.join("root")], &[], None).unwrap();
        crate::index::build_and_write_index(scanned, &dir.join("w.zfn")).unwrap()
    }

    fn wait_until(what: &str, cond: impl Fn() -> bool) {
        let t0 = Instant::now();
        while !cond() {
            assert!(t0.elapsed() < Duration::from_secs(20), "timed out: {what}");
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn start_armed(dir: &Path, live: &Arc<LiveIndex>, cap: usize, fresh: bool) -> LiveWatcher {
        let w = LiveWatcher::start_inotify(vec![dir.join("root")], Arc::clone(live), cap, fresh);
        wait_until("arm", || w.is_armed());
        w
    }

    fn finds(live: &LiveIndex, name: &str) -> bool {
        let q = crate::query::ParsedQuery::parse(name);
        crate::search::execute_live_search(live, &q, &Default::default()).total_matches > 0
    }

    #[test]
    fn lenient_default_cap_uses_75pct_kernel_budget_and_honors_human_specs() {
        for (max_sys, ram_mib, spec, want) in [
            (4_194_304, 128 * 1024, None, 3_145_728),
            (6_000_000, 128 * 1024, None, 4_000_000),
            (8_000_000, 256 * 1024, None, DEFAULT_MAX_WATCHES),
            (524_288, 128 * 1024, None, 393_216),
            (4_194_304, 128 * 1024, Some("3000000"), 3_000_000),
            (4_194_304, 16 * 1024, Some("2.5m"), 2_500_000),
            (4_194_304, 16 * 1024, Some("max"), 3_984_589),
            (65_536, 128 * 1024, Some("3000000"), 65_536),
            (65_536, 128 * 1024, Some("junk"), 49_152),
        ] {
            assert_eq!(user_watch_cap_for_ram(max_sys, ram_mib, spec), want);
        }
    }

    #[test]
    fn overflow_and_oversized_subtrees_request_a_reconcile() {
        let dir = scratch("reconcile");
        let root = dir.join("root");
        let live = Arc::new(LiveIndex::new(index(&dir)));

        let w = start_armed(&dir, &live, 100_000, false);
        w.clear_reconcile();
        for i in 0..SUBTREE_DIR_BUDGET + 50 {
            fs::create_dir_all(dir.join(format!("big/d{i}"))).unwrap();
        }
        fs::create_dir(dir.join("small")).unwrap();
        fs::rename(dir.join("small"), root.join("small")).unwrap();
        wait_until("small move", || finds(&live, "small"));
        assert!(!w.needs_reconcile());
        // With plenty of watch room (`cap = 100_000`), an oversized move (> 2,048 dirs) catches up
        // and places watches in the background without triggering an unnecessary full-root crawl.
        fs::rename(dir.join("big"), root.join("big")).unwrap();
        wait_until("big move watched", || {
            w.info().watched_dirs == 3 + SUBTREE_DIR_BUDGET + 50
        });
        assert!(!w.needs_reconcile());

        // When the watch cap IS reached on a moved subtree, that subtree is marked dirty for reconcile.
        w.apply_watch_limit_spec("2120").unwrap();
        wait_until("rearmed capped", || w.is_armed());
        for i in 0..200 {
            fs::create_dir_all(dir.join(format!("capped_big/c{i}"))).unwrap();
        }
        fs::rename(dir.join("capped_big"), root.join("capped_big")).unwrap();
        wait_until("capped move dirty", || w.needs_reconcile());
        // That gap has a known place, so the rest of the tree can still be vouched for.
        assert!(!w.st.blind.load(Ordering::Acquire));
        assert!(w.vouch_for(&root, &live, &Exempt::default()).is_none());

        w.clear_reconcile();
        let mut ino = Inotify::new(live, Arc::clone(&w.st), 10, false).unwrap();
        let (mut pbuf, mut cslot, mut batch, mut dirs, mut ig_dirs, mut dparents) = (
            Vec::new(),
            WD_EMPTY,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            rustc_hash::FxHashSet::default(),
        );
        ino.collect_event(
            -1,
            libc::IN_Q_OVERFLOW,
            b"",
            &mut pbuf,
            &mut cslot,
            &mut batch,
            &mut dirs,
            &mut ig_dirs,
            &mut dparents,
        );
        assert!(w.needs_reconcile());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_dir_ids_matches_exact_paths_across_adds_deletes_renames_and_case_ties() {
        let dir = scratch("merge_dirs");
        let root = dir.join("root");
        for rel in [
            "alpha/keep",
            "alpha/remove_me/nested",
            "beta/rename_src/child",
            "Foo/sub_upper",
            "foo/sub_lower",
            "zeta/leaf",
        ] {
            fs::create_dir_all(root.join(rel)).unwrap();
        }
        let old_idx = index(&dir);

        // Mutate the tree: delete, add, rename, and keep case-colliding siblings.
        fs::remove_dir_all(root.join("alpha/remove_me")).unwrap();
        fs::rename(root.join("beta/rename_src"), root.join("beta/rename_dst")).unwrap();
        fs::create_dir_all(root.join("alpha/added/deep")).unwrap();
        fs::create_dir_all(root.join("FOO/sub_caps")).unwrap();
        fs::remove_dir_all(root.join("foo/sub_lower")).unwrap();
        let new_idx = index(&dir);

        let mapped = Inotify::merge_dir_ids(&old_idx, &new_idx);
        let mut pbuf = String::new();
        for (rank, d) in old_idx.dirs().iter().enumerate() {
            old_idx.reconstruct_path(d.entry_id, &mut pbuf);
            let expected = new_idx.resolve_dir_id_bytes(pbuf.as_bytes());
            let got = (mapped[rank] != u32::MAX).then_some(mapped[rank]);
            assert_eq!(got, expected, "mismatch for path {pbuf}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn overflow_at_cap_revalidates_swapped_folders_and_refills_reserve() {
        let state = || {
            Arc::new(WatchState::new(
                false,
                false,
                100,
                65_536,
                "test".to_string(),
                Vec::new(),
                Vec::new(),
            ))
        };
        let kernel_watches = |fd: i32| {
            fs::read_to_string(format!("/proc/self/fdinfo/{fd}"))
                .unwrap()
                .lines()
                .filter(|l| l.starts_with("inotify wd:"))
                .count()
        };
        let is_watched = |ino: &mut Inotify, live: &LiveIndex, d: &Path, tag: &str| {
            let f = format!(
                "probe_{tag}_{}.txt",
                d.file_name().unwrap().to_string_lossy()
            );
            fs::write(d.join(&f), "x").unwrap();
            thread::sleep(Duration::from_millis(12));
            ino.drain_events(0);
            finds(live, &f)
        };

        let dir = scratch("r3cap");
        let root = dir.join("root");
        for i in 0..160 {
            fs::create_dir_all(root.join(format!("d{i:03}"))).unwrap();
        }
        let live = Arc::new(LiveIndex::new(index(&dir)));
        let cap = 100usize; // 5% reserve = 5, initial budget = 95
        let mut ino = Inotify::new(Arc::clone(&live), state(), cap, false).unwrap();
        ino.arm(std::slice::from_ref(&root), false);
        assert_eq!((ino.watched, kernel_watches(ino.fd)), (95, 95));

        // Simulate lost events across swap + recreate + delete at watch cap.
        fs::remove_dir(root.join("d000")).unwrap();
        fs::create_dir(root.join("d000")).unwrap();
        fs::rename(root.join("d001"), root.join("tmp_swap")).unwrap();
        fs::rename(root.join("d002"), root.join("d001")).unwrap();
        fs::rename(root.join("tmp_swap"), root.join("d002")).unwrap();
        fs::remove_dir(root.join("d010")).unwrap();
        let mut drain_buf = vec![0u8; 1 << 15];
        while unsafe { libc::read(ino.fd, drain_buf.as_mut_ptr().cast(), drain_buf.len()) } > 0 {}
        ino.lost_events = true;
        live.begin_rebuild();
        live.finish_rebuild(index(&dir));
        ino.arm(std::slice::from_ref(&root), true);
        assert_eq!(ino.watched, kernel_watches(ino.fd));
        assert!(ino.watched >= 95 && ino.watched <= cap);
        for sub in ["d000", "d001", "d002", "d003"] {
            assert!(
                is_watched(&mut ino, &live, &root.join(sub), "post"),
                "unwatched {sub}"
            );
        }

        // Verify reserve refills across 4 live-folder creation + rescan cycles at cap.
        for round in 0..4 {
            let n = root.join(format!("d000/r{round}"));
            for j in 0..4 {
                fs::create_dir_all(n.join(format!("s{j}"))).unwrap();
            }
            thread::sleep(Duration::from_millis(12));
            ino.drain_events(0);
            ino.drain_events(0);
            assert!(is_watched(&mut ino, &live, &n, &format!("rd{round}")));
            live.begin_rebuild();
            live.finish_rebuild(index(&dir));
            ino.arm(std::slice::from_ref(&root), true);
            assert!(ino.watched <= cap);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ram_scaled_watch_cap_scales_leniently_and_supports_live_adjustment() {
        for (ram_mib, spec, want) in [
            (4 * 1024, None, 500_000),
            (8 * 1024, None, 1_000_000),
            (15_600, None, 1_800_000),
            (32 * 1024, None, 2_500_000),
            (256 * 1024, None, DEFAULT_MAX_WATCHES),
            (15_600, Some("1.5m"), 1_500_000),
        ] {
            assert_eq!(user_watch_cap_for_ram(8_000_000, ram_mib, spec), want);
        }

        let dir = scratch("live_adjust");
        for i in 0..20 {
            fs::create_dir_all(dir.join(format!("root/d{i}"))).unwrap();
        }
        let live = Arc::new(LiveIndex::new(index(&dir)));
        let w = start_armed(&dir, &live, 5, true);
        assert_eq!(w.info().watched_dirs, 5);
        assert!(w.info().watch_cap_hit);

        let (eff_up, _, _) = w.apply_watch_limit_spec("100").unwrap();
        assert_eq!(eff_up, 100);
        wait_until("expanded arm", || {
            w.is_armed() && w.info().watched_dirs == 21
        });
        assert!(!w.info().watch_cap_hit);

        let (eff_down, _, _) = w.apply_watch_limit_spec("6").unwrap();
        assert_eq!(eff_down, 6);
        wait_until("shrunk arm", || w.is_armed() && w.info().watched_dirs <= 6);
        assert!(w.info().watch_cap_hit);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn direct_add_watch_refuses_symlinks_and_0400_dirs() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = scratch("direct-add-watch");
        let root = fs::canonicalize(dir.join("root")).unwrap();
        fs::create_dir_all(root.join("real")).unwrap();
        symlink("real", root.join("current")).unwrap();
        let locked = root.join("unsearchable_0400");
        fs::DirBuilder::new().mode(0o400).create(&locked).unwrap();

        let live = Arc::new(LiveIndex::new(index(&dir)));
        let st = Arc::new(WatchState::new(
            false,
            false,
            64,
            64,
            "test".into(),
            Vec::new(),
            Vec::new(),
        ));
        let mut direct_ino = Inotify::new(live, st, 64, false).unwrap();
        assert!(
            direct_ino
                .add_watch(&root.join("current"), None, true)
                .is_none()
        );
        assert!(direct_ino.add_watch(&locked, None, true).is_none());
        let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&dir);
    }

    fn indexed_files(live: &LiveIndex) -> std::collections::BTreeSet<String> {
        crate::search::execute_live_paths(
            live,
            &crate::query::ParsedQuery::parse("file:"),
            &crate::search::SearchOptions {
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
    fn listing_a_folder_drops_indexed_and_live_children_that_are_gone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("prune");
        let root = fs::canonicalize(dir.join("root")).unwrap();
        let d = root.join("d");
        fs::create_dir_all(d.join("old_dir/deep")).unwrap();
        for f in ["old_dir/deep/x", "old_file", "old_kept"] {
            fs::write(d.join(f), "x").unwrap();
        }
        let live = LiveIndex::new(index(&dir));
        for f in ["new_file", "new_kept"] {
            fs::write(d.join(f), "x").unwrap();
            live.upsert_path(&d.join(f));
        }
        fs::remove_dir_all(d.join("old_dir")).unwrap();
        for f in ["old_file", "new_file"] {
            fs::remove_file(d.join(f)).unwrap();
        }
        let st = WatchState::new(false, false, 9, 9, String::new(), Vec::new(), Vec::new());
        let list = || upsert_children_collecting_ignored(&d, &live, &st, true, None, |_| ());
        assert!(list());
        let kept = ["new_kept", "old_kept"].map(|f| d.join(f).to_string_lossy().into_owned());
        assert_eq!(Vec::from_iter(indexed_files(&live)), kept);

        // Listable but not searchable: every stat fails, which must not read as "all gone".
        let root_user = unsafe { libc::geteuid() } == 0;
        let chmod = |mode| fs::set_permissions(&d, fs::Permissions::from_mode(mode)).unwrap();
        chmod(0o600);
        assert!(list());
        assert_eq!(Vec::from_iter(indexed_files(&live)), kept);

        // The background walk flags a closed folder for a rescan, as its parent may not be watched yet.
        // The inline walk watches the parent first, so it waits for the `chmod` that opens it.
        for background in [true, false] {
            st.dirty_subtrees.lock().unwrap().clear();
            st.needs_reconcile.store(false, Ordering::Release);
            chmod(0o000);
            if background {
                let mut queue =
                    VecDeque::from([(d.clone(), Some(Arc::from(root.as_path())), None)]);
                drain_ignored_queue(&mut queue, &live, &st, 1, false);
            } else {
                upsert_subtree_bounded_opts(d.clone(), &live, &st, true, 9, None, |_| ());
            }
            chmod(0o755);
            let flagged = background && !root_user;
            assert_eq!(st.needs_reconcile.load(Ordering::Acquire), flagged);
            assert_eq!(st.dirty_subtrees.lock().unwrap().len(), flagged as usize);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rescan_that_saw_short_lived_children_of_a_new_folder_leaves_no_ghosts() {
        let dir = scratch("scan_overlap");
        let root = fs::canonicalize(dir.join("root")).unwrap();
        let live = Arc::new(LiveIndex::new(index(&dir)));
        let st = WatchState::new(false, false, 99, 99, String::new(), Vec::new(), Vec::new());
        let mut ino = Inotify::new(Arc::clone(&live), Arc::new(st), 99, false).unwrap();
        ino.arm(std::slice::from_ref(&root), false);

        live.begin_rebuild();
        fs::create_dir(root.join("fresh")).unwrap();
        fs::write(root.join("fresh/short_lived"), "x").unwrap();
        fs::write(root.join("fresh/stays"), "x").unwrap();
        let scanned = index(&dir);
        fs::remove_file(root.join("fresh/short_lived")).unwrap();
        ino.drain_events(100);
        live.finish_rebuild(scanned);
        assert!(finds(&live, "stays"));
        assert!(!finds(&live, "short_lived"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rescan_during_the_walk_of_a_moved_in_tree_leaves_no_ghosts() {
        let dir = scratch("walk_overlap");
        let root = fs::canonicalize(dir.join("root")).unwrap();
        let live = LiveIndex::new(index(&dir));
        let st = WatchState::new(false, false, 99, 99, String::new(), Vec::new(), Vec::new());
        let folders: Vec<PathBuf> = (0..6).map(|i| root.join(format!("big/d{i}"))).collect();
        for d in &folders {
            fs::create_dir_all(d.join("gone_dir/deep")).unwrap();
            fs::write(d.join("gone_dir/deep/x"), "x").unwrap();
            for f in ["keep", "gone_file"] {
                fs::write(d.join(f), "x").unwrap();
            }
        }
        // The move itself was handled before the rescan began, so the journal holds no delete for it.
        live.upsert_path(&root.join("big"));

        live.begin_rebuild();
        let scanned = index(&dir);
        for d in &folders {
            fs::remove_dir_all(d.join("gone_dir")).unwrap();
            fs::remove_file(d.join("gone_file")).unwrap();
        }
        // The walk gets to the folders only now, and none of them had a watch to report the deletes.
        for d in folders.iter().chain([&root.join("big")]) {
            assert!(upsert_children_collecting_ignored(
                d,
                &live,
                &st,
                true,
                None,
                |_| ()
            ));
        }
        live.finish_rebuild(scanned);
        let want: std::collections::BTreeSet<String> = folders
            .iter()
            .map(|d| d.join("keep").to_string_lossy().into_owned())
            .collect();
        assert_eq!(indexed_files(&live), want);
        assert!(!finds(&live, "gone_dir"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn links_count_below_a_root_but_not_on_the_way_to_it() {
        let dir = scratch("linked_root");
        fs::create_dir_all(dir.join("real/root/sub")).unwrap();
        fs::write(dir.join("real/root/sub/f"), "x").unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join("way")).unwrap();
        std::os::unix::fs::symlink(dir.join("real/root/sub"), dir.join("real/root/swap")).unwrap();
        let root = dir.join("way/root");
        let roots = [crate::format::RootMeta {
            path: root.to_string_lossy().into_owned(),
            ..index(&dir).roots[0].clone()
        }];
        let seen = |rel: &str| lstat_below_root(&root.join(rel), &roots);
        assert!(seen("sub/f").is_some_and(|m| m.is_file()));
        assert!(seen("sub").is_some_and(|m| m.is_dir()));
        // The link itself is an entry; what lies behind it is not.
        assert!(seen("swap").is_some_and(|m| m.is_symlink()));
        assert!(seen("swap/f").is_none());
        assert!(seen("none").is_none());
        assert!(lstat_below_root(&dir.join("way/root/sub"), &[]).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn running_out_of_descriptors_never_reads_as_a_deleted_file() {
        let dir = scratch("emfile");
        let (there, gone) = (dir.join("root"), dir.join("nope"));
        let live = LiveIndex::new(index(&dir));
        let st = WatchState::new(false, false, 9, 9, String::new(), Vec::new(), Vec::new());
        // In a child process, as the limit is process-wide and would hit tests running alongside.
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            let none = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            let ok = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &none) } == 0
                && open_dir_nofollow(&there, libc::O_PATH).is_none()
                && out_of_fds()
                && safe_lstat_nofollow(&there).is_some_and(|m| m.is_dir())
                && safe_lstat_nofollow(&gone).is_none()
                && gone_child_probe(&dir, &[]).is_some_and(|mut g| !g(b"root") && g(b"nope"));
            // A folder the inline walk could not list for that reason is flagged for a rescan.
            upsert_subtree_bounded_opts(there, &live, &st, true, 9, None, |_| ());
            let ok = ok && st.needs_reconcile.load(Ordering::Acquire);
            unsafe { libc::_exit(i32::from(!ok)) };
        }
        let mut status = -1;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert_eq!(status, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn skip_watch_enforces_rearm_live_events_and_vouch_collapse() {
        let dir = scratch("skip_watch_e2e");
        let root = fs::canonicalize(dir.join("root")).unwrap();
        let active = root.join("active");
        let archive = root.join("archive");
        fs::create_dir_all(&active).unwrap();
        for i in 0..12 {
            fs::create_dir_all(archive.join(format!("sub_{i:02}/deep"))).unwrap();
        }
        fs::write(active.join("live.rs"), "fn main() {}").unwrap();
        fs::write(archive.join("sub_00/deep/old.bin"), "abc").unwrap();

        let live = Arc::new(LiveIndex::new(index(&dir)));
        let mut w = start_armed(&dir, &live, 500, true);
        let initial_watched = w.watched_dirs_count();
        assert!(
            initial_watched >= 25,
            "expected archive subdirs watched initially, got {initial_watched}"
        );

        // Configure `skip_watch` on `archive` and trigger `rearm()` — even though `watched <= keep`,
        // all held watches under `archive` MUST be eagerly dropped!
        let skip_bytes = vec![
            crate::paths::normalize_watch_skip_path(&format!("{}/./", archive.display()))
                .unwrap()
                .into_bytes(),
        ];
        w.st.set_user_watch_skips(&skip_bytes);
        w.rearm();
        wait_until("rearm after skip_watch", || w.is_armed());
        let after_watched = w.watched_dirs_count();
        assert!(
            after_watched <= 3,
            "expected archive watches eagerly removed on rearm, still holding {after_watched}"
        );

        // Live directory creation inside a watched parent matching `skip_watch` must NOT arm watches
        // or force a root crawl (`needs_reconcile` stays false), while staying indexed.
        let skip2 = root.join("archive_new");
        let skip_bytes2 = vec![
            archive.to_string_lossy().into_owned().into_bytes(),
            skip2.to_string_lossy().into_owned().into_bytes(),
        ];
        w.st.set_user_watch_skips(&skip_bytes2);
        w.rearm();
        wait_until("rearm with second skip", || w.is_armed());
        let watched_before_live = w.watched_dirs_count();
        fs::create_dir_all(skip2.join("nested/a/b")).unwrap();
        fs::write(skip2.join("nested/a/b/file.txt"), "hi").unwrap();
        assert!(w.sync());
        wait_until("live skip_watch folder indexed", || {
            finds(&live, "file.txt")
        });
        assert!(
            !w.needs_reconcile(),
            "live event in skip_watch prefix must not force a root crawl"
        );
        assert_eq!(
            w.watched_dirs_count(),
            watched_before_live,
            "live mkdir inside skip_watch must not consume inotify watches"
        );

        // `vouch_for_depth_synced_detailed` with `collapse_ignored: true` must collapse the whole
        // `archive` subtree (25 dirs) into ONE single `Unvouched` entry for `archive`.
        let exempt = Exempt {
            collapse_ignored: true,
            ..Default::default()
        };
        let unv = w
            .vouch_for_depth_synced_detailed(&root, &live, &exempt, None)
            .expect("root stays vouched with archive collapsed");
        let archive_str = archive.to_string_lossy();
        let archive_entries: Vec<&Unvouched> = unv
            .iter()
            .filter(|u| crate::paths::str_is_under_dir(&u.path, &archive_str))
            .collect();
        assert_eq!(
            archive_entries.len(),
            1,
            "expected archive subtree collapsed into 1 Unvouched, got {archive_entries:?}"
        );
        assert_eq!(archive_entries[0].path, archive_str);

        // A shallow `skip_watch` on `root` must NOT be bypassed by deeper subdirs (`depth > skip_depth`)
        // such as Tier-1 `$HOME/Desktop` seeds or nested roots!
        let desktop_proj = root.join("Desktop/proj");
        fs::create_dir_all(&desktop_proj).unwrap();
        let idx2 = index(&dir);
        let live2 = Arc::new(LiveIndex::new(idx2));
        let st2 = Arc::new(WatchState::new(
            false,
            false,
            500,
            500,
            "test".into(),
            vec![normalize_subtree_prefix(&root)],
            extract_root_scan_times(&live2.snapshot_base()),
        ));
        st2.set_user_watch_skips(&[root.to_string_lossy().into_owned().into_bytes()]);
        let mut ino2 = Inotify::new(Arc::clone(&live2), Arc::clone(&st2), 500, false).unwrap();
        // Arm both `root` and deeper seed `root/Desktop/proj` (depth > root's depth).
        ino2.arm(&[root.clone(), desktop_proj], true);
        assert_eq!(
            ino2.watched, 0,
            "deeper seeds must never bypass a shallower skip_watch prefix"
        );

        w.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn per_root_unmount_isolates_root_and_clears_when_offline() {
        let dir = scratch("per_root_unmount");
        let root_a = dir.join("drive_a");
        let root_b = dir.join("drive_b");
        fs::create_dir_all(root_a.join("proj")).unwrap();
        fs::create_dir_all(root_b.join("sub1")).unwrap();
        fs::create_dir_all(root_b.join("sub2")).unwrap();
        fs::write(root_a.join("proj/a.rs"), "a").unwrap();
        fs::write(root_b.join("sub1/b.rs"), "b").unwrap();

        let root_a = fs::canonicalize(&root_a).unwrap();
        let root_b = fs::canonicalize(&root_b).unwrap();
        let roots = vec![root_a.clone(), root_b.clone()];
        let scanned = crate::scanner::scan_roots(&roots, &[], None).unwrap();
        let idx = crate::index::build_and_write_index(scanned, &dir.join("u.zfn")).unwrap();
        let live = Arc::new(LiveIndex::new(idx));

        let st = Arc::new(WatchState::new(
            false,
            false,
            100,
            100,
            "test".into(),
            roots.iter().map(|p| normalize_subtree_prefix(p)).collect(),
            extract_root_scan_times(&live.snapshot_base()),
        ));
        let mut ino = Inotify::new(Arc::clone(&live), Arc::clone(&st), 100, false).unwrap();
        ino.arm(&roots, true);
        st.armed.store(true, Ordering::Release);
        assert_eq!(ino.watched, 5); // drive_a, drive_a/proj, drive_b, drive_b/sub1, drive_b/sub2

        // Locate two watch descriptors belonging to `drive_b`.
        let base = ino.watched_base.clone();
        let b_root_id = base.resolve_dir_id(&root_b.to_string_lossy()).unwrap();
        let b_end = base.subtree_end_of(b_root_id);
        let b_wds: Vec<i32> = ino
            .wd_to_slot
            .iter()
            .enumerate()
            .filter_map(|(wd, &s)| {
                (s != WD_EMPTY && (s & WD_EXTRA_BIT) == 0 && s >= b_root_id && s < b_end)
                    .then_some(wd as i32)
            })
            .collect();
        assert_eq!(b_wds.len(), 3);

        let mut pbuf = Vec::new();
        let mut cached = WD_EMPTY;
        let mut batch = Vec::new();
        let mut new_dirs = Vec::new();
        let mut new_ign = Vec::new();
        let mut dirty_parents = rustc_hash::FxHashSet::default();

        // Simulate kernel `IN_UNMOUNT` on two wds of `drive_b` followed by `IN_IGNORED`.
        for &wd in &b_wds[..2] {
            ino.collect_event(
                wd,
                libc::IN_UNMOUNT,
                b"",
                &mut pbuf,
                &mut cached,
                &mut batch,
                &mut new_dirs,
                &mut new_ign,
                &mut dirty_parents,
            );
            ino.collect_event(
                wd,
                libc::IN_IGNORED,
                b"",
                &mut pbuf,
                &mut cached,
                &mut batch,
                &mut new_dirs,
                &mut new_ign,
                &mut dirty_parents,
            );
        }

        // Global `blind` MUST remain false; `drive_a` keeps its 2 watches; only `drive_b` is dirty/unmounted!
        assert!(!st.blind.load(Ordering::Acquire));
        assert!(st.needs_reconcile.load(Ordering::Acquire));
        assert_eq!(ino.watched, 2);
        assert_eq!(
            st.dirty_subtrees.lock().unwrap().as_slice(),
            &[root_b.to_string_lossy().into_owned()]
        );
        assert_eq!(
            st.unmounted_roots.lock().unwrap().as_slice(),
            &[root_b.to_string_lossy().into_owned()]
        );

        // Once daemon confirms `drive_b` offline/preserved, `clear_offline_roots` clears `needs_reconcile`!
        let lw = LiveWatcher {
            mode: "test".into(),
            kind: WatcherMode::Inotify,
            st: Arc::clone(&st),
            handle: None,
        };
        lw.clear_offline_roots(std::slice::from_ref(&root_b));
        assert!(!lw.needs_reconcile());
        assert!(lw.dirty_subtrees_snapshot().is_empty());
        assert!(lw.unmounted_roots_snapshot().is_empty());

        // Nested submount `IN_UNMOUNT` under `drive_a/proj` while `drive_a` itself remains mounted
        // on the same `dev_id` must tear down ONLY `drive_a/proj` (keeping `drive_a`'s root watch
        // and never marking `drive_a` as an unmounted root).
        let a_proj_path = root_a.join("proj");
        let a_proj_id = base.resolve_dir_id(&a_proj_path.to_string_lossy()).unwrap();
        let a_proj_wd = ino.wd_to_slot.iter().position(|&s| s == a_proj_id).unwrap() as i32;
        ino.collect_event(
            a_proj_wd,
            libc::IN_UNMOUNT,
            b"",
            &mut pbuf,
            &mut cached,
            &mut batch,
            &mut new_dirs,
            &mut new_ign,
            &mut dirty_parents,
        );
        assert!(!st.blind.load(Ordering::Acquire));
        assert_eq!(ino.watched, 1); // `drive_a` root watch stays live!
        assert_eq!(
            lw.dirty_subtrees_snapshot(),
            vec![a_proj_path.to_string_lossy().into_owned()]
        );
        assert!(lw.unmounted_roots_snapshot().is_empty());

        // An unmapped `wd` MUST fall back to global `blind`.
        ino.collect_event(
            9999,
            libc::IN_UNMOUNT,
            b"",
            &mut pbuf,
            &mut cached,
            &mut batch,
            &mut new_dirs,
            &mut new_ign,
            &mut dirty_parents,
        );
        assert!(st.blind.load(Ordering::Acquire));
        assert!(st.needs_reconcile.load(Ordering::Acquire));

        let _ = fs::remove_dir_all(&dir);
    }

    fn exchange(a: &Path, b: &Path) {
        let [ca, cb] = [a, b].map(|p| CString::new(p.as_os_str().as_bytes()).unwrap());
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                ca.as_ptr(),
                libc::AT_FDCWD,
                cb.as_ptr(),
                libc::RENAME_EXCHANGE,
            )
        };
        assert_eq!(rc, 0, "{}", io::Error::last_os_error());
    }

    /// Path and size of everything the index lists below `root`.
    fn indexed_rows(live: &LiveIndex, root: &Path) -> std::collections::BTreeSet<(String, u64)> {
        let opts = crate::search::SearchOptions {
            limit: 1_000,
            include_hidden: true,
            ..Default::default()
        };
        let q = crate::query::ParsedQuery::parse("");
        let prefix = format!("{}/", root.display());
        crate::search::execute_live_search(live, &q, &opts)
            .hits
            .into_iter()
            .filter(|h| h.path.starts_with(&prefix))
            .map(|h| (h.path[prefix.len()..].to_string(), h.size))
            .collect()
    }

    fn rows(want: &[(&str, u64)]) -> std::collections::BTreeSet<(String, u64)> {
        want.iter().map(|&(p, n)| (p.to_string(), n)).collect()
    }

    #[test]
    fn exchanging_two_files_or_two_folders_keeps_both() {
        let dir = scratch("exchange");
        let root = fs::canonicalize(dir.join("root")).unwrap();
        fs::create_dir_all(root.join("da/sub")).unwrap();
        fs::create_dir_all(root.join("db")).unwrap();
        for (f, body) in [
            ("fa", "1"),
            ("fb", "22"),
            ("da/sub/in_a", "1"),
            ("db/in_b", "22"),
        ] {
            fs::write(root.join(f), body).unwrap();
        }
        let live = Arc::new(LiveIndex::new(index(&dir)));
        let w = start_armed(&dir, &live, 100, true);
        let swap_all = || {
            exchange(&root.join("fa"), &root.join("fb"));
            exchange(&root.join("da"), &root.join("db"));
            assert!(w.sync());
        };
        let swapped: &[(&str, u64)] = &[
            ("fa", 2),
            ("fb", 1),
            ("da", 0),
            ("da/in_b", 2),
            ("db", 0),
            ("db/sub", 0),
            ("db/sub/in_a", 1),
        ];
        swap_all();
        assert_eq!(indexed_rows(&live, &root), rows(swapped));
        // Both folders are watched under their new names.
        fs::write(root.join("db/sub/late"), "333").unwrap();
        assert!(w.sync());
        let mut want = rows(swapped);
        want.insert(("db/sub/late".into(), 3));
        assert_eq!(indexed_rows(&live, &root), want);
        fs::remove_file(root.join("db/sub/late")).unwrap();

        // Swapped back while a rescan is running: replaying its journal keeps both as well.
        live.begin_rebuild();
        let scanned = index(&dir);
        swap_all();
        live.finish_rebuild(scanned);
        let back: &[(&str, u64)] = &[
            ("fa", 1),
            ("fb", 2),
            ("da", 0),
            ("da/sub", 0),
            ("da/sub/in_a", 1),
            ("db", 0),
            ("db/in_b", 2),
        ];
        assert_eq!(indexed_rows(&live, &root), rows(back));

        // The raw order `fanotify` hands over, and a file trading places with a folder.
        let [fa, da] = ["fa", "da"].map(|n| root.join(n));
        exchange(&fa, &da);
        let ev = |p: &PathBuf, up| (p.clone(), up, None);
        let mut batch = vec![ev(&fa, false), ev(&da, true), ev(&da, false), ev(&fa, true)];
        let mut dirs = Vec::new();
        revive_surviving_deletes(&mut batch, |d| dirs.push(d.to_path_buf()));
        assert_eq!(batch[2..], [ev(&da, false), ev(&da, true), ev(&fa, true)]);
        assert!(dirs.is_empty(), "`da` is a file now");
        let mut batch = vec![ev(&fa, false), ev(&root.join("nope"), false)];
        revive_surviving_deletes(&mut batch, |d| dirs.push(d.to_path_buf()));
        assert_eq!((batch.len(), dirs), (3, vec![fa]));
        let _ = fs::remove_dir_all(&dir);
    }

    /// A pipe counts what is queued the way the event queues do.
    #[test]
    fn a_question_waits_for_what_was_queued_before_it_and_no_more() {
        use std::io::Write as _;
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let [_read_end, mut write_end] = fds.map(|fd| unsafe { fs::File::from_raw_fd(fd) });
        write_end.write_all(&[0; 100]).unwrap();

        let mut mark = QueueMark::default();
        assert_eq!(mark.take_applied(None), None);
        assert_eq!(mark.take_applied(Some(3)), Some(3), "the queue was emptied");

        mark.place(4, fds[0]);
        // Neither what comes later nor whoever asks later moves it.
        write_end.write_all(&[0; 50]).unwrap();
        mark.place(5, fds[0]);
        mark.pass(60);
        assert!(!mark.is_reached());
        assert_eq!(mark.take_applied(None), None);
        mark.pass(60);
        assert!(mark.is_reached());
        assert_eq!(mark.take_applied(None), Some(4));
        assert_eq!(mark.take_applied(None), None, "answered once");

        mark.place(5, fds[0]);
        assert_eq!(mark.take_applied(Some(5)), Some(5));
        assert!(!mark.is_reached());
        // What cannot be counted needs an empty queue.
        mark.place(6, -1);
        mark.pass(1 << 40);
        assert_eq!(mark.take_applied(None), None);
        assert_eq!(mark.take_applied(Some(6)), Some(6));
    }

    #[test]
    fn a_question_is_answered_while_others_never_stop_writing() {
        let dir = scratch("busy_sync");
        let root = fs::canonicalize(dir.join("root")).unwrap();
        for i in 0..4 {
            fs::create_dir_all(root.join(format!("busy{i}"))).unwrap();
        }
        fs::create_dir_all(root.join("mine")).unwrap();
        let live = Arc::new(LiveIndex::new(index(&dir)));
        let w = start_armed(&dir, &live, 100, true);
        let stop = AtomicBool::new(false);
        thread::scope(|s| {
            for i in 0..4 {
                let (busy, stop) = (root.join(format!("busy{i}")), &stop);
                s.spawn(move || {
                    for n in 0.. {
                        if stop.load(Ordering::Relaxed) {
                            break;
                        }
                        let f = busy.join(format!("f{}", n % 3_000));
                        let _ = fs::write(&f, "x");
                        let _ = fs::remove_file(&f);
                    }
                });
            }
            let missed: Vec<String> = (0..10)
                .filter_map(|n| {
                    let name = format!("asked_for_{n}.txt");
                    // In a folder that did not exist either.
                    let sub = root.join(format!("mine/new{n}/deep"));
                    fs::create_dir_all(&sub).unwrap();
                    fs::write(sub.join(&name), "x").unwrap();
                    let answered = w.sync();
                    (!answered || !finds(&live, &name)).then_some(name)
                })
                .collect();
            stop.store(true, Ordering::Relaxed);
            // Too much at once for the kernel's own queue is the one thing that ends it.
            assert!(missed.is_empty() || w.needs_reconcile(), "{missed:?}");
        });
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn closing_and_reopening_a_folder_with_a_cache_inside_keeps_it_live() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = scratch("reopen");
        let root = fs::canonicalize(dir.join("root")).unwrap();
        let proj = root.join("proj");
        fs::create_dir_all(proj.join("src/deep")).unwrap();
        fs::create_dir_all(proj.join("node_modules/pkg")).unwrap();
        for f in ["src/old.rs", "src/gone.rs", "node_modules/pkg/i.js"] {
            fs::write(proj.join(f), "x").unwrap();
        }
        let live = Arc::new(LiveIndex::new(index(&dir)));
        let w = start_armed(&dir, &live, 100, true);
        let held = w.watched_dirs_count();
        // Descriptors opened beforehand still reach inside while the folder is closed.
        let src = open_dir_nofollow(&proj.join("src"), libc::O_RDONLY)
            .map(FdGuard)
            .unwrap();
        let chmod = |mode| fs::set_permissions(&proj, fs::Permissions::from_mode(mode)).unwrap();
        chmod(0o000);
        assert!(w.sync());
        assert!(w.watched_dirs_count() < held);
        unsafe {
            let fd = libc::openat(
                src.0,
                c"while_shut.rs".as_ptr(),
                libc::O_CREAT | libc::O_WRONLY,
                0o644,
            );
            assert!(fd >= 0);
            libc::close(fd);
            assert_eq!(libc::unlinkat(src.0, c"gone.rs".as_ptr(), 0), 0);
        }
        chmod(0o755);
        assert!(w.sync());
        assert_eq!(w.watched_dirs_count(), held, "node_modules stays unwatched");
        assert!(!w.needs_reconcile());
        for f in ["src/live.rs", "src/deep/live2.rs"] {
            fs::write(proj.join(f), "x").unwrap();
        }
        assert!(w.sync());
        for (f, want) in [
            ("old.rs", true),
            ("i.js", true),
            ("while_shut.rs", true),
            ("live.rs", true),
            ("live2.rs", true),
            ("gone.rs", false),
        ] {
            assert_eq!(finds(&live, f), want, "{f}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_a_mere_write_counts_as_an_edit() {
        for (mask, edited) in [
            (libc::IN_MODIFY, true),
            (libc::IN_MODIFY | libc::IN_CLOSE_WRITE, false),
            (libc::IN_MODIFY | libc::IN_CREATE, false),
            (libc::IN_MODIFY | libc::IN_DELETE, false),
            (libc::IN_MODIFY | libc::IN_ISDIR, false),
            (libc::IN_ATTRIB, false),
        ] {
            assert_eq!(
                classify_watch_mask(mask as u64).edited_only,
                edited,
                "{mask:#x}"
            );
        }
    }

    #[test]
    fn opening_without_openat2_refuses_a_symlink_in_any_component() {
        let dir = fs::canonicalize(scratch("openwalk")).unwrap();
        fs::create_dir_all(dir.join("root/real/leaf")).unwrap();
        fs::write(dir.join("root/real/f"), "x").unwrap();
        std::os::unix::fs::symlink("real", dir.join("root/link")).unwrap();
        type Open = fn(*const libc::c_char, libc::c_int) -> i32;
        for open in [open_walk_no_symlinks as Open, open_no_symlinks] {
            let id = |rel: &str, flags: libc::c_int| {
                let fd =
                    with_cstr_path(&dir.join(rel), |c| open(c, flags | libc::O_NOFOLLOW)).unwrap();
                if fd < 0 {
                    return Err(io::Error::last_os_error().raw_os_error().unwrap());
                }
                let m = unsafe { fs::File::from_raw_fd(fd) }.metadata().unwrap();
                Ok((m.ino(), m.file_type().is_symlink()))
            };
            let ino = |rel: &str| fs::symlink_metadata(dir.join(rel)).unwrap().ino();
            let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY;
            assert_eq!(
                id("root/real/leaf", dir_flags),
                Ok((ino("root/real/leaf"), false))
            );
            assert_eq!(
                id("root/./real//f", libc::O_PATH),
                Ok((ino("root/real/f"), false))
            );
            // The link itself can be looked at, but nothing is ever reached through it.
            assert_eq!(id("root/link", libc::O_PATH), Ok((ino("root/link"), true)));
            assert!(id("root/link", dir_flags).is_err());
            assert!(id("root/link/f", libc::O_PATH).is_err());
            assert!(id("root/link/leaf", dir_flags).is_err());
            assert_eq!(id("root/real/nope", libc::O_PATH), Err(libc::ENOENT));
            assert_eq!(id("root/nope/f", libc::O_PATH), Err(libc::ENOENT));
            assert!(with_cstr_path(Path::new("/"), |c| open(c, dir_flags)).unwrap() >= 0);
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
