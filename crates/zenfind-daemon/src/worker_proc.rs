//! Out-of-process `--build-worker` supervision, low-priority alias warmup, load-aware thread
//! sizing, and Linux cgroup v2 crawl-slab reclaim for `zenfindd`.

#[cfg(target_os = "linux")]
use std::fs::{self, OpenOptions};
use std::io;
#[cfg(target_os = "linux")]
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::process::Child;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use zenfind_core::format::RootMeta;
use zenfind_core::index::{MmapIndex, read_preserved_manifest};

const WORKER_STALL_LIMIT: Duration = Duration::from_secs(15 * 60);
/// CPU use up to one tick (10 ms) per this many seconds is not progress: the worker's own log
/// thread uses about one per 150 s even while the crawl is stuck on a dead mount.
const IDLE_SECS_PER_CPU_TICK: u64 = 10;

pub(crate) struct WorkerBuildResult {
    pub(crate) mmap: MmapIndex,
    pub(crate) manifest_preserved: Option<Vec<PathBuf>>,
    pub(crate) failed_roots: Vec<PathBuf>,
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_loadavg_1m(raw: &str) -> Option<f64> {
    raw.split_ascii_whitespace()
        .next()?
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0)
}

#[cfg(target_os = "linux")]
pub(crate) fn read_linux_loadavg_1m() -> Option<f64> {
    fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| parse_loadavg_1m(&s))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn read_linux_loadavg_1m() -> Option<f64> {
    None
}

pub(crate) fn compute_background_build_threads(
    low_ram: bool,
    num_cpus: usize,
    loadavg_1m: Option<f64>,
    zero_queries: bool,
    force_single: bool,
) -> usize {
    let cpus = num_cpus.max(1);
    if force_single {
        return 1;
    }
    if loadavg_1m.is_some_and(|l| l >= (cpus as f64) * 0.25) {
        return if zero_queries { 1 } else { 2 }.min(cpus);
    }
    (if low_ram { 4 } else { 6 }).min(cpus)
}

/// Warm lookup tables off-thread ONLY for legacy indexes lacking embedded `ZFNCFLD2` tables,
/// running on a local 2-thread `SCHED_IDLE`/`nice(19)` Rayon pool instead of the normal-priority
/// global query pool. Skipped completely when embedded `ZFNCFLD2` tables exist or on low-RAM hosts.
pub(crate) fn spawn_alias_warmup(base: Arc<MmapIndex>) {
    if zenfind_core::is_low_ram_host() || base.has_embedded_name_tables() {
        return;
    }
    crate::spawn_named("zf-warm-alias", 512, move || {
        crate::lower_background_priority();
        match zenfind_core::ThreadPoolBuilder::new()
            .num_threads(2)
            .stack_size(512 * 1024)
            .thread_name(|i| format!("zf-warm-{i}"))
            .start_handler(|_| crate::lower_background_priority())
            .build()
        {
            Ok(pool) => pool.install(|| base.warm_case_fold_aliases()),
            Err(_) => base.warm_case_fold_aliases(),
        }
    });
}

/// `(bytes read from disk, CPU time in ticks)` of the build worker so far, `None` where that is not
/// looked up.
#[cfg(target_os = "linux")]
fn worker_progress(child: &Child) -> Option<(u64, u64)> {
    let read = |what: &str| fs::read_to_string(format!("/proc/{}/{what}", child.id())).ok();
    let bytes = read("io").and_then(|s| zenfind_core::parse_proc_field_kib(&s, "read_bytes:"));
    let ticks = read("stat").and_then(|s| parse_stat_cpu_ticks(&s));
    Some((bytes.unwrap_or(0), ticks.unwrap_or(0)))
}

#[cfg(windows)]
use zenfind_core::win::child_progress as worker_progress;

#[cfg(not(any(target_os = "linux", windows)))]
fn worker_progress(_child: &Child) -> Option<(u64, u64)> {
    None
}

/// CPU ticks (`utime + stime`) used so far by the process a `/proc/<pid>/stat` line describes.
#[cfg(target_os = "linux")]
fn parse_stat_cpu_ticks(stat: &str) -> Option<u64> {
    // The process name may itself contain spaces and parentheses, so count from its last `)`.
    let mut fields = stat[stat.rfind(')')? + 1..].split_ascii_whitespace();
    let utime: u64 = fields.nth(11)?.parse().ok()?;
    let stime: u64 = fields.next()?.parse().ok()?;
    Some(utime + stime)
}

/// Run the build worker, killing it promptly on `SIGNAL_SHUTDOWN` / daemon shutdown or once it goes
/// `ZENFIND_WORKER_TIMEOUT_SECS` (default 15 min) without finishing, reading from disk, or doing
/// real CPU work.
fn run_worker_bounded(
    cmd: &mut Command,
    shutdown: Option<&std::sync::atomic::AtomicBool>,
) -> io::Result<ExitStatus> {
    let limit = std::env::var("ZENFIND_WORKER_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&s| s > 0)
        .map_or(WORKER_STALL_LIMIT, Duration::from_secs);
    let mut child = cmd.spawn()?;
    let started = Instant::now();
    let (mut last_progress, mut last_sample, mut last_read, mut last_cpu) =
        (started, None::<Instant>, 0u64, 0u64);
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if crate::SIGNAL_SHUTDOWN.load(Ordering::Relaxed)
            || shutdown.is_some_and(|s| s.load(Ordering::Acquire))
        {
            let _ = child.kill();
            crate::spawn_named("zf-reap", 128, move || {
                let _ = child.wait();
            });
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "build worker interrupted by daemon shutdown",
            ));
        }
        if last_sample.is_none_or(|t| t.elapsed() >= Duration::from_secs(5)) {
            last_sample = Some(Instant::now());
            if let Some((read, cpu)) = worker_progress(&child) {
                let idle_ticks = last_progress.elapsed().as_secs() / IDLE_SECS_PER_CPU_TICK;
                if read > last_read || cpu.saturating_sub(last_cpu) > idle_ticks {
                    last_progress = Instant::now();
                    (last_read, last_cpu) = (read.max(last_read), cpu.max(last_cpu));
                }
            }
        }
        if last_progress.elapsed() >= limit {
            break;
        }
        thread::sleep(
            (started.elapsed() / 20).clamp(Duration::from_millis(2), Duration::from_millis(250)),
        );
    }
    let _ = child.kill();
    // Even SIGKILL waits for a blocked disk call to return, so reap off-thread.
    crate::spawn_named("zf-reap", 128, move || {
        let _ = child.wait();
    });
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!(
            "build worker made no progress for {}s and was killed",
            limit.as_secs()
        ),
    ))
}

#[cfg(target_os = "linux")]
static SLAB_RECLAIM_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "linux")]
const CGROUP_SLAB_TRIGGER_BYTES: u64 = 6 * 1024 * 1024 * 1024;
#[cfg(target_os = "linux")]
const CGROUP_SLAB_KEEP_BYTES: u64 = 4 * 1024 * 1024 * 1024;
#[cfg(target_os = "linux")]
const CGROUP_SLAB_MAX_RECLAIM_BYTES: u64 = 24 * 1024 * 1024 * 1024;

/// Parse the relative cgroup v2 path from `/proc/self/cgroup` (`0::/<rel>`), accepting only
/// dedicated `zenfindd*` service/scope cgroups so terminal-launched `zf start` never reclaims
/// unrelated processes in a shared shell/session cgroup.
#[cfg(target_os = "linux")]
fn parse_cgroup_v2_rel(proc_cgroup: &str) -> Option<&str> {
    for line in proc_cgroup.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            let rel = rest.trim().trim_start_matches('/');
            if !rel.is_empty()
                && !rel.split('/').any(|seg| seg == "..")
                && rel
                    .rsplit('/')
                    .next()
                    .is_some_and(|leaf| leaf.starts_with("zenfindd"))
            {
                return Some(rel);
            }
        }
    }
    None
}

/// Extract `(slab_reclaimable, file)` byte counts from cgroup v2 `memory.stat`.
#[cfg(target_os = "linux")]
fn parse_cgroup_memory_stat(raw: &str) -> (u64, u64) {
    let mut slab = 0u64;
    let mut file = 0u64;
    for line in raw.lines() {
        let mut it = line.split_ascii_whitespace();
        let Some(k) = it.next() else {
            continue;
        };
        let Some(v) = it.next().and_then(|s| s.parse::<u64>().ok()) else {
            continue;
        };
        if k == "slab_reclaimable" {
            slab = v;
        } else if k == "file" {
            file = v;
        }
    }
    (slab, file)
}

/// Compute a gentle bounded cgroup reclaim byte target when reclaimable crawl slab exceeds 6 GiB.
#[cfg(target_os = "linux")]
fn compute_cgroup_reclaim_bytes(slab_reclaimable: u64, file_bytes: u64) -> Option<u64> {
    if slab_reclaimable <= CGROUP_SLAB_TRIGGER_BYTES {
        return None;
    }
    let excess = slab_reclaimable.saturating_sub(CGROUP_SLAB_KEEP_BYTES);
    let reclaimable = slab_reclaimable.saturating_add(file_bytes);
    let target = excess.min(CGROUP_SLAB_MAX_RECLAIM_BYTES).min(reclaimable);
    (target > 0).then_some(target)
}

/// Spawn a lightweight detached helper after `--build-worker` exits to gently reclaim excess
/// crawl dentry/inode slab from our cgroup v2 without blocking daemon IPC or watcher rearm.
#[cfg(target_os = "linux")]
fn spawn_cgroup_slab_reclaim() {
    if SLAB_RECLAIM_IN_FLIGHT.swap(true, Ordering::AcqRel) {
        return;
    }
    let spawned = crate::spawn_named("zenfind-reclaim", 128, || {
        struct ResetFlag;
        impl Drop for ResetFlag {
            fn drop(&mut self) {
                SLAB_RECLAIM_IN_FLIGHT.store(false, Ordering::Release);
            }
        }
        let _reset = ResetFlag;
        let Ok(cg_raw) = fs::read_to_string("/proc/self/cgroup") else {
            return;
        };
        let Some(rel) = parse_cgroup_v2_rel(&cg_raw) else {
            return;
        };
        let cg_dir = Path::new("/sys/fs/cgroup").join(rel);
        let Ok(stat_raw) = fs::read_to_string(cg_dir.join("memory.stat")) else {
            return;
        };
        let (slab_reclaimable, file_bytes) = parse_cgroup_memory_stat(&stat_raw);
        let Some(reclaim_bytes) = compute_cgroup_reclaim_bytes(slab_reclaimable, file_bytes) else {
            return;
        };
        if let Ok(mut f) = OpenOptions::new()
            .write(true)
            .open(cg_dir.join("memory.reclaim"))
        {
            // Pass `swappiness=0` (Linux 6.9+) so kernel reclaim targets slab/page-cache only and
            // never pushes `zenfindd`'s anonymous watch tables or overlay into zram swap.
            let no_swap = format!("{reclaim_bytes} swappiness=0\n");
            if f.write_all(no_swap.as_bytes()).is_err() {
                let fallback = format!("{reclaim_bytes}\n");
                let _ = f.write_all(fallback.as_bytes());
            }
        }
    });
    if !spawned {
        SLAB_RECLAIM_IN_FLIGHT.store(false, Ordering::Release);
    }
}

#[cfg(not(target_os = "linux"))]
fn spawn_cgroup_slab_reclaim() {}

/// Determine whether a rebuild actually crawled at least one online root from disk.
pub(crate) fn detect_crawled_any(
    in_memory_compact: bool,
    prev_roots: &[RootMeta],
    new_roots: &[RootMeta],
    preserved: &[PathBuf],
    build_start_unix_sec: i64,
) -> bool {
    if !in_memory_compact {
        return true;
    }
    new_roots.iter().any(|nr| {
        if preserved.iter().any(|p| p == Path::new(&nr.path)) {
            return false;
        }
        match prev_roots.iter().find(|pr| pr.path == nr.path) {
            Some(pr) => nr.scanned_unix_sec > pr.scanned_unix_sec,
            None => nr.scanned_unix_sec >= build_start_unix_sec,
        }
    })
}

/// Run the index scan + build in a short-lived child process (`zenfindd --build-worker`) so the OS
/// reclaims 100% of peak build RAM & allocator arenas on exit.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_index_out_of_process(
    roots: &[PathBuf],
    excludes: &[PathBuf],
    scan_only: Option<&[PathBuf]>,
    index_path: &Path,
    background: bool,
    zero_queries: bool,
    threads_override: Option<usize>,
    delta_file: Option<&Path>,
    preserved_out: Option<&Path>,
    shutdown: Option<&std::sync::atomic::AtomicBool>,
) -> io::Result<WorkerBuildResult> {
    // This very program, even if its file has been replaced since.
    #[cfg(target_os = "linux")]
    let exe_path = if std::fs::symlink_metadata("/proc/self/exe").is_ok() {
        PathBuf::from("/proc/self/exe")
    } else {
        std::env::current_exe()?
    };
    #[cfg(not(target_os = "linux"))]
    let exe_path = std::env::current_exe()?;
    let mut cmd = Command::new(exe_path);
    cmd.arg("--build-worker")
        .arg("--index")
        .arg(index_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        let daemon_pid = std::process::id() as libc::pid_t;
        cmd.arg0("zenfindd");
        unsafe {
            cmd.pre_exec(move || {
                let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
                if libc::getppid() != daemon_pid {
                    libc::_exit(1);
                }
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x4000;
        let slower = if background {
            BELOW_NORMAL_PRIORITY_CLASS
        } else {
            0
        };
        cmd.creation_flags(CREATE_NO_WINDOW | slower);
    }
    if background {
        cmd.arg("--background");
    }
    if zero_queries {
        cmd.arg("--zero-queries");
    }
    if let Some(t) = threads_override {
        cmd.arg("--threads").arg(t.to_string());
    }
    if let Some(df) = delta_file {
        cmd.arg("--delta-file").arg(df);
    }
    if let Some(po) = preserved_out {
        cmd.arg("--preserved-out").arg(po);
    }
    for ex in excludes {
        cmd.arg("--exclude").arg(ex);
    }
    for r in roots {
        cmd.arg("--root").arg(r);
    }
    if let Some(only) = scan_only {
        if only.is_empty() {
            cmd.arg("--in-memory-compact");
        } else {
            for sr in only {
                cmd.arg("--scan-root").arg(sr);
            }
        }
    }
    let status = run_worker_bounded(&mut cmd, shutdown)?;
    spawn_cgroup_slab_reclaim();
    if !status.success() {
        return Err(io::Error::other(format!(
            "build worker exited with status {status}"
        )));
    }
    let (manifest_preserved, failed_roots) = match preserved_out.and_then(read_preserved_manifest) {
        Some((preserved, failed)) => (Some(preserved), failed),
        None => (None, Vec::new()),
    };
    let mmap = MmapIndex::open(index_path)?;
    Ok(WorkerBuildResult {
        mmap,
        manifest_preserved,
        failed_roots,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_root(path: &str, scanned_unix_sec: i64) -> RootMeta {
        RootMeta {
            path: path.into(),
            fstype: "btrfs".into(),
            dev_id: 1,
            entry_id: 0,
            btrfs_subvol_id: 0,
            btrfs_transid: 0,
            scan_backend: "walk".into(),
            skipped_paths: Vec::new(),
            scanned_unix_sec,
        }
    }

    #[test]
    fn detect_crawled_any_handles_fallback_crawl_older_than_built_sec() {
        let prev = vec![mk_root("/", 1_000), mk_root("/home", 1_000)];
        assert!(!detect_crawled_any(true, &prev, &prev, &[], 2_000));

        let after_fallback = vec![mk_root("/", 1_000), mk_root("/home", 2_000)];
        assert!(detect_crawled_any(true, &prev, &after_fallback, &[], 2_000));

        let preserved = vec![PathBuf::from("/home")];
        assert!(!detect_crawled_any(
            true,
            &prev,
            &after_fallback,
            &preserved,
            2_000
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cgroup_v2_slab_reclaim_parsing_and_bounds() {
        assert_eq!(
            parse_cgroup_v2_rel("0::/user.slice/user-1000.slice/zenfindd.service\n"),
            Some("user.slice/user-1000.slice/zenfindd.service")
        );
        assert_eq!(
            parse_cgroup_v2_rel(
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/zenfindd-user.service\n"
            ),
            Some("user.slice/user-1000.slice/user@1000.service/app.slice/zenfindd-user.service")
        );
        assert_eq!(
            parse_cgroup_v2_rel(
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/vte-spawn-123.scope\n"
            ),
            None
        );
        assert_eq!(parse_cgroup_v2_rel("0::/\n"), None);
        assert_eq!(parse_cgroup_v2_rel("0::/../zenfindd.service\n"), None);

        let stat = "anon 100\nfile 2147483648\nslab_reclaimable 10737418240\n";
        let (slab, file) = parse_cgroup_memory_stat(stat);
        assert_eq!(slab, 10 * 1024 * 1024 * 1024);
        assert_eq!(file, 2 * 1024 * 1024 * 1024);
        assert_eq!(
            compute_cgroup_reclaim_bytes(slab, file),
            Some(6 * 1024 * 1024 * 1024)
        );
        assert_eq!(
            compute_cgroup_reclaim_bytes(5 * 1024 * 1024 * 1024, file),
            None
        );
        assert_eq!(
            compute_cgroup_reclaim_bytes(40 * 1024 * 1024 * 1024, file),
            Some(24 * 1024 * 1024 * 1024)
        );
    }

    #[test]
    fn load_aware_background_threads_scale_cleanly() {
        assert_eq!(
            parse_loadavg_1m("14.25 8.10 4.02 9/812 12345\n"),
            Some(14.25)
        );
        assert_eq!(parse_loadavg_1m(""), None);
        assert_eq!(
            compute_background_build_threads(false, 16, Some(2.0), true, false),
            6
        );
        assert_eq!(
            compute_background_build_threads(true, 16, Some(2.0), false, false),
            4
        );
        assert_eq!(
            compute_background_build_threads(false, 16, Some(8.0), true, false),
            1
        );
        assert_eq!(
            compute_background_build_threads(false, 16, Some(12.5), false, false),
            2
        );
        assert_eq!(
            compute_background_build_threads(false, 16, Some(0.5), false, true),
            1
        );
    }
}
