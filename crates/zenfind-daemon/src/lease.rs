//! Graceful 30s restart lease (`ZFRST001`), excludes fingerprint sidecar, stale temp-file sweep,
//! Btrfs generation upkeep memoization, and two-stage crawl planning for `zenfindd`.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zenfind_core::format::RootMeta;
use zenfind_core::index::{DeltaSnapshot, LiveIndex, MmapIndex};
use zenfind_core::paths::{str_is_under_dir, write_private_file};
use zenfind_core::scanner::stat_dev;
use zenfind_core::watcher::LiveWatcher;

/// Minimum cooldown between disk-crawl reconciles (`30 min`).
const RESCAN_MIN_GAP: Duration = Duration::from_secs(1_800);
/// Minimum cooldown between clean zero-crawl `--in-memory-compact` folds (`3 min`).
pub(crate) const COMPACT_MIN_GAP: Duration = Duration::from_secs(180);
pub(crate) const RESCAN_URGENT_GAP: Duration = Duration::from_secs(600);
/// Pause after a catch-up with nothing to crawl, so a flag that keeps being raised cannot spin.
pub(crate) const NOOP_RECONCILE_GAP: Duration = Duration::from_secs(60);
pub(crate) const PARTIAL_PERIODIC_RESCAN: Duration = Duration::from_secs(6 * 3_600);
pub(crate) const MAX_REUSED_ROOT_AGE_SEC: i64 = 24 * 3_600;
pub(crate) const COMPACT_DIRTY: usize = 24_000;
pub(crate) const COMPACT_DIRTY_MAX: usize = 48_000;
pub(crate) const COMPACT_DIRTY_URGENT: usize = 250_000;
const ZERO_QUERY_STORM_RESCAN_GAP: Duration = Duration::from_secs(6 * 3_600);

const RESTART_LEASE_MAGIC: [u8; 8] = *b"ZFRST001";
const RESTART_FLAG_HAS_DELTA: u32 = 1 << 0;
const RESTART_LEASE_MAX_MS: u64 = 30_000;

/// Lets a test get by with a few hundred files instead of tens of thousands.
fn test_compact_dirty() -> Option<usize> {
    static DIRTY: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
    *DIRTY.get_or_init(|| {
        let raw = std::env::var("ZENFIND_TEST_COMPACT_DIRTY").ok()?;
        raw.parse().ok().filter(|&n| n > 0)
    })
}

/// Live changes to hold in memory before folding them into the index file.
pub(crate) fn compact_threshold(entry_count: usize) -> usize {
    test_compact_dirty()
        .unwrap_or_else(|| (entry_count / 800).clamp(COMPACT_DIRTY, COMPACT_DIRTY_MAX))
}

/// Live changes that do not wait for the usual pause between two disk crawls.
pub(crate) fn compact_urgent(threshold: usize) -> usize {
    let twice = threshold.saturating_mul(2);
    match test_compact_dirty() {
        Some(_) => twice,
        None => COMPACT_DIRTY_URGENT.max(twice),
    }
}

pub(crate) fn rescan_min_gap() -> Duration {
    static GAP: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
    *GAP.get_or_init(|| {
        std::env::var("ZENFIND_TEST_RESCAN_GAP_MS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .map_or(RESCAN_MIN_GAP, Duration::from_millis)
    })
}

pub(crate) fn compact_min_gap() -> Duration {
    static GAP: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
    *GAP.get_or_init(|| {
        std::env::var("ZENFIND_TEST_COMPACT_GAP_MS")
            .ok()
            .or_else(|| std::env::var("ZENFIND_TEST_RESCAN_GAP_MS").ok())
            .and_then(|s| s.parse::<u64>().ok())
            .map_or(COMPACT_MIN_GAP, Duration::from_millis)
    })
}

/// Decide whether live-delta compaction is due:
/// - Clean zero-crawl `--in-memory-compact` (`!has_lossy && !is_blind_now && w_armed`) uses the
///   3-minute `COMPACT_MIN_GAP` (`compact_gap`) against `since_last_rebuild`.
/// - Lossy / blind / unarmed states require a disk crawl and therefore stay gated on the
///   30-minute `RESCAN_MIN_GAP` (`rescan_gap`, or `RESCAN_URGENT_GAP` at `urgent_threshold`)
///   against `since_last_crawl`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn is_compact_due(
    retry_backoff_ok: bool,
    dirty: usize,
    compact_threshold: usize,
    urgent_threshold: usize,
    has_lossy: bool,
    is_blind_now: bool,
    w_armed: bool,
    since_last_rebuild: Option<Duration>,
    since_last_crawl: Option<Duration>,
    compact_gap: Duration,
    rescan_gap: Duration,
    idle_age_compact: bool,
) -> bool {
    if !retry_backoff_ok {
        return false;
    }
    let clean_in_memory_eligible = !has_lossy && !is_blind_now && w_armed;
    let threshold_due = if dirty < compact_threshold {
        false
    } else if clean_in_memory_eligible {
        since_last_rebuild.is_none_or(|d| d >= compact_gap)
    } else {
        since_last_crawl.is_none_or(|d| d >= rescan_gap)
            || (dirty >= urgent_threshold
                && since_last_crawl.is_none_or(|d| d >= RESCAN_URGENT_GAP))
    };
    let idle_due = idle_age_compact
        && (clean_in_memory_eligible || since_last_crawl.is_none_or(|d| d >= rescan_gap));
    threshold_due || idle_due
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ZeroQueryUpkeep {
    pub(crate) periodic_candidate: bool,
    pub(crate) compact_due: bool,
    pub(crate) reconcile_due: bool,
    pub(crate) enter_storm_hibernation: bool,
    pub(crate) force_single_thread: bool,
}

#[inline]
pub(crate) fn effective_reconcile_due(upkeep: ZeroQueryUpkeep, reconcile_ready: bool) -> bool {
    reconcile_ready && (upkeep.reconcile_due || upkeep.periodic_candidate)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decide_zero_query_upkeep(
    base_entry_count: usize,
    queries_since_rebuild: u64,
    mount_returned: bool,
    cur_dirty: usize,
    storm_already_hibernating: bool,
    has_unmounted: bool,
    pending_followup: bool,
    is_blind_now: bool,
    periodic_candidate: bool,
    compact_due: bool,
    reconcile_due: bool,
    elapsed_since_last_rebuild: Duration,
) -> ZeroQueryUpkeep {
    if base_entry_count == 0 || queries_since_rebuild > 0 || mount_returned {
        return ZeroQueryUpkeep {
            periodic_candidate,
            compact_due,
            reconcile_due,
            enter_storm_hibernation: false,
            force_single_thread: false,
        };
    }
    let enter_storm = !storm_already_hibernating && cur_dirty >= COMPACT_DIRTY_URGENT;
    let in_storm = storm_already_hibernating || enter_storm;
    if in_storm && !has_unmounted && !pending_followup && !is_blind_now {
        let allow_six_hour = elapsed_since_last_rebuild >= ZERO_QUERY_STORM_RESCAN_GAP;
        return ZeroQueryUpkeep {
            periodic_candidate: false,
            compact_due: false,
            reconcile_due: allow_six_hour,
            enter_storm_hibernation: enter_storm,
            force_single_thread: allow_six_hour,
        };
    }
    ZeroQueryUpkeep {
        periodic_candidate: false,
        compact_due: false,
        reconcile_due,
        enter_storm_hibernation: enter_storm,
        force_single_thread: false,
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RestartLeaseMeta {
    magic: [u8; 8],
    boot_id: [u8; 16],
    shutdown_unix_ms: u64,
    index_checksum: u64,
    roots_dev_digest: u64,
    root_count: u32,
    flags: u32,
    checksum: u64,
}
const _: () = assert!(std::mem::size_of::<RestartLeaseMeta>() == 64);

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(target_os = "linux")]
pub(crate) fn current_boot_id() -> Option<[u8; 16]> {
    let raw = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let mut hex = [0u8; 32];
    let mut len = 0usize;
    for b in raw.bytes() {
        if b.is_ascii_hexdigit() {
            if len >= 32 {
                return None;
            }
            hex[len] = b;
            len += 1;
        }
    }
    if len != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        let s = std::str::from_utf8(&hex[i * 2..i * 2 + 2]).ok()?;
        *slot = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn current_boot_id() -> Option<[u8; 16]> {
    None
}

fn restart_lease_paths(index_path: &Path) -> (PathBuf, PathBuf) {
    let mut meta = index_path.as_os_str().to_os_string();
    meta.push(".restart.meta");
    let mut delta = index_path.as_os_str().to_os_string();
    delta.push(".restart.delta");
    (PathBuf::from(meta), PathBuf::from(delta))
}

pub(crate) fn remove_restart_lease_files(index_path: &Path) {
    let (meta, delta) = restart_lease_paths(index_path);
    let _ = fs::remove_file(meta);
    let _ = fs::remove_file(delta);
}

fn hash_live_root_mounts(roots: &[RootMeta]) -> u64 {
    let mut buf = Vec::with_capacity(roots.len() * 56);
    for r in roots {
        buf.extend_from_slice(&(r.path.len() as u64).to_le_bytes());
        buf.extend_from_slice(r.path.as_bytes());
        buf.extend_from_slice(&r.dev_id.to_le_bytes());
        let online_same_dev = r.dev_id != 0 && stat_dev(Path::new(&r.path)) == Some(r.dev_id);
        buf.push(u8::from(online_same_dev));
    }
    zenfind_core::format::fx_checksum(&buf)
}

pub(crate) fn excludes_sidecar_path(index_path: &Path) -> PathBuf {
    let mut os = index_path.as_os_str().to_os_string();
    os.push(".excludes");
    PathBuf::from(os)
}

pub(crate) fn read_excludes_fingerprint(index_path: &Path) -> Option<u64> {
    let bytes = fs::read(excludes_sidecar_path(index_path)).ok()?;
    let arr: [u8; 8] = bytes.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

/// Atomically write `<index>.excludes` with `0600` private permissions.
pub(crate) fn write_excludes_fingerprint(index_path: &Path, fp: u64) {
    let _ = write_private_file(&excludes_sidecar_path(index_path), &fp.to_le_bytes());
}

/// Sweep stale `<index>.tmp.*`, `.delta.*`, `.preserved.*`, `.cfold.tmp.*`, and `.<index>.excludes.tmp.*`
/// regular files left behind by a killed build worker once the startup daemon lock is held.
pub(crate) fn sweep_stale_temp_files(index_path: &Path) -> usize {
    let Some(parent) = index_path.parent() else {
        return 0;
    };
    let Some(base_name) = index_path.file_name().and_then(|s| s.to_str()) else {
        return 0;
    };
    let Ok(entries) = fs::read_dir(parent) else {
        return 0;
    };
    let prefixes = [
        format!("{base_name}.tmp."),
        format!("{base_name}.delta."),
        format!("{base_name}.preserved."),
        format!("{base_name}.cfold.tmp."),
        format!(".{base_name}.excludes.tmp."),
    ];
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        let is_stale_tmp = prefixes.iter().any(|pfx| {
            name.strip_prefix(pfx.as_str()).is_some_and(|tail| {
                !tail.is_empty()
                    && tail.as_bytes()[0].is_ascii_digit()
                    && tail.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            })
        });
        if !is_stale_tmp {
            continue;
        }
        let path = entry.path();
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file())
            && fs::remove_file(&path).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

pub(crate) fn index_contains_any_exclude(m: &MmapIndex, excludes: &[String]) -> bool {
    if m.roots
        .iter()
        .any(|r| excludes.iter().any(|ex| str_is_under_dir(&r.path, ex)))
    {
        return true;
    }
    for ex in excludes {
        if m.resolve_dir_id_bytes(ex.as_bytes()).is_some() {
            return true;
        }
        let p = Path::new(ex);
        if let (Some(parent), Some(name)) = (p.parent(), p.file_name()) {
            let parent_lossy = parent.to_string_lossy();
            let name_lossy = name.to_string_lossy();
            if let Some(pid) = m.resolve_dir_id_bytes(parent_lossy.as_bytes())
                && m.find_direct_child(pid, name_lossy.as_bytes()).is_some()
            {
                return true;
            }
        }
    }
    false
}

pub(crate) fn index_contains_any_configured_exclude(m: &MmapIndex) -> bool {
    index_contains_any_exclude(m, &zenfind_core::scanner::configured_excludes())
}

pub(crate) fn is_btrfs_gen_unchanged(path: &Path, expected_gen: u64) -> bool {
    expected_gen > 0 && zenfind_core::btrfs::is_btrfs_generation_clean(path, expected_gen)
}

/// Single-pass upkeep check across `base.roots` memoizing `is_btrfs_gen_unchanged` per `(dev_id, transid)`
/// so the accept/upkeep loop never issues duplicate `syncfs` calls per Btrfs root or filesystem.
/// Returns `(any_root_expired, cap_periodic)`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_periodic_upkeep(
    armed: bool,
    gap_ok: bool,
    retry_backoff_ok: bool,
    cap_hit: bool,
    failing: bool,
    now_unix: i64,
    now_ms: u64,
    last_crawl_ms: u64,
    live: &LiveIndex,
    offline_roots: &[String],
) -> (bool, bool) {
    let check_expired = armed && gap_ok && retry_backoff_ok;
    let check_cap = cap_hit && armed;
    if !check_expired && !check_cap {
        return (false, false);
    }

    struct BtrfsCleanEntry {
        dev_id: u64,
        transid: u64,
        path_sig: u64,
        at: std::time::Instant,
        clean: bool,
    }
    static BTRFS_CLEAN_MEMO: std::sync::Mutex<Vec<BtrfsCleanEntry>> =
        std::sync::Mutex::new(Vec::new());
    const BTRFS_CLEAN_TTL: Duration = Duration::from_secs(60);

    let base = live.snapshot_base();
    let mut live_dirty: Option<Vec<PathBuf>> = None;
    let mut memo_dev: Vec<(u64, u64, bool)> = Vec::new();
    let mut check_btrfs_clean = |r: &RootMeta, p: &Path| -> bool {
        if r.btrfs_transid == 0 {
            return false;
        }
        let dirty_list = live_dirty.get_or_insert_with(|| live.dirty_roots(&[]));
        if dirty_list.iter().any(|d| d == p) {
            return false;
        }
        if r.dev_id != 0
            && let Some(&(_, _, cached)) = memo_dev
                .iter()
                .find(|&&(dev, transid, _)| dev == r.dev_id && transid == r.btrfs_transid)
        {
            return cached;
        }
        let path_sig = zenfind_core::format::fx_checksum(r.path.as_bytes());
        if r.dev_id != 0
            && let Ok(mut g) = BTRFS_CLEAN_MEMO.lock()
        {
            g.retain(|e| e.at.elapsed() < BTRFS_CLEAN_TTL);
            if let Some(e) = g.iter().find(|e| {
                e.dev_id == r.dev_id && e.transid == r.btrfs_transid && e.path_sig == path_sig
            }) {
                let cached = e.clean;
                memo_dev.push((r.dev_id, r.btrfs_transid, cached));
                return cached;
            }
        }
        let clean = is_btrfs_gen_unchanged(p, r.btrfs_transid);
        if r.dev_id != 0 {
            memo_dev.push((r.dev_id, r.btrfs_transid, clean));
            if let Ok(mut g) = BTRFS_CLEAN_MEMO.lock() {
                if g.len() >= 32 {
                    g.remove(0);
                }
                g.push(BtrfsCleanEntry {
                    dev_id: r.dev_id,
                    transid: r.btrfs_transid,
                    path_sig,
                    at: std::time::Instant::now(),
                    clean,
                });
            }
        }
        clean
    };

    let mut any_root_expired = false;
    let mut had_online = false;
    let mut any_cap_stale_unclean = false;
    let mut all_online_have_valid_ts = true;
    let cap_age_sec = PARTIAL_PERIODIC_RESCAN.as_secs() as i64;

    for r in &base.roots {
        if offline_roots.iter().any(|o| o == &r.path) {
            continue;
        }
        had_online = true;
        let p = Path::new(&r.path);
        let eff_ts = if r.scanned_unix_sec > 0 {
            r.scanned_unix_sec
        } else {
            base.header().built_unix_sec
        };
        let expired_age = eff_ts > 0 && now_unix.saturating_sub(eff_ts) >= MAX_REUSED_ROOT_AGE_SEC;
        let cap_age = if r.scanned_unix_sec > 0 {
            now_unix.saturating_sub(r.scanned_unix_sec) >= cap_age_sec
        } else {
            all_online_have_valid_ts = false;
            false
        };

        // Only probe `syncfs` when the root actually exceeds the 6h / 24h age threshold!
        let need_probe = (check_expired && !any_root_expired && expired_age)
            || (check_cap && !failing && (cap_age || r.scanned_unix_sec <= 0));
        let btrfs_clean = need_probe && check_btrfs_clean(r, p);

        if check_expired && expired_age && !btrfs_clean {
            any_root_expired = true;
        }
        if check_cap && !btrfs_clean && cap_age {
            any_cap_stale_unclean = true;
        }
    }

    let cap_periodic = if !check_cap {
        false
    } else if failing || !had_online || !all_online_have_valid_ts {
        Duration::from_millis(now_ms.saturating_sub(last_crawl_ms)) >= PARTIAL_PERIODIC_RESCAN
    } else {
        any_cap_stale_unclean
    };

    (any_root_expired, cap_periodic)
}

pub(crate) fn write_restart_lease_at(
    index_path: &Path,
    live: &LiveIndex,
    w: &LiveWatcher,
    boot_id: [u8; 16],
    shutdown_unix_ms: u64,
) -> bool {
    let deepest_root_is_offline = |p: &Path, roots: &[RootMeta]| -> bool {
        roots
            .iter()
            .filter(|r| p.starts_with(&r.path))
            .max_by_key(|r| r.path.len())
            .is_some_and(|r| r.dev_id == 0 || stat_dev(Path::new(&r.path)) != Some(r.dev_id))
    };
    let only_offline_roots = |paths: &[PathBuf], roots: &[RootMeta]| -> bool {
        !paths.is_empty() && paths.iter().all(|p| deepest_root_is_offline(p, roots))
    };
    let watcher_ok = |w: &LiveWatcher, roots: &[RootMeta]| -> bool {
        if !w.is_armed() || w.is_blind() {
            return false;
        }
        let unmounted = w.unmounted_roots_snapshot();
        if !unmounted.is_empty() && !only_offline_roots(&unmounted, roots) {
            return false;
        }
        if w.info().needs_reconcile && !only_offline_roots(&w.dirty_subtrees_snapshot(), roots) {
            return false;
        }
        true
    };
    let pre_base = live.snapshot_base();
    if !watcher_ok(w, &pre_base.roots) {
        return false;
    }
    drop(pre_base);
    let _ = w.sync();
    let (base, delta) = live.snapshot_state();
    if !watcher_ok(w, &base.roots) {
        return false;
    }
    if delta.has_lossy_paths
        || base.roots.is_empty()
        || base.roots.iter().any(|r| r.dev_id == 0)
        || !base
            .roots
            .iter()
            .any(|r| stat_dev(Path::new(&r.path)) == Some(r.dev_id))
    {
        return false;
    }
    remove_restart_lease_files(index_path);
    let (meta_path, delta_path) = restart_lease_paths(index_path);
    let has_delta = delta.alive_count > 0 || delta.has_deletions();
    if has_delta && delta.write_to_file_for_base(&base, &delta_path).is_err() {
        let _ = fs::remove_file(&delta_path);
        return false;
    }
    let mut meta = RestartLeaseMeta {
        magic: RESTART_LEASE_MAGIC,
        boot_id,
        shutdown_unix_ms,
        index_checksum: base.header().checksum,
        roots_dev_digest: hash_live_root_mounts(&base.roots),
        root_count: base.roots.len() as u32,
        flags: if has_delta { RESTART_FLAG_HAS_DELTA } else { 0 },
        checksum: 0,
    };
    let raw = unsafe {
        std::slice::from_raw_parts(
            (&raw const meta).cast::<u8>(),
            std::mem::size_of::<RestartLeaseMeta>(),
        )
    };
    meta.checksum = zenfind_core::format::fx_checksum(&raw[..56]);
    let raw = unsafe {
        std::slice::from_raw_parts(
            (&raw const meta).cast::<u8>(),
            std::mem::size_of::<RestartLeaseMeta>(),
        )
    };
    if write_private_file(&meta_path, raw).is_err() {
        remove_restart_lease_files(index_path);
        return false;
    }
    true
}

pub(crate) fn consume_restart_lease_with(
    index_path: &Path,
    live: &LiveIndex,
    boot_id: Option<[u8; 16]>,
    now_ms: u64,
    is_slow_mount: impl Fn(&Path, &str) -> bool,
    is_btrfs_clean: impl Fn(&Path, u64) -> bool,
) -> Option<(Vec<PathBuf>, Vec<PathBuf>)> {
    let (meta_path, delta_path) = restart_lease_paths(index_path);
    let meta_bytes = fs::read(&meta_path).ok();
    let _ = fs::remove_file(&meta_path);
    let delta_snap = delta_path
        .exists()
        .then(|| DeltaSnapshot::read_from_file(&delta_path).ok())
        .flatten();
    let _ = fs::remove_file(&delta_path);

    let meta_bytes = meta_bytes?;
    if meta_bytes.len() != std::mem::size_of::<RestartLeaseMeta>() {
        return None;
    }
    let meta: RestartLeaseMeta =
        unsafe { std::ptr::read_unaligned(meta_bytes.as_ptr().cast::<RestartLeaseMeta>()) };
    if meta.magic != RESTART_LEASE_MAGIC
        || zenfind_core::format::fx_checksum(&meta_bytes[..56]) != meta.checksum
        || (meta.flags & !RESTART_FLAG_HAS_DELTA) != 0
        || boot_id != Some(meta.boot_id)
        || now_ms < meta.shutdown_unix_ms
        || now_ms - meta.shutdown_unix_ms > RESTART_LEASE_MAX_MS
    {
        return None;
    }
    let base = live.snapshot_base();
    if meta.index_checksum != base.header().checksum
        || meta.root_count as usize != base.roots.len()
        || base.roots.iter().any(|r| r.dev_id == 0)
        || meta.roots_dev_digest != hash_live_root_mounts(&base.roots)
        || !base
            .roots
            .iter()
            .any(|r| stat_dev(Path::new(&r.path)) == Some(r.dev_id))
    {
        return None;
    }
    if (meta.flags & RESTART_FLAG_HAS_DELTA) != 0 {
        let snap = delta_snap?;
        if !live.replay_delta_snapshot(&snap) {
            return None;
        }
    }
    let live_dirty = live.dirty_roots(&[]);
    let mut dirty_fast = Vec::new();
    let mut unverified_slow = Vec::new();
    for r in &base.roots {
        let p = PathBuf::from(&r.path);
        if stat_dev(&p) != Some(r.dev_id) {
            continue;
        }
        let btrfs_clean =
            r.btrfs_transid > 0 && !live_dirty.contains(&p) && is_btrfs_clean(&p, r.btrfs_transid);
        if is_slow_mount(&p, &r.fstype) {
            if !btrfs_clean {
                unverified_slow.push(p);
            }
            continue;
        }
        if btrfs_clean {
            continue;
        }
        dirty_fast.push(p);
    }
    Some((dirty_fast, unverified_slow))
}

pub(crate) struct NonExplicitCrawlPlan {
    pub(crate) must_crawl: Vec<PathBuf>,
    pub(crate) btrfs_clean_roots: Vec<PathBuf>,
    pub(crate) deferred_slow_roots: Vec<PathBuf>,
    pub(crate) lossy_crawl: bool,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_non_explicit_crawl(
    base_roots: &[RootMeta],
    built_unix_sec: i64,
    now_unix: i64,
    roots_changed: bool,
    full_crawl: bool,
    online_roots: &[PathBuf],
    eff_dirty_subtrees: &[PathBuf],
    live_dirty_only: &[PathBuf],
    online_dirty: &[PathBuf],
    has_lossy: bool,
    compact_reason: bool,
    is_btrfs_clean: impl Fn(&Path, u64) -> bool,
    is_slow_mount: impl Fn(&Path, &str) -> bool,
) -> NonExplicitCrawlPlan {
    let base_root_paths: Vec<PathBuf> = base_roots.iter().map(|r| PathBuf::from(&r.path)).collect();
    let mut btrfs_clean_roots = Vec::new();
    if !roots_changed {
        for r in base_roots {
            let p = PathBuf::from(&r.path);
            if r.btrfs_transid > 0
                && r.dev_id != 0
                && online_roots.contains(&p)
                && stat_dev(&p) == Some(r.dev_id)
                && !live_dirty_only.contains(&p)
                && is_btrfs_clean(&p, r.btrfs_transid)
            {
                btrfs_clean_roots.push(p);
            }
        }
    }

    let mut newly_mounted: Vec<PathBuf> = Vec::new();
    if !roots_changed {
        for r in online_roots {
            if !base_root_paths.contains(r) {
                if !newly_mounted.contains(r) {
                    newly_mounted.push(r.clone());
                }
                if let Some(parent_root) = online_roots
                    .iter()
                    .filter(|p| *p != r && r.starts_with(*p))
                    .max_by_key(|p| p.as_os_str().len())
                    && !newly_mounted.contains(parent_root)
                {
                    newly_mounted.push(parent_root.clone());
                }
            }
        }
    }

    let mut must_crawl: Vec<PathBuf> = Vec::new();
    let mut lossy_crawl = false;
    if full_crawl {
        for r in online_roots {
            if roots_changed || newly_mounted.contains(r) || !btrfs_clean_roots.contains(r) {
                must_crawl.push(r.clone());
            }
        }
    } else {
        let mut push_unique = |p: PathBuf| {
            if online_roots.contains(&p)
                && !must_crawl.contains(&p)
                && (newly_mounted.contains(&p) || !btrfs_clean_roots.contains(&p))
            {
                must_crawl.push(p);
            }
        };
        for r in &newly_mounted {
            push_unique(r.clone());
        }
        for sub in eff_dirty_subtrees {
            let s = sub.to_string_lossy();
            let trimmed = zenfind_core::paths::trim_trailing_slash(&s);
            if let Some(best_r) = base_roots
                .iter()
                .filter(|r| str_is_under_dir(trimmed, &r.path))
                .max_by_key(|r| r.path.len())
            {
                push_unique(PathBuf::from(&best_r.path));
            } else {
                for r in base_roots {
                    if str_is_under_dir(&r.path, trimmed) {
                        push_unique(PathBuf::from(&r.path));
                    }
                }
            }
        }
        for r in base_roots {
            let ts = if r.scanned_unix_sec > 0 {
                r.scanned_unix_sec
            } else {
                built_unix_sec
            };
            if ts > 0 && now_unix.saturating_sub(ts) >= MAX_REUSED_ROOT_AGE_SEC {
                push_unique(PathBuf::from(&r.path));
            }
        }
    }
    if has_lossy && (compact_reason || !must_crawl.is_empty()) {
        for r in online_dirty {
            if !must_crawl.contains(r) {
                must_crawl.push(r.clone());
                lossy_crawl = true;
            }
        }
    }

    let mut deferred_slow_roots = Vec::new();
    if !roots_changed && must_crawl.len() > 1 {
        let mut fast = Vec::with_capacity(must_crawl.len());
        let mut slow = Vec::new();
        for p in &must_crawl {
            let can_defer = base_root_paths.contains(p)
                && !(has_lossy && online_dirty.contains(p))
                && base_roots
                    .iter()
                    .find(|r| Path::new(&r.path) == p.as_path())
                    .is_some_and(|r| is_slow_mount(p, &r.fstype));
            if can_defer {
                slow.push(p.clone());
            } else {
                fast.push(p.clone());
            }
        }
        if !fast.is_empty() && !slow.is_empty() {
            must_crawl = fast;
            deferred_slow_roots = slow;
        }
    }

    NonExplicitCrawlPlan {
        must_crawl,
        btrfs_clean_roots,
        deferred_slow_roots,
        lossy_crawl,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Instant;
    use zenfind_core::TestScratchDir;
    use zenfind_core::query::ParsedQuery;
    use zenfind_core::scanner::excludes_fingerprint_for;
    use zenfind_core::search::{SearchOptions, execute_live_search};

    /// Serialize any test touching process-wide `set_cli_excludes` / `scan_roots`.
    static EXCLUDES_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn btrfs_generation_skip_and_fast_slow_two_stage_crawl_plan() {
        let dir = TestScratchDir::new("zfd-plan", "unit");
        let btrfs_clean = dir.join("volume_btrfs");
        let fast_nvme = dir.join("home_fast");
        let usb_slow = dir.join("wd_usb");
        for p in [&btrfs_clean, &fast_nvme, &usb_slow] {
            fs::create_dir_all(p).unwrap();
        }
        #[cfg(target_os = "linux")]
        if zenfind_core::btrfs::is_btrfs_path(&dir) {
            assert!(zenfind_core::btrfs::read_btrfs_generation_unprivileged(&dir).unwrap_or(0) > 0);
        }

        let mk_root = |p: &Path, fstype: &str, transid: u64, scanned: i64| RootMeta {
            path: p.to_string_lossy().into_owned(),
            fstype: fstype.into(),
            dev_id: stat_dev(p).unwrap(),
            entry_id: 0,
            btrfs_subvol_id: 0,
            btrfs_transid: transid,
            scan_backend: "test".into(),
            skipped_paths: Vec::new(),
            scanned_unix_sec: scanned,
        };
        let roots = vec![
            mk_root(&btrfs_clean, "btrfs", 42_000, 1_000),
            mk_root(&fast_nvme, "ext4", 0, 1_000),
            mk_root(&usb_slow, "exfat", 0, 1_000),
        ];
        let online = vec![btrfs_clean.clone(), fast_nvme.clone(), usb_slow.clone()];

        let p1 = plan_non_explicit_crawl(
            &roots,
            1_000,
            200_000,
            false,
            true,
            &online,
            &online,
            &[],
            &[],
            false,
            false,
            |p, g| p == btrfs_clean && g == 42_000,
            |_, fs| {
                zenfind_core::scanner::is_slow_or_removable_mount(Path::new("/nonexistent"), fs)
            },
        );
        assert_eq!(p1.btrfs_clean_roots, vec![btrfs_clean.clone()]);
        assert_eq!(p1.must_crawl, vec![fast_nvme.clone()]);
        assert_eq!(p1.deferred_slow_roots, vec![usb_slow.clone()]);

        let p2 = plan_non_explicit_crawl(
            &roots,
            1_000,
            2_000,
            false,
            false,
            &online,
            std::slice::from_ref(&usb_slow),
            &[],
            &[],
            false,
            false,
            |p, g| p == btrfs_clean && g == 42_000,
            |_, fs| {
                zenfind_core::scanner::is_slow_or_removable_mount(Path::new("/nonexistent"), fs)
            },
        );
        assert_eq!(p2.must_crawl, vec![usb_slow.clone()]);
        assert!(p2.deferred_slow_roots.is_empty());

        let only_btrfs = vec![roots[0].clone()];
        let online_btrfs = vec![btrfs_clean.clone()];
        let p3 = plan_non_explicit_crawl(
            &only_btrfs,
            1_000,
            200_000,
            false,
            true,
            &online_btrfs,
            &online_btrfs,
            &[],
            &[],
            false,
            false,
            |_, g| g == 42_000,
            |_, _| false,
        );
        assert!(p3.must_crawl.is_empty());
        assert_eq!(p3.btrfs_clean_roots, vec![btrfs_clean]);
    }

    #[test]
    fn restart_lease_meta_64b_roundtrip_delta_replay_and_tamper_rejection() {
        let dir = TestScratchDir::new("zfd-lease", "unit");
        let fast = dir.join("fast");
        let slow = dir.join("slow_usb");
        fs::create_dir_all(&fast).unwrap();
        fs::create_dir_all(&slow).unwrap();
        fs::write(fast.join("base.txt"), "base").unwrap();
        fs::write(slow.join("usb.txt"), "usb").unwrap();

        let mut scanned = {
            let _g = EXCLUDES_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            zenfind_core::scanner::scan_roots(&[fast.clone(), slow.clone()], &[], None).unwrap()
        };
        let canon_fast = PathBuf::from(&scanned[0].meta.path);
        let canon_slow = PathBuf::from(&scanned[1].meta.path);
        scanned[0].meta.fstype = "ext4".into();
        scanned[0].meta.btrfs_transid = 0;
        scanned[1].meta.fstype = "ntfs3".into();
        scanned[1].meta.btrfs_transid = 0;
        let idx_path = dir.join("index.zfn");
        let mmap = zenfind_core::index::build_and_write_index(scanned, &idx_path).unwrap();

        let live = Arc::new(LiveIndex::new(mmap));
        let watcher = LiveWatcher::start(
            vec![canon_fast.clone(), canon_slow.clone()],
            Arc::clone(&live),
            true,
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while !watcher.is_armed() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(watcher.is_armed() && !watcher.info().needs_reconcile);

        let added = canon_fast.join("live_added.txt");
        fs::write(&added, "delta").unwrap();
        live.upsert_path(&added);

        let boot = [0xAB; 16];
        assert!(write_restart_lease_at(
            &idx_path, &live, &watcher, boot, 100_000
        ));
        let (meta_p, delta_p) = restart_lease_paths(&idx_path);
        assert_eq!(fs::metadata(&meta_p).unwrap().len(), 64);
        assert!(delta_p.exists());

        let live2 = Arc::new(LiveIndex::new(MmapIndex::open(&idx_path).unwrap()));
        let (dirty_fast, unverified_slow) = consume_restart_lease_with(
            &idx_path,
            &live2,
            Some(boot),
            101_500,
            zenfind_core::scanner::is_slow_or_removable_mount,
            |_, _| false,
        )
        .expect("lease must be accepted");
        assert_eq!(dirty_fast, vec![canon_fast.clone()]);
        assert_eq!(unverified_slow, vec![canon_slow.clone()]);
        assert!(!meta_p.exists() && !delta_p.exists());
        let watcher2 = LiveWatcher::start(
            vec![canon_fast.clone(), canon_slow.clone()],
            Arc::clone(&live2),
            false,
        );
        let dl2 = Instant::now() + Duration::from_secs(5);
        while !watcher2.is_armed() && Instant::now() < dl2 {
            thread::sleep(Duration::from_millis(10));
        }
        watcher2.scope_startup_reconcile(&[]);
        for sr in &unverified_slow {
            watcher2.mark_unverified_root(sr);
        }
        assert!(!watcher2.info().needs_reconcile);
        assert!(!watcher2.is_whole_fs_clean());
        #[cfg(unix)]
        {
            let exempt = zenfind_core::watcher::Exempt::default();
            assert!(
                watcher2
                    .vouch_for_depth_synced_detailed(&canon_fast, &live2, &exempt, None)
                    .is_ok()
            );
            assert!(
                watcher2
                    .vouch_for_depth_synced_detailed(&canon_slow, &live2, &exempt, None)
                    .is_err()
            );
            watcher2.clear_unverified_roots(std::slice::from_ref(&canon_slow));
            assert!(
                watcher2
                    .vouch_for_depth_synced_detailed(&canon_slow, &live2, &exempt, None)
                    .is_ok()
            );
        }
        #[cfg(not(unix))]
        watcher2.clear_unverified_roots(std::slice::from_ref(&canon_slow));
        assert!(watcher2.is_whole_fs_clean());
        let mut w2 = watcher2;
        w2.stop();
        let hits = execute_live_search(
            &live2,
            &ParsedQuery::parse("live_added.txt"),
            &SearchOptions::default(),
        );
        assert_eq!(hits.total_matches, 1);

        assert!(write_restart_lease_at(
            &idx_path, &live, &watcher, boot, 100_000
        ));
        let live3 = LiveIndex::new(MmapIndex::open(&idx_path).unwrap());
        assert!(
            consume_restart_lease_with(
                &idx_path,
                &live3,
                Some(boot),
                130_001,
                zenfind_core::scanner::is_slow_or_removable_mount,
                |_, _| false,
            )
            .is_none()
        );
        assert!(write_restart_lease_at(
            &idx_path, &live, &watcher, boot, 100_000
        ));
        assert!(
            consume_restart_lease_with(
                &idx_path,
                &live3,
                Some([0xCD; 16]),
                100_500,
                zenfind_core::scanner::is_slow_or_removable_mount,
                |_, _| false,
            )
            .is_none()
        );

        let mut w = watcher;
        w.stop();
    }

    #[test]
    fn zero_query_hibernation_and_storm_safety_valve() {
        let u0 = decide_zero_query_upkeep(
            50_000,
            0,
            false,
            40_000,
            false,
            false,
            false,
            false,
            true,
            true,
            false,
            Duration::from_secs(3_600),
        );
        assert_eq!(
            u0,
            ZeroQueryUpkeep {
                periodic_candidate: false,
                compact_due: false,
                reconcile_due: false,
                enter_storm_hibernation: false,
                force_single_thread: false,
            }
        );

        let u_storm = decide_zero_query_upkeep(
            50_000,
            0,
            false,
            COMPACT_DIRTY_URGENT,
            false,
            false,
            false,
            false,
            true,
            true,
            true,
            Duration::from_secs(7_200),
        );
        assert!(u_storm.enter_storm_hibernation);
        assert!(!u_storm.compact_due && !u_storm.reconcile_due && !u_storm.force_single_thread);

        let u_6h = decide_zero_query_upkeep(
            50_000,
            0,
            false,
            COMPACT_DIRTY_URGENT + 10_000,
            true,
            false,
            false,
            false,
            false,
            true,
            true,
            Duration::from_secs(6 * 3_600),
        );
        assert!(u_6h.reconcile_due && u_6h.force_single_thread && !u_6h.compact_due);

        let u_wake = decide_zero_query_upkeep(
            50_000,
            1,
            false,
            40_000,
            false,
            false,
            false,
            false,
            true,
            true,
            true,
            Duration::from_secs(3_600),
        );
        assert!(u_wake.compact_due && u_wake.reconcile_due && u_wake.periodic_candidate);
        assert!(!effective_reconcile_due(u0, true));
        assert!(!effective_reconcile_due(u_6h, false));
        assert!(effective_reconcile_due(u_6h, true));
        assert!(effective_reconcile_due(u_wake, true));
    }

    #[test]
    fn excludes_fingerprint_atomic_sidecar_and_stale_tmp_sweep() {
        let _lock = EXCLUDES_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        struct ResetGuard;
        impl Drop for ResetGuard {
            fn drop(&mut self) {
                zenfind_core::scanner::set_cli_excludes(&[]);
            }
        }
        let _reset = ResetGuard;

        let dir = TestScratchDir::new("zfd-excl", "fp");
        let root = dir.join("root");
        let secret = root.join(if cfg!(windows) {
            "secret space"
        } else {
            "secret_space "
        });
        fs::create_dir_all(&secret).unwrap();
        fs::write(root.join("keep.rs"), "pub fn ok() {}").unwrap();
        fs::write(secret.join("key.pem"), "secret").unwrap();

        zenfind_core::scanner::set_cli_excludes(&[]);
        let scanned =
            zenfind_core::scanner::scan_roots(std::slice::from_ref(&root), &[], None).unwrap();
        let idx_path = dir.join("index.zfn");
        let mmap = zenfind_core::index::build_and_write_index(scanned, &idx_path).unwrap();

        let fp_empty = excludes_fingerprint_for(&[]);
        assert_eq!(fp_empty, 0);
        write_excludes_fingerprint(&idx_path, fp_empty);
        assert_eq!(read_excludes_fingerprint(&idx_path), Some(0));
        assert!(!index_contains_any_exclude(&mmap, &[]));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(excludes_sidecar_path(&idx_path))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let canon_secret = zenfind_core::paths::canonicalize(&secret).unwrap_or(secret);
        let secret_norm = zenfind_core::paths::normalize_exclude_path(&canon_secret).unwrap();
        let explicit = vec![secret_norm];
        let fp_with = excludes_fingerprint_for(&explicit);
        assert_ne!(fp_with, 0);
        assert_ne!(read_excludes_fingerprint(&idx_path), Some(fp_with));
        assert!(index_contains_any_exclude(&mmap, &explicit));

        // Verify startup stale temp-file sweep removes orphaned worker temp files without touching live files.
        for stale in [
            "index.zfn.tmp.99999.0",
            "index.zfn.delta.99999.1",
            "index.zfn.preserved.99999.2",
            "index.zfn.cfold.tmp.99999.0",
            ".index.zfn.excludes.tmp.99999",
        ] {
            fs::write(dir.join(stale), b"stale").unwrap();
        }
        fs::write(dir.join("notes.zfn.tmp.md"), b"keep_user_doc").unwrap();
        assert_eq!(sweep_stale_temp_files(&idx_path), 5);
        assert!(idx_path.is_file());
        assert!(excludes_sidecar_path(&idx_path).is_file());
        assert!(dir.join("notes.zfn.tmp.md").is_file());
    }

    #[test]
    fn clean_in_memory_compact_uses_3min_gap_while_crawl_keeps_30min_gap() {
        assert_eq!(COMPACT_MIN_GAP, Duration::from_secs(180));
        assert_eq!(RESCAN_MIN_GAP, Duration::from_secs(1_800));
        let thresh = 24_000usize;
        let urgent = 250_000usize;

        // Clean armed non-blind non-lossy delta: blocked at 179s, fires at 180s!
        assert!(!is_compact_due(
            true,
            thresh,
            thresh,
            urgent,
            false,
            false,
            true,
            Some(Duration::from_secs(179)),
            Some(Duration::from_secs(179)),
            COMPACT_MIN_GAP,
            RESCAN_MIN_GAP,
            false,
        ));
        assert!(is_compact_due(
            true,
            thresh,
            thresh,
            urgent,
            false,
            false,
            true,
            Some(Duration::from_secs(180)),
            Some(Duration::from_secs(180)),
            COMPACT_MIN_GAP,
            RESCAN_MIN_GAP,
            false,
        ));

        // Lossy, blind, or unarmed states require a disk crawl -> gated on 30-min RESCAN_MIN_GAP!
        for (lossy, blind, armed) in [
            (true, false, true),
            (false, true, true),
            (false, false, false),
        ] {
            assert!(!is_compact_due(
                true,
                thresh,
                thresh,
                urgent,
                lossy,
                blind,
                armed,
                Some(Duration::from_secs(300)),
                Some(Duration::from_secs(300)),
                COMPACT_MIN_GAP,
                RESCAN_MIN_GAP,
                false,
            ));
            assert!(is_compact_due(
                true,
                thresh,
                thresh,
                urgent,
                lossy,
                blind,
                armed,
                Some(Duration::from_secs(300)),
                Some(Duration::from_secs(1_800)),
                COMPACT_MIN_GAP,
                RESCAN_MIN_GAP,
                false,
            ));
        }
    }

    #[test]
    fn restart_lease_preserves_offline_usb_drives_and_skips_recrawl() {
        let dir = TestScratchDir::new("zfd-lease-usb", "unit");
        let root_online = dir.join("online_nvme");
        let root_usb = dir.join("offline_usb");
        fs::create_dir_all(&root_online).unwrap();
        fs::create_dir_all(&root_usb).unwrap();
        fs::write(root_online.join("keep.rs"), b"fn main() {}").unwrap();
        fs::write(root_usb.join("usb_doc.pdf"), b"pdf").unwrap();

        let mut scanned = {
            let _guard = EXCLUDES_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            zenfind_core::scanner::set_cli_excludes(&[]);
            zenfind_core::scanner::scan_roots(&[root_online.clone(), root_usb.clone()], &[], None)
                .unwrap()
        };
        let canon_online = PathBuf::from(&scanned[0].meta.path);
        let canon_usb = PathBuf::from(&scanned[1].meta.path);
        scanned[0].meta.btrfs_transid = 42;
        let idx_path = dir.join("index.zfn");
        let mmap = zenfind_core::index::build_and_write_index(scanned, &idx_path).unwrap();

        let live = Arc::new(LiveIndex::new(mmap));
        // Pending delta edits on the USB drive BEFORE unplugging must NOT count as actionable online dirty!
        let usb_live = canon_usb.join("usb_pending.txt");
        fs::write(&usb_live, b"pending").unwrap();
        live.upsert_path(&usb_live);
        assert!(live.delta_dirty_count() > 0);

        // Simulate unplugging the external USB drive (`stat_dev` fails or changes to parent mount).
        fs::remove_dir_all(&root_usb).unwrap();
        let offline_list = vec![canon_usb.to_string_lossy().into_owned()];
        assert_eq!(live.delta_dirty_count_excluding(&offline_list), 0);

        let mut watcher = LiveWatcher::start(vec![canon_online.clone()], Arc::clone(&live), true);
        let dl = Instant::now() + Duration::from_secs(5);
        while !watcher.is_armed() && Instant::now() < dl {
            thread::sleep(Duration::from_millis(10));
        }
        // Reproduce macOS/Windows `poller.round()` + Linux `IN_UNMOUNT` marking the offline root dirty!
        watcher.mark_dirty_root(&canon_usb);
        watcher.request_reconcile();

        // Case 1: Clean restart with offline USB drive and clean Btrfs online drive -> ZERO roots crawled!
        let boot = [0xAB; 16];
        assert!(write_restart_lease_at(
            &idx_path, &live, &watcher, boot, 50_000
        ));
        let live_clean = LiveIndex::new(MmapIndex::open(&idx_path).unwrap());
        let (dirty_fast_clean, unverified_slow_clean) = consume_restart_lease_with(
            &idx_path,
            &live_clean,
            Some(boot),
            50_500,
            |_, _| false,
            |p, _| p == canon_online,
        )
        .expect("clean restart lease must succeed with offline preserved USB drive");
        assert!(dirty_fast_clean.is_empty(), "{dirty_fast_clean:?}");
        assert!(
            unverified_slow_clean.is_empty(),
            "{unverified_slow_clean:?}"
        );

        // Case 2: Restart with live delta on online drive -> replays delta & never touches offline USB drive!
        let added = canon_online.join("delta_added.rs");
        fs::write(&added, b"pub fn x() {}").unwrap();
        live.upsert_path(&added);
        assert!(write_restart_lease_at(
            &idx_path, &live, &watcher, boot, 51_000
        ));
        watcher.stop();

        let live2 = LiveIndex::new(MmapIndex::open(&idx_path).unwrap());
        let consumed = consume_restart_lease_with(
            &idx_path,
            &live2,
            Some(boot),
            51_500,
            |_, _| false,
            |p, _| p == canon_online,
        );
        let (dirty_fast, unverified_slow) =
            consumed.expect("restart lease must succeed even when preserved USB roots are offline");
        assert_eq!(dirty_fast, vec![canon_online]);
        assert!(unverified_slow.is_empty(), "{unverified_slow:?}");
        let hits = execute_live_search(
            &live2,
            &ParsedQuery::parse("usb_doc.pdf"),
            &SearchOptions::default(),
        );
        assert_eq!(hits.total_matches, 1);
        let delta_hits = execute_live_search(
            &live2,
            &ParsedQuery::parse("delta_added.rs"),
            &SearchOptions::default(),
        );
        assert_eq!(delta_hits.total_matches, 1);
    }
}
