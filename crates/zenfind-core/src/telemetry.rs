//! Privacy-safe, opt-in local TSV telemetry and gain reporting for ZenFind (`zf`, `zfd`, `zf-shim`).
//!
//! Never records query strings, file paths, or environment secrets — only tool name, execution
//! mode, latency (`µs`), CPU time (`µs`), peak RSS (`KiB`), result count, and coarse caller/project tag.

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

pub use crate::paths::user_config_dir;
use crate::paths::{ensure_private_dir, user_cache_dir, write_private_file};
use crate::{format_bytes, format_count};

const MAX_TSV_BYTES: u64 = 8 * 1024 * 1024;
const TAIL_SEEK_MIN_FILE_BYTES: u64 = 512 * 1024;

#[inline]
const fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    let mut i = 0;
    while i < bytes.len() {
        h ^= bytes[i] as u32;
        h = h.wrapping_mul(0x0100_0193);
        i += 1;
    }
    h
}

#[inline]
fn hash_workspace_tag(name: &str) -> String {
    format!("ws-{:08x}", fnv1a_32(name.as_bytes()))
}

#[inline]
fn is_hashed_or_safe_proj(proj: &str) -> bool {
    proj == "root"
        || proj == "unknown"
        || proj == "-"
        || proj.strip_prefix("ws-").is_some_and(|hex| {
            hex.len() == 8 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

pub fn telemetry_config_file() -> PathBuf {
    user_config_dir().join("telemetry")
}

pub fn telemetry_dir() -> PathBuf {
    if let Ok(custom) = env::var("ZENFIND_TELEMETRY_DIR")
        && !custom.is_empty()
    {
        return PathBuf::from(custom);
    }
    user_cache_dir().join("telemetry")
}

pub fn telemetry_events_path() -> PathBuf {
    telemetry_dir().join("events.tsv")
}

#[inline]
fn now_epoch_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_millis())
}

fn parse_bool_flag(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" | "enable" | "enabled" => Some(true),
        "0" | "false" | "off" | "no" | "disable" | "disabled" => Some(false),
        _ => None,
    }
}

/// Fast cached check whether local telemetry is enabled (`ZENFIND_TELEMETRY` / `ZF_TELEMETRY` override `~/.config/zenfind/telemetry`).
pub fn is_telemetry_enabled() -> bool {
    for key in ["ZENFIND_TELEMETRY", "ZF_TELEMETRY"] {
        if let Ok(v) = env::var(key)
            && let Some(b) = parse_bool_flag(&v)
        {
            return b;
        }
    }
    static FILE_ENABLED: OnceLock<bool> = OnceLock::new();
    *FILE_ENABLED.get_or_init(|| {
        fs::read_to_string(telemetry_config_file())
            .ok()
            .and_then(|s| parse_bool_flag(&s))
            .unwrap_or(false)
    })
}

pub fn set_telemetry_mode(mode: &str) -> Result<String, String> {
    let cfg_path = telemetry_config_file();
    if let Some(enable) = parse_bool_flag(mode) {
        write_private_file(&cfg_path, if enable { b"1\n" } else { b"0\n" })
            .map_err(|e| e.to_string())?;
        return Ok(if enable {
            format!(
                "ZenFind local telemetry enabled ({})\nEvents log: {}",
                cfg_path.display(),
                telemetry_events_path().display()
            )
        } else {
            format!("ZenFind local telemetry disabled ({})", cfg_path.display())
        });
    }
    match mode.trim().to_ascii_lowercase().as_str() {
        "status" => {
            let active = is_telemetry_enabled();
            let ev = telemetry_events_path();
            let bytes = fs::metadata(&ev).map(|m| m.len()).unwrap_or(0);
            Ok(format!(
                "ZenFind local telemetry: {}\n  Config: {}\n  Events: {} ({})",
                if active { "ENABLED" } else { "DISABLED" },
                cfg_path.display(),
                ev.display(),
                format_bytes(bytes)
            ))
        }
        "scrub" => {
            let scrubbed = scrub_telemetry_logs().map_err(|e| e.to_string())?;
            Ok(format!(
                "Scrubbed {scrubbed} plaintext workspace tag(s) in {}",
                telemetry_events_path().display()
            ))
        }
        other => Err(format!(
            "invalid `--telemetry` value '{other}' (expected `on`, `off`, `status`, or `scrub`)"
        )),
    }
}

#[cfg(unix)]
#[inline]
fn rusage_cpu_us(who: libc::c_int) -> u64 {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(who, &mut usage) } != 0 {
        return 0;
    }
    let u = (usage.ru_utime.tv_sec as u64)
        .saturating_mul(1_000_000)
        .saturating_add(usage.ru_utime.tv_usec as u64);
    let s = (usage.ru_stime.tv_sec as u64)
        .saturating_mul(1_000_000)
        .saturating_add(usage.ru_stime.tv_usec as u64);
    u.saturating_add(s)
}

/// Read `(cpu_us, hwm_rss_kib)` using `getrusage(RUSAGE_SELF)` for CPU time and `/proc/self/status`
/// `VmHWM` for true post-`execve` peak RSS (immune to Linux `ru_maxrss` parent inheritance!).
#[inline]
pub fn current_rusage() -> (u64, u64) {
    #[cfg(unix)]
    let cpu_us = rusage_cpu_us(libc::RUSAGE_SELF);
    #[cfg(not(unix))]
    let cpu_us = 0;
    (cpu_us, crate::protocol::current_hwm_kib())
}

/// Read accumulated child CPU time (`µs`) via `getrusage(RUSAGE_CHILDREN)` after waiting on a passthrough child.
#[inline]
pub fn child_cpu_us() -> u64 {
    #[cfg(unix)]
    return rusage_cpu_us(libc::RUSAGE_CHILDREN);
    #[cfg(not(unix))]
    0
}

#[inline]
fn contains_ascii_ci(hay: &[u8], needle_lower: &[u8]) -> bool {
    hay.windows(needle_lower.len()).any(|w| {
        w.iter()
            .zip(needle_lower)
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
    })
}

/// Detect which AI coding agent or interactive shell invoked this process (zero `/proc` reads when env is set).
pub fn detect_caller_agent() -> &'static str {
    const ENV_AGENTS: &[(&[&str], &str)] = &[
        (&["CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT"], "claude"),
        (&["CODEX_SANDBOX", "CODEX_CI", "CODEX_THREAD_ID"], "codex"),
        (&["OPENCODE_CLIENT", "OPENCODE"], "opencode"),
        (&["GROK_CLI", "GROK_BUILD", "CANVAS_SESSION_ID"], "grok"),
        (
            &[
                "CURSOR_TRACE_ID",
                "CURSOR_AGENT",
                "VSCODE_PID",
                "VSCODE_CWD",
            ],
            "cursor",
        ),
    ];
    for &(vars, agent) in ENV_AGENTS {
        if vars.iter().any(|k| env::var_os(k).is_some()) {
            return agent;
        }
    }

    // Fallback: walk up `/proc/<ppid>/stat` (single stack read per hop extracts BOTH `(comm)` and `ppid`, zero `mmap`).
    let mut buf = [0u8; 256];
    #[cfg(unix)]
    let mut pid = unsafe { libc::getppid() } as u32;
    #[cfg(not(unix))]
    let mut pid = 0u32;
    for _ in 0..8 {
        if pid <= 1 {
            break;
        }
        let Ok(mut f) = fs::File::open(format!("/proc/{pid}/stat")) else {
            break;
        };
        let Ok(n) = f.read(&mut buf) else {
            break;
        };
        let raw = &buf[..n];
        let (Some(lp), Some(rp)) = (
            raw.iter().position(|&b| b == b'('),
            raw.iter().rposition(|&b| b == b')'),
        ) else {
            break;
        };
        if lp < rp {
            let comm = &raw[lp + 1..rp];
            for (needle, label) in [
                (&b"grok"[..], "grok"),
                (&b"raptor"[..], "grok"),
                (&b"claude"[..], "claude"),
                (&b"codex"[..], "codex"),
                (&b"cursor"[..], "cursor"),
                (&b"opencode"[..], "opencode"),
            ] {
                if contains_ascii_ci(comm, needle) {
                    return label;
                }
            }
        }
        let next_ppid = std::str::from_utf8(&raw[rp + 1..])
            .ok()
            .and_then(|s| s.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        if next_ppid == pid {
            break;
        }
        pid = next_ppid;
    }
    "term"
}

fn sanitize_field(s: &str, max_len: usize, allow_colon: bool, fallback: &str) -> String {
    let mut out = String::with_capacity(s.len().min(max_len));
    for ch in s.chars().take(max_len) {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') || (allow_colon && ch == ':')
        {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() { fallback.into() } else { out }
}

pub fn detect_caller_project_tag_for(cwd: Option<&Path>) -> String {
    let caller = detect_caller_agent();
    let owned_cwd;
    let dir = match cwd {
        Some(p) => Some(p),
        None => {
            owned_cwd = env::current_dir().ok();
            owned_cwd.as_deref()
        }
    };
    let proj = dir
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy())
        .filter(|n| !n.is_empty())
        .map(|n| hash_workspace_tag(&n))
        .unwrap_or_else(|| "root".into());
    format!("{caller}:{proj}")
}

/// Whether the log called `path` is no longer the one opened as `f`. Where locks keep everybody else
/// from reading and writing, logs are rewritten in place, so there only moving a full one matters.
fn is_replaced(path: &Path, f: &fs::Metadata) -> bool {
    let Ok(now) = fs::symlink_metadata(path) else {
        return true;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (now.dev(), now.ino()) != (f.dev(), f.ino())
    }
    #[cfg(not(unix))]
    {
        f.len() >= MAX_TSV_BYTES && now.len() < MAX_TSV_BYTES
    }
}

fn scrub_telemetry_file(path: &Path) -> std::io::Result<usize> {
    // Held until the new content is in place: a row added in between would be lost.
    let mut f = loop {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let f = match opts.open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e),
        };
        f.lock()?;
        if !is_replaced(path, &f.metadata()?) {
            break f;
        }
    };
    let mut content = Vec::new();
    f.read_to_end(&mut content)?;
    let mut scrubbed = 0usize;
    let mut out: Vec<u8> = Vec::with_capacity(content.len());
    for raw_line in content.split_inclusive(|&b| b == b'\n') {
        let body = raw_line.strip_suffix(b"\n").unwrap_or(raw_line);
        let body = body.strip_suffix(b"\r").unwrap_or(body);
        let ending = &raw_line[body.len()..];
        let body = String::from_utf8_lossy(body);
        let mut cols: Vec<&str> = body.split('\t').collect();
        if let Some(&caller_proj) = cols.get(7) {
            let rewritten = match caller_proj.split_once(':') {
                Some((caller, proj)) if !is_hashed_or_safe_proj(proj) => {
                    let clean_caller = sanitize_field(caller, 32, false, "term");
                    Some(format!("{clean_caller}:{}", hash_workspace_tag(proj)))
                }
                None if !is_hashed_or_safe_proj(caller_proj) => {
                    Some(format!("term:{}", hash_workspace_tag(caller_proj)))
                }
                _ => None,
            };
            if let Some(new_tag) = rewritten {
                scrubbed += 1;
                cols[7] = new_tag.as_str();
                out.extend_from_slice(cols.join("\t").as_bytes());
                out.extend_from_slice(ending);
                continue;
            }
        }
        out.extend_from_slice(raw_line);
    }
    if scrubbed > 0 {
        #[cfg(unix)]
        write_private_file(path, &out)?;
        #[cfg(not(unix))]
        {
            use std::io::Seek as _;
            f.rewind()?;
            f.set_len(0)?;
            f.write_all(&out)?;
            f.sync_all()?;
        }
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
    }
    Ok(scrubbed)
}

pub(crate) fn scrub_telemetry_paths(paths: &[&Path]) -> std::io::Result<usize> {
    let mut total = 0usize;
    for &p in paths {
        total += scrub_telemetry_file(p)?;
    }
    Ok(total)
}

/// Scrub any existing plaintext `<agent>:<workspace>` basenames in `events.tsv` and `events.tsv.1`
/// into `<agent>:ws-<fnv1a_32_hex>` atomically (`0600`), returning the number of scrubbed rows.
pub fn scrub_telemetry_logs() -> std::io::Result<usize> {
    let primary = telemetry_events_path();
    let rotated = primary.with_extension("tsv.1");
    // In this order, so that a log moved aside meanwhile is scrubbed already.
    scrub_telemetry_paths(&[primary.as_path(), rotated.as_path()])
}

pub fn append_private_tsv(path: &Path, line: &[u8]) {
    let open = || {
        let mut opts = OpenOptions::new();
        // Windows only locks what can be read or written anywhere.
        opts.create(true).read(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
        }
        opts.open(path)
    };
    // Again whenever the log was moved aside or rewritten between opening and locking it.
    for _ in 0..8 {
        let mut f = match open() {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let Some(parent) = path.parent() else { return };
                if ensure_private_dir(parent).is_err() {
                    return;
                }
                let Ok(f) = open() else { return };
                f
            }
            Err(_) => return,
        };
        if lock_briefly(&f)
            && let Ok(meta) = f.metadata()
        {
            if is_replaced(path, &meta) {
                continue;
            }
            if meta.len() >= MAX_TSV_BYTES && fs::rename(path, path.with_extension("tsv.1")).is_ok()
            {
                continue;
            }
        }
        let _ = f.write_all(line);
        return;
    }
}

/// Lock `f`, unless somebody holds on to it: no command may hang over its telemetry.
fn lock_briefly(f: &fs::File) -> bool {
    for _ in 0..200 {
        match f.try_lock() {
            Ok(()) => return true,
            Err(fs::TryLockError::WouldBlock) => {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            Err(fs::TryLockError::Error(_)) => return false,
        }
    }
    false
}

/// Record a single privacy-safe telemetry row with explicit CPU/RSS metrics.
pub fn record_event_with_metrics(
    tool: &str,
    mode: &str,
    elapsed_us: u64,
    cpu_us: u64,
    rss_kb: u64,
    result_count: u64,
    cwd: Option<&Path>,
) {
    if !is_telemetry_enabled() {
        return;
    }
    let epoch_ms = now_epoch_ms();
    let tag = detect_caller_project_tag_for(cwd);
    let line = format!(
        "{epoch_ms}\t{}\t{}\t{elapsed_us}\t{cpu_us}\t{rss_kb}\t{result_count}\t{tag}\n",
        sanitize_field(tool, 32, false, "zf"),
        sanitize_field(mode, 64, true, "unknown"),
    );
    append_private_tsv(&telemetry_events_path(), line.as_bytes());
}

/// Record a single privacy-safe telemetry row if local telemetry is enabled.
pub fn record_event_with_cwd(
    tool: &str,
    mode: &str,
    elapsed_us: u64,
    result_count: u64,
    cwd: Option<&Path>,
) {
    if !is_telemetry_enabled() {
        return;
    }
    let (cpu_us, rss_kb) = current_rusage();
    record_event_with_metrics(tool, mode, elapsed_us, cpu_us, rss_kb, result_count, cwd);
}

pub fn record_event(tool: &str, mode: &str, elapsed_us: u64, result_count: u64) {
    record_event_with_cwd(tool, mode, elapsed_us, result_count, None);
}

/// Conservative baseline wall-clock cost (`µs`) of the stock unindexed command replaced by ZenFind.
/// Nothing is saved where the disk was walked after all.
fn conservative_baseline_us(tool: &str, mode: &str) -> u64 {
    if mode.starts_with("passthrough") || mode == "direct_walk" || mode == "daemon_settled_walk" {
        return 0;
    }
    match tool {
        "find" => 85_000,
        "plocate" | "locate" => 18_000,
        "fd" | "fdfind" | "zfd" => 35_000,
        "zf" if mode.contains("stats") => 250_000,
        "zf" if mode.contains("tree") => 25_000,
        _ => 25_000,
    }
}

fn percentile_u64(sorted: &[u64], num: usize, den: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    sorted[(sorted.len().saturating_sub(1) * num) / den]
}

fn is_ide_poll_project(proj: &str) -> bool {
    const CURSOR_H: u32 = fnv1a_32(b".cursor");
    const CLAUDE_H: u32 = fnv1a_32(b".claude");
    const CODEX_H: u32 = fnv1a_32(b".codex");
    const GROK_H: u32 = fnv1a_32(b".grok");
    const OPENCODE_H: u32 = fnv1a_32(b".opencode");
    const VSCODE_H: u32 = fnv1a_32(b".vscode");

    if matches!(
        proj,
        ".cursor" | ".claude" | ".codex" | ".grok" | ".opencode" | ".vscode"
    ) {
        return true;
    }
    proj.strip_prefix("ws-")
        .filter(|hex| hex.len() == 8)
        .and_then(|hex| u32::from_str_radix(hex, 16).ok())
        .is_some_and(|h| {
            matches!(
                h,
                CURSOR_H | CLAUDE_H | CODEX_H | GROK_H | OPENCODE_H | VSCODE_H
            )
        })
}

/// Parse a `--since` window string (`"all"`, `"15m"`, `"1h"`, `"6h"`, `"24h"`, `"7d"`, `"30s"`)
/// into a millisecond lookback duration (`Ok(None)` = all recorded events).
pub fn parse_since_duration_ms(raw: &str) -> Result<Option<u64>, String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s == "all" {
        return Ok(None);
    }
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let num: u64 = s[..split].parse().map_err(|_| {
        format!("invalid `--since` window '{raw}' (try `1h`, `6h`, `24h`, `7d`, or `all`)")
    })?;
    let mult_ms: u64 = match &s[split..] {
        "ms" => 1,
        "s" | "sec" | "secs" => 1_000,
        "" | "m" | "min" | "mins" => 60_000,
        "h" | "hr" | "hrs" | "hour" | "hours" => 3_600_000,
        "d" | "day" | "days" => 86_400_000,
        "w" | "wk" | "wks" | "week" | "weeks" => 7 * 86_400_000,
        _ => {
            return Err(format!(
                "invalid `--since` unit in '{raw}' (use s, m, h, d, w, or `all`)"
            ));
        }
    };
    Ok(Some(num.saturating_mul(mult_ms)))
}

#[derive(Default, serde::Serialize)]
pub struct GainSummary {
    pub telemetry_enabled: bool,
    pub window: String,
    pub total_events: u64,
    pub accelerated_calls: u64,
    pub passthrough_calls: u64,
    pub organic_accelerated: u64,
    pub organic_passthrough: u64,
    pub ide_poll_calls: u64,
    pub total_elapsed_ms: f64,
    pub estimated_saved_sec: f64,
    pub p50_ms: f64,
    pub p90_ms: f64,
    pub p99_ms: f64,
    pub organic_p50_ms: f64,
    pub measured_passthrough_count: u64,
    pub measured_passthrough_p50_ms: f64,
    pub median_rss_mib: f64,
    pub max_rss_mib: f64,
    pub recent_1h_events: u64,
    pub recent_1h_hit_pct: Option<f64>,
    pub recent_1h_p50_ms: Option<f64>,
    pub by_tool: BTreeMap<String, u64>,
    pub accelerated_by_tool: BTreeMap<String, u64>,
    pub by_caller: BTreeMap<String, u64>,
    pub passthrough_reasons: BTreeMap<String, u64>,
}

/// Maximum plausible single-shot CLI/shim RSS (`4 GiB`); filters legacy pre-`VmHWM` rows where
/// Linux `getrusage(RUSAGE_SELF).ru_maxrss` inherited a 20+ GiB parent browser/IDE footprint.
const MAX_PLAUSIBLE_CLIENT_RSS_KIB: u64 = 4 * 1024 * 1024;

pub fn compute_gain_summary() -> GainSummary {
    compute_gain_summary_for_window(None, "all")
}

pub fn compute_gain_summary_for_window(lookback_ms: Option<u64>, label: &str) -> GainSummary {
    let ev = telemetry_events_path();
    let rotated = ev.with_extension("tsv.1");
    compute_gain_from_paths(&[rotated.as_path(), ev.as_path()], lookback_ms, label)
}

/// Binary-search a large `events.tsv` (`> 512 KiB`) to a safe lower-bound byte offset near
/// `target_ms`, keeping `zf --gain --since 15m` sub-millisecond even on full 8 MiB logs.
fn seek_near_cutoff(file: &mut fs::File, file_len: u64, target_ms: u128) -> u64 {
    use std::io::{Seek, SeekFrom};
    if target_ms == 0 || file_len <= TAIL_SEEK_MIN_FILE_BYTES {
        let _ = file.seek(SeekFrom::Start(0));
        return 0;
    }
    // Allow 5s slack for concurrent append ordering, plus a 32 KiB tail cushion.
    let threshold = target_ms.saturating_sub(5_000);
    let mut lo = 0u64;
    let mut hi = file_len;
    let mut probe = [0u8; 512];
    while hi.saturating_sub(lo) > 64 * 1024 {
        let mid = lo + (hi - lo) / 2;
        if file.seek(SeekFrom::Start(mid)).is_err() {
            let _ = file.seek(SeekFrom::Start(0));
            return 0;
        }
        let n = file.read(&mut probe).unwrap_or(0);
        if n == 0 {
            hi = mid;
            continue;
        }
        let slice = &probe[..n];
        let line_start = if mid == 0 {
            0
        } else {
            match slice.iter().position(|&b| b == b'\n') {
                Some(nl) if nl + 1 < n => nl + 1,
                _ => {
                    hi = mid;
                    continue;
                }
            }
        };
        let rest = &slice[line_start..];
        let tab = rest.iter().position(|&b| b == b'\t').unwrap_or(0);
        let ts = std::str::from_utf8(&rest[..tab])
            .ok()
            .and_then(|s| s.parse::<u128>().ok());
        match ts {
            Some(row_ts) if row_ts < threshold => lo = mid,
            _ => hi = mid,
        }
    }
    let start = lo.saturating_sub(32 * 1024);
    if file.seek(SeekFrom::Start(start)).is_err() {
        let _ = file.seek(SeekFrom::Start(0));
        return 0;
    }
    start
}

fn compute_gain_from_paths(paths: &[&Path], lookback_ms: Option<u64>, label: &str) -> GainSummary {
    let mut sum = GainSummary {
        telemetry_enabled: is_telemetry_enabled(),
        window: label.to_string(),
        ..GainSummary::default()
    };
    let now_ms = now_epoch_ms();
    let cutoff_ms = lookback_ms.map(|lb| now_ms.saturating_sub(lb as u128));
    let one_hour_cutoff_ms = now_ms.saturating_sub(3_600_000);

    let mut latencies: Vec<u64> = Vec::new();
    let mut organic_latencies: Vec<u64> = Vec::new();
    let mut passthrough_latencies: Vec<u64> = Vec::new();
    let mut recent_1h_latencies: Vec<u64> = Vec::new();
    let mut recent_1h_accel: u64 = 0;
    let mut rsses: Vec<u64> = Vec::new();
    let mut total_elapsed_us: u128 = 0;
    let mut saved_us: u128 = 0;

    #[inline]
    fn bump_count(map: &mut std::collections::BTreeMap<String, u64>, key: &str) {
        if let Some(v) = map.get_mut(key) {
            *v += 1;
        } else {
            map.insert(key.to_string(), 1);
        }
    }

    let min_needed_ms = cutoff_ms.map_or(0, |c| c.min(one_hour_cutoff_ms));

    let mut line_buf: Vec<u8> = Vec::with_capacity(256);
    for path in paths {
        let file_meta = fs::metadata(path).ok();
        if min_needed_ms > 0
            && let Some(ref meta) = file_meta
            && let Ok(mtime) = meta.modified()
            && mtime
                .duration_since(UNIX_EPOCH)
                .is_ok_and(|d| d.as_millis() + 2_000 < min_needed_ms)
        {
            continue;
        }
        let Ok(mut file) = fs::File::open(path) else {
            continue;
        };
        // There a row being added would end the reading.
        #[cfg(windows)]
        let _ = file.lock_shared();
        let file_len = file_meta
            .map(|m| m.len())
            .or_else(|| file.metadata().ok().map(|m| m.len()))
            .unwrap_or(0);
        let start_off = seek_near_cutoff(&mut file, file_len, min_needed_ms);
        use std::io::BufRead as _;
        let mut reader = std::io::BufReader::with_capacity(64 * 1024, file);
        if start_off > 0 {
            line_buf.clear();
            let _ = reader.read_until(b'\n', &mut line_buf);
        }
        loop {
            line_buf.clear();
            if !matches!(reader.read_until(b'\n', &mut line_buf), Ok(1..)) {
                break;
            }
            // A row that got garbled is no reason to leave out those after it.
            let Ok(line) = std::str::from_utf8(&line_buf) else {
                continue;
            };
            let line = line.trim_end_matches(['\r', '\n']);
            let mut cols = line.split('\t');
            let Some(ts_str) = cols.next() else { continue };
            let ts_ms = ts_str.parse::<u128>().unwrap_or(0);
            let Some(tool) = cols.next() else { continue };
            let Some(mode) = cols.next() else { continue };
            let elapsed_us = cols.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            let cpu_us = cols.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            let rss_kb = cols.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            let _count = cols.next();
            let caller_proj = cols.next().unwrap_or("term:root");
            let (caller, proj) = caller_proj.split_once(':').unwrap_or((caller_proj, "root"));

            let is_passthrough = mode.starts_with("passthrough");
            if ts_ms >= one_hour_cutoff_ms {
                sum.recent_1h_events += 1;
                if !is_passthrough {
                    recent_1h_accel += 1;
                    recent_1h_latencies.push(elapsed_us);
                }
            }
            if let Some(cut) = cutoff_ms
                && ts_ms < cut
            {
                continue;
            }

            sum.total_events += 1;
            bump_count(&mut sum.by_tool, tool);
            bump_count(&mut sum.by_caller, caller);

            let ide_poll = is_ide_poll_project(proj);
            if ide_poll {
                sum.ide_poll_calls += 1;
            }

            if is_passthrough {
                sum.passthrough_calls += 1;
                if !ide_poll {
                    sum.organic_passthrough += 1;
                }
                let reason = mode.strip_prefix("passthrough:").unwrap_or("other");
                bump_count(&mut sum.passthrough_reasons, reason);
                if elapsed_us > 0 {
                    passthrough_latencies.push(elapsed_us);
                }
            } else {
                sum.accelerated_calls += 1;
                if !ide_poll {
                    sum.organic_accelerated += 1;
                    organic_latencies.push(elapsed_us);
                }
                bump_count(&mut sum.accelerated_by_tool, tool);
                total_elapsed_us += elapsed_us as u128;
                latencies.push(elapsed_us);
                let inherited_rss_spike = cpu_us < 10_000 && rss_kb > 262_144;
                if rss_kb > 0 && rss_kb <= MAX_PLAUSIBLE_CLIENT_RSS_KIB && !inherited_rss_spike {
                    rsses.push(rss_kb);
                }
                let base = conservative_baseline_us(tool, mode);
                if base > elapsed_us {
                    saved_us += (base - elapsed_us) as u128;
                }
            }
        }
    }

    latencies.sort_unstable();
    organic_latencies.sort_unstable();
    passthrough_latencies.sort_unstable();
    recent_1h_latencies.sort_unstable();
    rsses.sort_unstable();

    let pct_ms = |v: &[u64], p: usize| percentile_u64(v, p, 100) as f64 / 1_000.0;
    sum.total_elapsed_ms = total_elapsed_us as f64 / 1_000.0;
    sum.estimated_saved_sec = saved_us as f64 / 1_000_000.0;
    sum.p50_ms = pct_ms(&latencies, 50);
    sum.p90_ms = pct_ms(&latencies, 90);
    sum.p99_ms = pct_ms(&latencies, 99);
    sum.organic_p50_ms = pct_ms(&organic_latencies, 50);
    sum.measured_passthrough_count = passthrough_latencies.len() as u64;
    sum.measured_passthrough_p50_ms = pct_ms(&passthrough_latencies, 50);
    sum.median_rss_mib = percentile_u64(&rsses, 50, 100) as f64 / 1_024.0;
    sum.max_rss_mib = rsses.last().copied().unwrap_or(0) as f64 / 1_024.0;
    if sum.recent_1h_events > 0 {
        sum.recent_1h_hit_pct =
            Some((recent_1h_accel as f64 * 100.0) / sum.recent_1h_events as f64);
        if !recent_1h_latencies.is_empty() {
            sum.recent_1h_p50_ms = Some(pct_ms(&recent_1h_latencies, 50));
        }
    }
    sum
}

pub fn render_gain_report(as_json: bool) -> String {
    render_gain_report_since(as_json, None).unwrap_or_else(|e| e)
}

pub fn render_gain_report_since(as_json: bool, since_spec: Option<&str>) -> Result<String, String> {
    use std::fmt::Write as _;
    let (lookback_ms, label) = match since_spec {
        Some(raw) => (parse_since_duration_ms(raw)?, raw.trim()),
        None => (None, "all"),
    };
    let s = compute_gain_summary_for_window(lookback_ms, label);
    if as_json {
        return Ok(serde_json::to_string_pretty(&s).unwrap_or_else(|_| "{}".into()));
    }
    let mut out = String::new();
    let win_suffix = if lookback_ms.is_some() {
        format!(", window: last {label}")
    } else {
        String::new()
    };
    let status = if s.telemetry_enabled {
        "ENABLED"
    } else {
        "DISABLED — run `zf --telemetry on` to record"
    };
    let _ = writeln!(out, "ZenFind Gain Report (telemetry: {status}{win_suffix})");
    let hit_pct = if s.total_events > 0 {
        (s.accelerated_calls as f64 * 100.0) / s.total_events as f64
    } else {
        0.0
    };
    let _ = writeln!(
        out,
        "  Events:       {} total ({} accelerated [{hit_pct:.1}%], {} safe system passthroughs)",
        format_count(s.total_events),
        format_count(s.accelerated_calls),
        format_count(s.passthrough_calls)
    );
    if lookback_ms.is_none()
        && let Some(r_pct) = s.recent_1h_hit_pct
    {
        let r_p50 = s
            .recent_1h_p50_ms
            .map(|ms| format!(", p50 {ms:.2} ms"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "  Last 1 hour:  {} calls ({r_pct:.1}% accelerated{r_p50})",
            format_count(s.recent_1h_events)
        );
    }
    let organic_total = s.organic_accelerated + s.organic_passthrough;
    if organic_total > 0 || s.ide_poll_calls > 0 {
        let _ = writeln!(
            out,
            "  Traffic mix:  {} organic project queries ({} accel, p50 {:.2} ms) | {} background IDE config polls",
            format_count(organic_total),
            format_count(s.organic_accelerated),
            s.organic_p50_ms,
            format_count(s.ide_poll_calls),
        );
    }
    if s.accelerated_calls > 0 {
        let _ = writeln!(
            out,
            "  Latency:      p50 {:.2} ms | p90 {:.2} ms | p99 {:.2} ms (client RSS {:.1} MiB median, {:.1} MiB peak)",
            s.p50_ms, s.p90_ms, s.p99_ms, s.median_rss_mib, s.max_rss_mib
        );
        if s.measured_passthrough_count > 0 {
            let _ = writeln!(
                out,
                "  Fallback cost: {:.2} ms median across {} measured system passthroughs",
                s.measured_passthrough_p50_ms,
                format_count(s.measured_passthrough_count)
            );
        }
        let _ = writeln!(
            out,
            "  Time saved:   ~{:.1}s ({:.1} min) conservative wall-clock saved vs stock find/plocate/fd/du",
            s.estimated_saved_sec,
            s.estimated_saved_sec / 60.0
        );
    }
    if !s.by_tool.is_empty() {
        let tools: Vec<String> = s
            .by_tool
            .iter()
            .map(|(k, v)| {
                let acc = s.accelerated_by_tool.get(k).copied().unwrap_or(0);
                format!("{k}={v} ({acc} accel)")
            })
            .collect();
        let _ = writeln!(out, "  By command:   {}", tools.join(", "));
    }
    if !s.by_caller.is_empty() {
        let callers: Vec<String> = s
            .by_caller
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        let _ = writeln!(out, "  By caller:    {}", callers.join(", "));
    }
    if !s.passthrough_reasons.is_empty() {
        let mut reasons: Vec<(&String, &u64)> = s.passthrough_reasons.iter().collect();
        reasons.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        let top: Vec<String> = reasons
            .into_iter()
            .take(10)
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        let _ = writeln!(out, "  Passthroughs: {}", top.join(", "));
    }
    Ok(out.trim_end().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_roundtrip_and_gain_summary() {
        let dir = crate::TestScratchDir::new("test-telem", "gain");
        ensure_private_dir(&dir).unwrap();
        let ev = dir.join("events.tsv");
        let now_ms = now_epoch_ms();
        let rows = format!(
            "1700000000000\tfind\tdaemon_paths\t620\t400\t24354816\t18\tcursor:.cursor\n\
             {now_ms}\tfind\tdaemon_paths\t540\t350\t4200\t12\tgrok:ZenFind\n\
             {now_ms}\tplocate\tdaemon_paths\t480\t310\t4100\t5\tclaude:project-b\n\
             {now_ms}\tzf\tdaemon_query\t610\t500\t524288\t9\tgrok:ZenFind\n\
             {now_ms}\tfind\tpassthrough:prune_expr\t42000\t18000\t3800\t0\tcodex:project-c\n"
        );
        append_private_tsv(&ev, rows.as_bytes());
        let all = compute_gain_from_paths(&[ev.as_path()], None, "all");
        assert_eq!(all.total_events, 5);
        assert_eq!(all.accelerated_calls, 4);
        assert_eq!(all.passthrough_calls, 1);
        assert_eq!(all.ide_poll_calls, 1);
        assert_eq!(all.organic_accelerated, 3);
        assert_eq!(all.measured_passthrough_count, 1);
        assert!((all.measured_passthrough_p50_ms - 42.0).abs() < 0.01);
        // Both legacy 23.8 GiB and sub-4 GiB low-CPU (512 MiB @ 0.5 ms CPU) inherited `ru_maxrss` artifacts are excluded!
        assert!(
            all.max_rss_mib < 10.0,
            "unexpected max_rss_mib={}",
            all.max_rss_mib
        );

        let recent = compute_gain_from_paths(&[ev.as_path()], Some(3_600_000), "1h");
        assert_eq!(recent.total_events, 4);
        assert_eq!(recent.ide_poll_calls, 0);

        let (_, hwm_kb) = current_rusage();
        assert!(hwm_kb > 0 && hwm_kb < MAX_PLAUSIBLE_CLIENT_RSS_KIB);
        assert_eq!(parse_since_duration_ms("15m").unwrap(), Some(900_000));
        assert_eq!(parse_since_duration_ms("2h").unwrap(), Some(7_200_000));
        assert_eq!(parse_since_duration_ms("all").unwrap(), None);
    }

    #[test]
    fn garbled_rows_are_skipped_and_walking_the_disk_saves_nothing() {
        let dir = crate::TestScratchDir::new("test-telem", "garbled");
        let ev = dir.join("events.tsv");
        let row = |mode: &str| format!("1700000000000\tfind\t{mode}\t5000\t1\t1\t1\tterm:root\n");
        append_private_tsv(&ev, row("direct_walk").as_bytes());
        append_private_tsv(&ev, b"17\xff\xfe\tfind\tdaemon_paths\n");
        let walked = compute_gain_from_paths(&[ev.as_path()], None, "all");
        assert_eq!((walked.total_events, walked.accelerated_calls), (1, 1));
        assert_eq!(walked.estimated_saved_sec, 0.0);
        append_private_tsv(&ev, row("daemon_paths").as_bytes());
        let both = compute_gain_from_paths(&[ev.as_path()], None, "all");
        assert_eq!(both.total_events, 2);
        assert!((both.estimated_saved_sec - 0.08).abs() < 1e-9);
    }

    #[test]
    fn rows_added_during_a_scrub_or_a_rotation_are_kept() {
        let dir = crate::TestScratchDir::new("test-telem", "scrub_race");
        ensure_private_dir(&dir).unwrap();
        let ev = dir.join("events.tsv");
        let plain = "1700000000000\tzf\tdaemon_query\t1\t1\t1\t1\tgrok:SecretProject\n";
        const EACH: usize = 60;
        std::thread::scope(|s| {
            let writers: Vec<_> = (0..4)
                .map(|_| {
                    s.spawn(|| (0..EACH).for_each(|_| append_private_tsv(&ev, plain.as_bytes())))
                })
                .collect();
            while !writers.iter().all(|w| w.is_finished()) {
                scrub_telemetry_file(&ev).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        });
        scrub_telemetry_file(&ev).unwrap();
        let all = fs::read_to_string(&ev).unwrap();
        assert_eq!(all.lines().count(), 4 * EACH);
        assert!(!all.contains("SecretProject"));

        let full = OpenOptions::new().write(true).open(&ev).unwrap();
        full.set_len(MAX_TSV_BYTES).unwrap();
        drop(full);
        append_private_tsv(&ev, plain.as_bytes());
        assert_eq!(fs::read_to_string(&ev).unwrap(), plain);
        let aside = fs::metadata(ev.with_extension("tsv.1")).unwrap();
        assert_eq!(aside.len(), MAX_TSV_BYTES);
    }

    #[test]
    fn workspace_tag_hashes_basenames_and_scrubs_existing_logs_atomically() {
        let dir = crate::TestScratchDir::new("test-telem", "privacy_scrub");
        let tag = detect_caller_project_tag_for(Some(Path::new("/work/SecretClientAlpha")));
        assert!(
            !tag.contains("SecretClientAlpha"),
            "plaintext leaked: {tag}"
        );
        let (_, proj) = tag.split_once(':').unwrap();
        assert_eq!(proj, hash_workspace_tag("SecretClientAlpha"));
        assert!(is_hashed_or_safe_proj(proj));
        assert!(detect_caller_project_tag_for(Some(Path::new("/"))).ends_with(":root"));

        let ev = dir.join("events.tsv");
        let ev1 = dir.join("events.tsv.1");
        let now_ms = now_epoch_ms();
        let raw_ev = format!(
            "{now_ms}\tzf\tdaemon_query\t400\t200\t4096\t5\tgrok:SecretClientAlpha\n\
             {now_ms}\tfind\tdaemon_paths\t300\t150\t4096\t2\tcursor:.cursor\n\
             {now_ms}\tzf\tdaemon_query\t350\t180\t4096\t1\tterm:root\n"
        );
        let raw_ev1 = "1700000000000\tzf\tdaemon_query\t500\t250\t4096\t3\tclaude:PrivateRepo\n";
        fs::write(&ev, raw_ev).unwrap();
        fs::write(&ev1, raw_ev1).unwrap();

        let scrubbed = scrub_telemetry_paths(&[ev1.as_path(), ev.as_path()]).unwrap();
        assert_eq!(scrubbed, 3);
        // Idempotent second pass scrubs 0 rows.
        assert_eq!(
            scrub_telemetry_paths(&[ev1.as_path(), ev.as_path()]).unwrap(),
            0
        );

        let after_ev = fs::read_to_string(&ev).unwrap();
        let after_ev1 = fs::read_to_string(&ev1).unwrap();
        assert!(!after_ev.contains("SecretClientAlpha"));
        assert!(!after_ev.contains(":.cursor"));
        assert!(!after_ev1.contains("PrivateRepo"));
        // Hashed `.cursor` still classifies as an IDE poll call!
        let summary = compute_gain_from_paths(&[ev.as_path()], None, "all");
        assert_eq!(summary.total_events, 3);
        assert_eq!(summary.ide_poll_calls, 1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&ev).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&ev1).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn tail_seek_skips_old_rows_on_large_events_tsv() {
        let dir = crate::TestScratchDir::new("test-telem", "tail_seek");
        let ev = dir.join("events.tsv");
        let now_ms = now_epoch_ms();
        let old_base = now_ms.saturating_sub(86_400_000 * 3);
        let mut buf = String::with_capacity(1_200_000);
        for i in 0..16_000u64 {
            use std::fmt::Write as _;
            let ts = old_base + u128::from(i) * 100;
            let _ = writeln!(
                buf,
                "{ts}\tfind\tdaemon_paths\t510\t300\t4200\t10\tgrok:ws-deadbeef"
            );
        }
        for i in 0..7u64 {
            use std::fmt::Write as _;
            let ts = now_ms.saturating_sub(60_000) + u128::from(i) * 1_000;
            let _ = writeln!(
                buf,
                "{ts}\tzf\tdaemon_query\t420\t220\t4100\t4\tgrok:ws-cafebabe"
            );
        }
        assert!(buf.len() as u64 > TAIL_SEEK_MIN_FILE_BYTES);
        append_private_tsv(&ev, buf.as_bytes());

        let t0 = std::time::Instant::now();
        let s = compute_gain_from_paths(&[ev.as_path()], Some(900_000), "15m");
        let elapsed = t0.elapsed();
        assert_eq!(s.total_events, 7);
        assert_eq!(s.accelerated_calls, 7);
        assert!(
            elapsed.as_millis() < 50,
            "expected fast tail-seek, took {elapsed:?}"
        );
    }
}
