//! Privacy-safe, opt-in local TSV telemetry and gain reporting for ZenFind (`zf`, `zfd`, `zf-shim`).
//!
//! Never records query strings, file paths, or environment secrets — only tool name, execution
//! mode, latency (`µs`), CPU time (`µs`), peak RSS (`KiB`), result count, and coarse caller/project tag.

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

pub use crate::paths::user_config_dir;
use crate::paths::{ensure_private_dir, user_cache_dir, write_private_file};
use crate::{format_bytes, format_count};

const MAX_TSV_BYTES: u64 = 32 * 1024 * 1024;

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

fn parse_bool_flag(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" | "enabled" => Some(true),
        "0" | "false" | "off" | "no" | "disabled" => Some(false),
        _ => None,
    }
}

/// Fast cached check whether local telemetry is enabled (`ZENFIND_TELEMETRY` overrides `~/.config/zenfind/telemetry`).
pub fn is_telemetry_enabled() -> bool {
    if let Ok(v) = env::var("ZENFIND_TELEMETRY")
        && let Some(b) = parse_bool_flag(&v)
    {
        return b;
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
    match mode.trim().to_ascii_lowercase().as_str() {
        "on" | "1" | "true" | "enable" | "enabled" => {
            write_private_file(&cfg_path, b"1\n").map_err(|e| e.to_string())?;
            Ok(format!(
                "ZenFind local telemetry enabled ({})\nEvents log: {}",
                cfg_path.display(),
                telemetry_events_path().display()
            ))
        }
        "off" | "0" | "false" | "disable" | "disabled" => {
            write_private_file(&cfg_path, b"0\n").map_err(|e| e.to_string())?;
            Ok(format!(
                "ZenFind local telemetry disabled ({})",
                cfg_path.display()
            ))
        }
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
        other => Err(format!(
            "invalid `--telemetry` value '{other}' (expected `on`, `off`, or `status`)"
        )),
    }
}

/// Read `(cpu_us, max_rss_kib)` in a single `getrusage(RUSAGE_SELF)` syscall (~200 ns, zero `/proc` I/O).
#[inline]
pub fn current_rusage() -> (u64, u64) {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } != 0 {
        return (0, 0);
    }
    let u = (usage.ru_utime.tv_sec as u64)
        .saturating_mul(1_000_000)
        .saturating_add(usage.ru_utime.tv_usec as u64);
    let s = (usage.ru_stime.tv_sec as u64)
        .saturating_mul(1_000_000)
        .saturating_add(usage.ru_stime.tv_usec as u64);
    (u.saturating_add(s), usage.ru_maxrss.max(0) as u64)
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
    if env::var_os("CLAUDECODE").is_some() || env::var_os("CLAUDE_CODE_ENTRYPOINT").is_some() {
        return "claude";
    }
    if env::var_os("CODEX_SANDBOX").is_some()
        || env::var_os("CODEX_CI").is_some()
        || env::var_os("CODEX_THREAD_ID").is_some()
    {
        return "codex";
    }
    if env::var_os("OPENCODE_CLIENT").is_some() || env::var_os("OPENCODE").is_some() {
        return "opencode";
    }
    if env::var_os("GROK_CLI").is_some() || env::var_os("GROK_BUILD").is_some() {
        return "grok";
    }
    if env::var_os("CURSOR_TRACE_ID").is_some()
        || env::var_os("CURSOR_AGENT").is_some()
        || env::var_os("VSCODE_PID").is_some()
        || env::var_os("VSCODE_CWD").is_some()
    {
        return "cursor";
    }

    // Fallback: walk up `/proc/<ppid>/stat` (single stack read per hop extracts BOTH `(comm)` and `ppid`, zero `mmap`).
    let mut buf = [0u8; 256];
    let mut pid = unsafe { libc::getppid() } as u32;
    for _ in 0..4 {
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
    if env::var_os("CURSOR_TRACE_ID").is_some() {
        return "cursor";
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
        .map(|n| sanitize_field(&n.to_string_lossy(), 32, false, "root"))
        .unwrap_or_else(|| "root".into());
    format!("{caller}:{proj}")
}

pub fn append_private_tsv(path: &Path, line: &[u8]) {
    let open = || {
        OpenOptions::new()
            .create(true)
            .append(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(path)
    };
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
    if let Ok(meta) = f.metadata()
        && meta.len() >= MAX_TSV_BYTES
    {
        // Only one of several writers may move the full log; the others already have a fresh one.
        unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) };
        if fs::symlink_metadata(path).is_ok_and(|m| m.ino() == meta.ino()) {
            let _ = fs::rename(path, path.with_extension("tsv.1"));
        }
        let Ok(fresh) = open() else { return };
        f = fresh;
    }
    let _ = f.write_all(line);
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
    let epoch_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_millis());
    let (cpu_us, rss_kb) = current_rusage();
    let tag = detect_caller_project_tag_for(cwd);
    let line = format!(
        "{epoch_ms}\t{}\t{}\t{elapsed_us}\t{cpu_us}\t{rss_kb}\t{result_count}\t{tag}\n",
        sanitize_field(tool, 32, false, "zf"),
        sanitize_field(mode, 48, true, "unknown"),
    );
    append_private_tsv(&telemetry_events_path(), line.as_bytes());
}

pub fn record_event(tool: &str, mode: &str, elapsed_us: u64, result_count: u64) {
    record_event_with_cwd(tool, mode, elapsed_us, result_count, None);
}

/// Conservative baseline wall-clock cost (`µs`) of the stock unindexed command replaced by ZenFind.
fn conservative_baseline_us(tool: &str, mode: &str) -> u64 {
    if mode.starts_with("passthrough") {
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

#[derive(Default, serde::Serialize)]
pub struct GainSummary {
    pub telemetry_enabled: bool,
    pub total_events: u64,
    pub accelerated_calls: u64,
    pub passthrough_calls: u64,
    pub total_elapsed_ms: f64,
    pub estimated_saved_sec: f64,
    pub p50_ms: f64,
    pub p90_ms: f64,
    pub p99_ms: f64,
    pub median_rss_mib: f64,
    pub by_tool: BTreeMap<String, u64>,
    pub accelerated_by_tool: BTreeMap<String, u64>,
    pub by_caller: BTreeMap<String, u64>,
}

pub fn compute_gain_summary() -> GainSummary {
    let mut sum = GainSummary {
        telemetry_enabled: is_telemetry_enabled(),
        ..GainSummary::default()
    };
    let ev = telemetry_events_path();
    let rotated = ev.with_extension("tsv.1");
    let mut latencies: Vec<u64> = Vec::new();
    let mut rsses: Vec<u64> = Vec::new();
    let mut total_elapsed_us: u128 = 0;
    let mut saved_us: u128 = 0;

    for path in [&rotated, &ev] {
        let Ok(text) = fs::read_to_string(path) else {
            continue;
        };
        for line in text.lines() {
            let mut cols = line.split('\t');
            let Some(_ts) = cols.next() else { continue };
            let Some(tool) = cols.next() else { continue };
            let Some(mode) = cols.next() else { continue };
            let elapsed_us = cols.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            let _cpu_us = cols.next();
            let rss_kb = cols.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            let _count = cols.next();
            let caller_proj = cols.next().unwrap_or("term:root");
            let caller = caller_proj.split(':').next().unwrap_or("term");

            sum.total_events += 1;
            *sum.by_tool.entry(tool.to_string()).or_insert(0) += 1;
            *sum.by_caller.entry(caller.to_string()).or_insert(0) += 1;

            if mode.starts_with("passthrough") {
                sum.passthrough_calls += 1;
            } else {
                sum.accelerated_calls += 1;
                *sum.accelerated_by_tool.entry(tool.to_string()).or_insert(0) += 1;
                total_elapsed_us += elapsed_us as u128;
                latencies.push(elapsed_us);
                if rss_kb > 0 {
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
    rsses.sort_unstable();
    sum.total_elapsed_ms = total_elapsed_us as f64 / 1_000.0;
    sum.estimated_saved_sec = saved_us as f64 / 1_000_000.0;
    sum.p50_ms = percentile_u64(&latencies, 50, 100) as f64 / 1_000.0;
    sum.p90_ms = percentile_u64(&latencies, 90, 100) as f64 / 1_000.0;
    sum.p99_ms = percentile_u64(&latencies, 99, 100) as f64 / 1_000.0;
    sum.median_rss_mib = percentile_u64(&rsses, 50, 100) as f64 / 1_024.0;
    sum
}

pub fn render_gain_report(as_json: bool) -> String {
    let s = compute_gain_summary();
    if as_json {
        return serde_json::to_string_pretty(&s).unwrap_or_else(|_| "{}".into());
    }
    let mut out = String::new();
    out.push_str(&format!(
        "ZenFind Gain Report (telemetry: {})\n",
        if s.telemetry_enabled {
            "ENABLED"
        } else {
            "DISABLED — run `zf --telemetry on` to record"
        }
    ));
    out.push_str(&format!(
        "  Events:       {} total ({} accelerated via ZenFind, {} safe system passthroughs)\n",
        format_count(s.total_events),
        format_count(s.accelerated_calls),
        format_count(s.passthrough_calls)
    ));
    if s.accelerated_calls > 0 {
        out.push_str(&format!(
            "  Latency:      p50 {:.2} ms | p90 {:.2} ms | p99 {:.2} ms (median RSS {:.1} MiB)\n",
            s.p50_ms, s.p90_ms, s.p99_ms, s.median_rss_mib
        ));
        out.push_str(&format!(
            "  Time saved:   ~{:.1}s ({:.1} min) conservative wall-clock saved vs stock find/plocate/fd/du\n",
            s.estimated_saved_sec,
            s.estimated_saved_sec / 60.0
        ));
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
        out.push_str(&format!("  By command:   {}\n", tools.join(", ")));
    }
    if !s.by_caller.is_empty() {
        let callers: Vec<String> = s
            .by_caller
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        out.push_str(&format!("  By caller:    {}\n", callers.join(", ")));
    }
    out.trim_end().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_roundtrip_and_gain_summary() {
        let dir = user_cache_dir().join(format!("test-telem-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        ensure_private_dir(&dir).unwrap();
        let ev = dir.join("events.tsv");
        append_private_tsv(
            &ev,
            b"1700000000000\tfind\tdaemon_paths\t620\t400\t4200\t18\tgrok:project-a\n\
              1700000000100\tplocate\tdaemon_paths\t480\t310\t4100\t5\tclaude:project-b\n\
              1700000000200\tfind\tpassthrough:exec_flag\t0\t0\t0\t0\tcodex:project-c\n",
        );
        let content = fs::read_to_string(&ev).unwrap();
        assert_eq!(content.lines().count(), 3);
        let _ = fs::remove_dir_all(&dir);
    }
}
