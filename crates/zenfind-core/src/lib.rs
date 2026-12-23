pub mod btrfs;
pub mod format;
pub mod index;
pub mod paths;
pub mod protocol;
pub mod query;
pub mod scanner;
pub mod search;
pub mod simd;
pub mod stats;
pub mod telemetry;
pub mod tree;
pub mod watcher;
pub mod zengrep;

/// Cap the global Rayon thread pool (keeps daemon memory & DRAM bandwidth lean on high-SMT CPUs).
pub fn configure_thread_pool(max_threads: usize) {
    let n = std::thread::available_parallelism()
        .map(|p| p.get().clamp(2, max_threads.max(2)))
        .unwrap_or(8);
    let _ = rayon::ThreadPoolBuilder::new()
        .num_threads(n)
        .build_global();
}

/// Escape a field for RFC 4180 CSV output while neutralizing spreadsheet formula injection.
pub fn csv_escape(s: &str) -> String {
    let trimmed = s.trim_start_matches([' ', '\t', '\r', '\n']);
    let formula_risk = trimmed.starts_with(['=', '+', '-', '@']) || s.starts_with(['\t', '\r']);
    let guarded = if formula_risk {
        std::borrow::Cow::Owned(format!("'{s}"))
    } else {
        std::borrow::Cow::Borrowed(s)
    };
    if guarded.contains([',', '"', '\n', '\r']) || formula_risk {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded.into_owned()
    }
}

/// Fast check for any ASCII C0 (`0x00..=0x1f`), DEL (`0x7f`), raw 8-bit C1 (`0x80..=0x9f`),
/// or UTF-8 encoded C1 (`U+0080..=U+009F`, i.e. `0xC2 0x80..=0x9F`) terminal control sequence.
#[inline]
pub fn has_tty_control_bytes(raw: &[u8]) -> bool {
    let mut i = 0usize;
    while i < raw.len() {
        let b = raw[i];
        if b < 0x20 || b == 0x7f || (0x80..=0x9f).contains(&b) {
            return true;
        }
        if b == 0xc2 && i + 1 < raw.len() && (0x80..=0x9f).contains(&raw[i + 1]) {
            return true;
        }
        i += 1;
    }
    false
}

/// Escapes ASCII/C1 terminal control sequences (`\x00..\x1f`, `\x7f`, `\x80..\x9f`, `U+0080..U+009F`)
/// when writing filenames to an interactive TTY, keeping non-TTY pipes 100% byte-exact.
pub fn escape_tty_str(s: &str) -> std::borrow::Cow<'_, str> {
    if !has_tty_control_bytes(s.as_bytes()) && !s.chars().any(char::is_control) {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x1b' => out.push_str("\\e"),
            c if c.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Escapes raw path bytes safely for interactive terminal display.
pub fn escape_tty_bytes(raw: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    if !has_tty_control_bytes(raw) {
        return std::borrow::Cow::Borrowed(raw);
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        return match escape_tty_str(s) {
            std::borrow::Cow::Borrowed(b) => std::borrow::Cow::Borrowed(b.as_bytes()),
            std::borrow::Cow::Owned(o) => std::borrow::Cow::Owned(o.into_bytes()),
        };
    }
    let mut out = Vec::with_capacity(raw.len() + 8);
    for &b in raw {
        match b {
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x1b => out.extend_from_slice(b"\\e"),
            0x20..=0x7e => out.push(b),
            _ => {
                let hex = format!("\\x{b:02x}");
                out.extend_from_slice(hex.as_bytes());
            }
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Human-friendly byte formatter (e.g. `1.4 MB`, `842 B`).
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else if val >= 100.0 {
        format!("{val:.0} {}", UNITS[idx])
    } else {
        format!("{val:.1} {}", UNITS[idx])
    }
}

/// Format Unix epoch seconds into `YYYY-MM-DD HH:MM` (local time via `localtime_r`).
pub fn format_timestamp(epoch_sec: i64) -> String {
    if epoch_sec <= 0 {
        return "—".into();
    }
    #[allow(deprecated)]
    let t = epoch_sec as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let res = unsafe { libc::localtime_r(&t, &mut tm) };
    if res.is_null() {
        return "—".into();
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min
    )
}

/// Format a compact relative age string (`12s ago`, `4m ago`, `3h ago`, `2d ago`).
pub fn format_relative_age(epoch_sec: i64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if epoch_sec <= 0 || now <= 0 {
        return "—".into();
    }
    let diff = now.saturating_sub(epoch_sec);
    if diff < 60 {
        format!("{diff}s ago")
    } else if diff < 3600 {
        format!("{}m ago", diff / 60)
    } else if diff < 86_400 {
        format!("{}h ago", diff / 3600)
    } else if diff < 30 * 86_400 {
        format!("{}d ago", diff / 86_400)
    } else {
        format_timestamp(epoch_sec)
    }
}

/// Format a count with comma thousands separators (`8,121,649`).
pub fn format_count(n: u64) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}
