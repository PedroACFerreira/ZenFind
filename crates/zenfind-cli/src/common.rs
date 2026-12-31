//! Shared output streaming, EPIPE handling, shell completions, and argument helpers for `zf`, `zfd`, and `zf-shim`.

use std::borrow::Cow;
use std::ffi::OsString;
use std::io::{self, BufWriter, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use zenfind_core::index::MmapIndex;
use zenfind_core::paths::{bytes_is_under_root, preferred_index_path, preferred_socket_path};
use zenfind_core::protocol::{DaemonStatus, RawStream, Request, Response, send_request};
use zenfind_core::search::read_hits;
use zenfind_core::{csv_escape, format_bytes, format_count, format_timestamp};

#[inline]
pub fn is_broken_pipe(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::BrokenPipe
}

/// Ignore `SIGPIPE` so downstream pipes (`| head -n 5`) yield clean `EPIPE` exit 0.
pub fn install_sigpipe_ignore() {
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

/// Escape double quotes inside a ZenFind quoted token (`"` -> `""`).
#[inline]
pub fn escape_query_quotes(s: &str) -> String {
    if s.contains('"') {
        s.replace('"', "\"\"")
    } else {
        s.to_string()
    }
}

/// The query term `field:"value"`.
pub fn quoted(field: &str, value: &str) -> String {
    format!("{field}:\"{}\"", escape_query_quotes(value))
}

/// The query term for entries at most (`<=`) or at least (`>=`) `d` levels below a folder at depth `base`.
/// Past the deepest level the index records it also covers entries `find` would leave out; see
/// [`exact_depth_term`].
pub fn depth_term(op: &str, base: usize, d: usize) -> String {
    format!("depth:{op}{}", base.saturating_add(d).min(255))
}

/// [`depth_term`], or `None` when the index cannot answer it: it stores every depth above 254 as 255.
pub fn exact_depth_term(op: &str, base: usize, d: usize) -> Option<String> {
    base.checked_add(d)
        .filter(|&level| level <= 254)
        .map(|_| depth_term(op, base, d))
}

/// A query matching any one of `terms`.
pub fn one_of(terms: &[impl AsRef<str>]) -> String {
    let terms: Vec<&str> = terms.iter().map(AsRef::as_ref).collect();
    match terms[..] {
        [one] => one.to_string(),
        _ => format!("<{}>", terms.join(" | ")),
    }
}

/// True for match-all patterns (`*`, `.*`, `.`, `.+`, `**`) that must NOT bypass umbrella root guards.
pub fn is_trivial_pattern(pat: &str) -> bool {
    let t = pat.trim();
    t.is_empty()
        || matches!(
            t,
            "*" | "**" | "." | ".*" | ".+" | "^" | "$" | "^$" | "^.*$" | "?"
        )
        || t.bytes().all(|b| b == b'*' || b == b'?')
}

/// Single-`statx` directory check (`Ok(())` if `p` is an existing directory, `Err(true)` if it exists
/// as a non-directory, `Err(false)` if missing/inaccessible).
#[inline]
pub fn check_existing_dir(p: &Path) -> Result<(), bool> {
    match std::fs::metadata(p) {
        Ok(m) if m.is_dir() => Ok(()),
        Ok(_) => Err(true),
        Err(_) => Err(false),
    }
}

pub fn resolve_existing_dir(raw: &str) -> Result<PathBuf, String> {
    let abs = resolve_abs_cwd(raw);
    match check_existing_dir(&abs) {
        Ok(()) => Ok(abs),
        Err(true) => Err(format!("path is not a directory: '{raw}'")),
        Err(false) => Err(format!("directory does not exist: '{raw}'")),
    }
}

pub fn query_daemon_status(sock: &Path, timeout: Duration) -> Option<DaemonStatus> {
    match send_request(sock, &Request::Status, timeout) {
        Ok(Response::Status(st)) => Some(st),
        _ => None,
    }
}

/// Emit a concise stderr warning if any directory in `dirs` is excluded or outside ZenFind's indexed roots.
pub fn warn_if_unindexed(prog: &str, dirs: &[PathBuf]) -> bool {
    if dirs.is_empty() {
        return false;
    }
    let (excluded, dirs): (Vec<&PathBuf>, Vec<&PathBuf>) = dirs
        .iter()
        .partition(|d| zenfind_core::scanner::is_excluded_path(&d.to_string_lossy()));
    for dir in &excluded {
        eprintln!(
            "{prog}: warning: directory '{}' is excluded from ZenFind's index (virtual/runtime filesystem)",
            dir.display()
        );
    }
    let mut any_unindexed = !excluded.is_empty();
    let roots: Vec<String> =
        if let Some(st) = query_daemon_status(&preferred_socket_path(), Duration::from_secs(1)) {
            st.roots.into_iter().map(|r| r.path).collect()
        } else if let Ok(idx) = MmapIndex::open(&preferred_index_path()) {
            idx.roots.into_iter().map(|r| r.path).collect()
        } else {
            return any_unindexed;
        };
    if roots.is_empty() {
        return any_unindexed;
    }
    fn as_root(s: &str) -> &[u8] {
        match s.trim_end_matches('/').as_bytes() {
            b"" => b"/",
            b => b,
        }
    }
    for dir in dirs {
        let ds = dir.to_string_lossy();
        let db = as_root(&ds);
        let covered = roots.iter().any(|r| {
            let rb = as_root(r);
            bytes_is_under_root(db, rb) || bytes_is_under_root(rb, db)
        });
        if !covered {
            eprintln!(
                "{prog}: warning: directory '{}' is outside ZenFind's indexed roots (check `zf --status`)",
                dir.display()
            );
            any_unindexed = true;
        }
    }
    any_unindexed
}

pub fn os_args_to_str(raw: &[OsString]) -> Result<Vec<&str>, &'static str> {
    raw.iter().map(|os| os.to_str().ok_or("non_utf8")).collect()
}

#[inline]
pub fn next_str<'a>(
    args: &'a [&'a str],
    i: &mut usize,
    err: &'static str,
) -> Result<&'a str, &'static str> {
    *i += 1;
    args.get(*i).copied().ok_or(err)
}

#[inline]
pub fn take_short_str<'a>(
    cur: &'a str,
    j: usize,
    args: &'a [&'a str],
    i: &mut usize,
    allow_eq: bool,
    err: &'static str,
) -> Result<&'a str, &'static str> {
    let tail = &cur[j + 1..];
    if !tail.is_empty() {
        Ok(if allow_eq {
            tail.strip_prefix('=').unwrap_or(tail)
        } else {
            tail
        })
    } else {
        next_str(args, i, err)
    }
}

pub fn dir_slash_prefix(p: &Path) -> String {
    format!("{}/", p.to_string_lossy().trim_end_matches('/'))
}

/// Enforce umbrella-root sweep caps shared by `zfd` and `zf find`.
/// Returns `Err(guard_message)` when an unconstrained full-root sweep (`-n 0` / `--count`) is refused.
pub fn resolve_guarded_limit(
    umbrella_dir: Option<&Path>,
    allow_root: bool,
    has_narrowing: bool,
    max_results: Option<usize>,
    unbounded_count: bool,
    narrowed_umbrella_cap: usize,
) -> Result<usize, String> {
    if let Some(u) = umbrella_dir
        && !allow_root
        && !has_narrowing
        && (unbounded_count || max_results == Some(0))
    {
        return Err(format!(
            "[zenfind guard] refusing unconstrained full-root sweep on `{}` (pass a pattern, -e EXT, or --allow-root)",
            u.display()
        ));
    }
    if unbounded_count {
        return Ok(0);
    }
    if let Some(n) = max_results {
        return Ok(if n == 0 { usize::MAX / 2 } else { n });
    }
    if let Some(u) = umbrella_dir
        && !allow_root
    {
        let cap = if has_narrowing {
            narrowed_umbrella_cap
        } else {
            500
        };
        eprintln!(
            "[zenfind guard] capped broad query on `{}` at {cap} cached results (pass --allow-root or -n N to override)",
            u.display()
        );
        return Ok(cap);
    }
    Ok(5_000)
}

pub fn write_buffered_stdout_done(
    f: impl FnOnce(&mut BufWriter<io::StdoutLock<'_>>) -> io::Result<()>,
) -> io::Result<bool> {
    let stdout = io::stdout();
    let mut out = BufWriter::with_capacity(64 * 1024, stdout.lock());
    match f(&mut out).and_then(|()| out.flush()) {
        Ok(()) => Ok(true),
        Err(e) if is_broken_pipe(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

pub fn write_buffered_stdout(
    f: impl FnOnce(&mut BufWriter<io::StdoutLock<'_>>) -> io::Result<()>,
) -> io::Result<()> {
    write_buffered_stdout_done(f).map(|_| ())
}

#[macro_export]
macro_rules! write_json_pretty {
    ($val:expr) => {
        $crate::common::write_buffered_stdout(|out| {
            ::serde_json::to_writer_pretty(&mut *out, $val).map_err(::std::io::Error::other)?;
            ::std::io::Write::write_all(out, b"\n")
        })
    };
}

/// Stream a `SearchResponse`-shaped pretty JSON document directly from `RawStream` chunks via
/// `BufWriter`, keeping O(1) RAM regardless of match count while preserving exact `SearchResponse` output.
pub fn write_streaming_json(resp: RawStream<'_>) -> io::Result<()> {
    let mut hit_buf: Vec<u8> = Vec::with_capacity(512);
    write_buffered_stdout(|out| {
        writeln!(
            out,
            "{{\n  \"total_matches\": {},\n  \"elapsed_us\": {},\n  \"indexed_total\": {},",
            resp.total_matches, resp.elapsed_us, resp.indexed_total
        )?;
        write!(out, "  \"hits\": [")?;
        let mut first = true;
        for chunk in resp.chunks {
            for hit in read_hits(&chunk?) {
                let hit = hit?;
                if first {
                    out.write_all(b"\n    ")?;
                    first = false;
                } else {
                    out.write_all(b",\n    ")?;
                }
                hit_buf.clear();
                serde_json::to_writer_pretty(&mut hit_buf, &hit).map_err(io::Error::other)?;
                let mut start = 0usize;
                for nl in memchr::memchr_iter(b'\n', &hit_buf) {
                    out.write_all(&hit_buf[start..=nl])?;
                    out.write_all(b"    ")?;
                    start = nl + 1;
                }
                out.write_all(&hit_buf[start..])?;
            }
        }
        if first {
            out.write_all(b"]\n}\n")
        } else {
            out.write_all(b"\n  ]\n}\n")
        }
    })
}

#[macro_export]
macro_rules! write_jsonl_line {
    ($out:expr, $val:expr) => {{
        ::serde_json::to_writer(&mut *$out, $val).map_err(::std::io::Error::other)?;
        ::std::io::Write::write_all($out, b"\n")
    }};
}

/// Write multi-line text to stdout, escaping terminal control bytes line-by-line when connected to a TTY.
pub fn write_tty_safe_str(s: &str) -> io::Result<()> {
    let escape_tty = io::stdout().is_terminal()
        && (zenfind_core::has_tty_control_bytes(s.as_bytes())
            || s.chars().any(|c| c != '\n' && c.is_control()));
    write_buffered_stdout(|out| {
        if !escape_tty {
            return out.write_all(s.as_bytes());
        }
        for line in s.split_inclusive('\n') {
            let (body, nl) = line.strip_suffix('\n').map_or((line, ""), |b| (b, "\n"));
            write!(out, "{}{nl}", zenfind_core::escape_tty_str(body))?;
        }
        Ok(())
    })
}

#[inline]
fn replace_nul_bytes(chunk: &mut [u8], end: u8) {
    let (blocks, tail) = chunk.as_chunks_mut::<64>();
    for blk in blocks {
        for b in blk {
            *b = if *b == 0 { end } else { *b };
        }
    }
    for b in tail {
        if *b == 0 {
            *b = end;
        }
    }
}

/// Write raw OS-byte paths to stdout as their chunks arrive, with clean `EPIPE` exit-0 behavior.
/// Neutralizes terminal escape sequences when stdout is an interactive TTY (leaving pipes & `-0` raw).
/// Returns `Ok(true)` if all items were written, `Ok(false)` if downstream closed the pipe early.
pub fn write_raw_paths(
    chunks: impl Iterator<Item = io::Result<Vec<u8>>>,
    strip_prefix: Option<&[u8]>,
    print0: bool,
) -> io::Result<bool> {
    let escape_tty = !print0 && io::stdout().is_terminal();
    let end = if print0 { 0 } else { b'\n' };

    #[cfg(unix)]
    if !escape_tty {
        // Hold `StdoutLock` (flushing any prior buffered output) and write directly to `STDOUT_FILENO`
        // to bypass `std::io::Stdout`'s internal `LineWriter` (`memrchr(b'\n')` + split syscalls).
        let stdout = io::stdout();
        let mut guard = stdout.lock();
        if let Err(e) = guard.flush() {
            return if is_broken_pipe(&e) {
                Ok(false)
            } else {
                Err(e)
            };
        }
        // SAFETY: `STDOUT_FILENO` is open for the process lifetime and kept borrowed under `guard`
        // without closing on drop (`ManuallyDrop`).
        let mut raw_out = std::mem::ManuallyDrop::new(unsafe {
            <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(libc::STDOUT_FILENO)
        });
        let mut compact: Vec<u8> = Vec::new();
        let res = (|| -> io::Result<()> {
            for chunk in chunks {
                let mut chunk = chunk?;
                if strip_prefix.is_none() {
                    if !print0 {
                        replace_nul_bytes(&mut chunk, end);
                    }
                    Write::write_all(&mut *raw_out, &chunk)?;
                    continue;
                }
                if let Some(body) = chunk.strip_suffix(&[0]) {
                    compact.clear();
                    compact.reserve(chunk.len().saturating_sub(compact.capacity()));
                    let mut start = 0usize;
                    for nul in memchr::memchr_iter(0, body) {
                        let p = &body[start..nul];
                        let p = strip_prefix.and_then(|pr| p.strip_prefix(pr)).unwrap_or(p);
                        compact.extend_from_slice(p);
                        compact.push(end);
                        start = nul + 1;
                    }
                    let p = &body[start..];
                    let p = strip_prefix.and_then(|pr| p.strip_prefix(pr)).unwrap_or(p);
                    compact.extend_from_slice(p);
                    compact.push(end);
                    Write::write_all(&mut *raw_out, &compact)?;
                }
            }
            Ok(())
        })();
        return match res {
            Ok(()) => Ok(true),
            Err(e) if is_broken_pipe(&e) => Ok(false),
            Err(e) => Err(e),
        };
    }

    let mut compact: Vec<u8> = Vec::new();
    write_buffered_stdout_done(|out| {
        for chunk in chunks {
            let mut chunk = chunk?;
            let has_ctrl = escape_tty && zenfind_core::has_tty_control_bytes(&chunk);
            if strip_prefix.is_none() && !has_ctrl {
                if !print0 {
                    replace_nul_bytes(&mut chunk, end);
                }
                out.write_all(&chunk)?;
                continue;
            }
            if let Some(body) = chunk.strip_suffix(&[0]) {
                if !has_ctrl {
                    compact.clear();
                    compact.reserve(chunk.len().saturating_sub(compact.capacity()));
                    let mut start = 0usize;
                    for nul in memchr::memchr_iter(0, body) {
                        let p = &body[start..nul];
                        let p = strip_prefix.and_then(|pr| p.strip_prefix(pr)).unwrap_or(p);
                        compact.extend_from_slice(p);
                        compact.push(end);
                        start = nul + 1;
                    }
                    let p = &body[start..];
                    let p = strip_prefix.and_then(|pr| p.strip_prefix(pr)).unwrap_or(p);
                    compact.extend_from_slice(p);
                    compact.push(end);
                    out.write_all(&compact)?;
                } else {
                    for p in body.split(|&b| b == 0) {
                        let p = strip_prefix.and_then(|pr| p.strip_prefix(pr)).unwrap_or(p);
                        out.write_all(&zenfind_core::escape_tty_bytes(p))?;
                        out.write_all(&[end])?;
                    }
                }
            }
        }
        Ok(())
    })
}

#[inline]
pub fn maybe_escape_tty(s: &str, escape_tty: bool) -> Cow<'_, str> {
    if escape_tty {
        zenfind_core::escape_tty_str(s)
    } else {
        Cow::Borrowed(s)
    }
}

#[inline]
pub fn display_hit_path<'a>(
    path: &'a str,
    strip_prefix: Option<&str>,
    escape_tty: bool,
) -> Cow<'a, str> {
    let raw = strip_prefix
        .and_then(|p| path.strip_prefix(p))
        .unwrap_or(path);
    maybe_escape_tty(raw, escape_tty)
}

/// Tell the user that a default cap, not `-n`, cut the listing short.
pub fn note_capped(tag: &str, shown: u64, total: u64) {
    if total > shown {
        eprintln!(
            "[{tag}] showing {} of {} matches (pass -n N or narrow query)",
            format_count(shown),
            format_count(total)
        );
    }
}

/// Days from 1970-01-01 to a date of the Gregorian calendar.
pub(crate) fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Proleptic Gregorian `(year, month, day)` for `z` days from 1970-01-01.
#[cfg(unix)]
pub(crate) fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + i64::from(m <= 2), m, d)
}

/// `YYYY-MM-DD HH:MM` for a local time in seconds since 1970, from 0000-03-01 to the end of year 9999.
fn civil_minutes(local_sec: i64) -> [u8; 16] {
    const DIGITS: [[u8; 2]; 100] = {
        let (mut t, mut i) = ([[0u8; 2]; 100], 0);
        while i < 100 {
            t[i] = [b'0' + (i / 10) as u8, b'0' + (i % 10) as u8];
            i += 1;
        }
        t
    };
    // Howard Hinnant's `civil_from_days`, counting from 0000-03-01 so nothing is negative.
    let secs = (local_sec + 719_468 * 86_400) as u64;
    let (days, minute) = (secs / 86_400, secs % 86_400 / 60);
    let (era, doe) = (days / 146_097, days % 146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let next_year = u64::from(mp >= 10);
    let month = mp + 3 - 12 * next_year;
    let year = era * 400 + yoe + next_year;
    let mut out = *b"0000-00-00 00:00";
    for (at, v) in [
        (0, year / 100),
        (2, year % 100),
        (5, month),
        (8, day),
        (11, minute / 60),
        (14, minute % 60),
    ] {
        out[at..at + 2].copy_from_slice(&DIGITS[v as usize]);
    }
    out
}

/// Seconds that local time is ahead of UTC at `t`.
#[cfg(unix)]
fn utc_offset(t: i64) -> Option<i64> {
    #[allow(deprecated)]
    let raw = t as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&raw, &mut tm) }.is_null() {
        return None;
    }
    let days = days_from_civil(
        i64::from(tm.tm_year) + 1900,
        i64::from(tm.tm_mon) + 1,
        i64::from(tm.tm_mday),
    );
    let secs = i64::from(tm.tm_hour) * 3_600 + i64::from(tm.tm_min) * 60 + i64::from(tm.tm_sec);
    Some(days * 86_400 + secs - t)
}

#[cfg(not(unix))]
fn utc_offset(_: i64) -> Option<i64> {
    None
}

/// Writes what [`format_timestamp`] returns, but asks the C library, which takes a lock, only for the
/// UTC offset of each time slot it meets.
pub struct TimestampWriter {
    /// Slot number and its offset; `None` if that changes within the slot.
    slots: [(i64, Option<i64>); 256],
}

impl Default for TimestampWriter {
    fn default() -> Self {
        Self {
            slots: [(-1, None); 256],
        }
    }
}

impl TimestampWriter {
    /// About 4.5 hours. Time zones change at any second, not just on the hour, so a slot counts as
    /// uniform only if both of its ends agree; no zone changes twice within one.
    const SLOT_BITS: u32 = 14;
    /// Start of the last day whose year has four digits in every time zone.
    const LAST_FAST: i64 = 253_402_214_400;

    pub fn write(&mut self, out: &mut impl Write, epoch_sec: i64) -> io::Result<()> {
        if (1..Self::LAST_FAST).contains(&epoch_sec) {
            let key = epoch_sec >> Self::SLOT_BITS;
            let slot = &mut self.slots[(key & 255) as usize];
            if slot.0 != key {
                let first = key << Self::SLOT_BITS;
                let last = first + (1 << Self::SLOT_BITS) - 1;
                let offset = utc_offset(first);
                *slot = (key, offset.filter(|_| offset == utc_offset(last)));
            }
            if let Some(offset) = slot.1 {
                return out.write_all(&civil_minutes(epoch_sec + offset));
            }
        }
        out.write_all(format_timestamp(epoch_sec).as_bytes())
    }
}

/// Write `Encoding::Hits` chunks as JSONL, CSV, or long format as they arrive, with clean `EPIPE` handling.
pub fn write_rich_hits(
    chunks: impl Iterator<Item = io::Result<Vec<u8>>>,
    strip_prefix: Option<&str>,
    jsonl: bool,
    csv: bool,
) -> io::Result<bool> {
    let escape_tty = io::stdout().is_terminal();
    let mut stamps = TimestampWriter::default();
    write_buffered_stdout_done(|out| {
        if csv {
            writeln!(out, "Name,Folder,Path,Size,Modified,Type")?;
        }
        for chunk in chunks {
            for hit in read_hits(&chunk?) {
                let hit = hit?;
                if jsonl {
                    crate::write_jsonl_line!(out, &hit)?;
                } else if csv {
                    write!(
                        out,
                        "{},{},{},{},",
                        csv_escape(&maybe_escape_tty(hit.name, escape_tty)),
                        csv_escape(&maybe_escape_tty(hit.parent, escape_tty)),
                        csv_escape(&maybe_escape_tty(hit.path, escape_tty)),
                        hit.size,
                    )?;
                    stamps.write(out, hit.mtime_sec)?;
                    writeln!(out, ",{}", if hit.is_dir { "Folder" } else { "File" })?;
                } else {
                    let sz = if hit.is_dir {
                        Cow::Borrowed("<DIR>")
                    } else {
                        Cow::Owned(format_bytes(hit.size))
                    };
                    write!(out, "{sz:>9}  ")?;
                    stamps.write(out, hit.mtime_sec)?;
                    let path = display_hit_path(hit.path, strip_prefix, escape_tty);
                    writeln!(out, "  {path}")?;
                }
            }
        }
        Ok(())
    })
}

pub fn write_line_safe(line: &str) -> io::Result<()> {
    match writeln!(io::stdout().lock(), "{line}") {
        Ok(()) => Ok(()),
        Err(e) if is_broken_pipe(&e) => Ok(()),
        Err(e) => Err(e),
    }
}

fn flag_names(spec: &str) -> impl Iterator<Item = &str> {
    spec.trim_end_matches('=')
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn parse_help_options(help: &str, extra_flags: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some((_, sec)) = help.split_once("OPTIONS:\n") {
        for line in sec.lines() {
            let t = line.trim();
            if !t.starts_with('-') {
                break;
            }
            let parsed = match t.split_once('<') {
                Some((fl, rest)) if !fl.contains("  ") => rest
                    .split_once('>')
                    .map(|(_, d)| (format!("{}=", fl.trim()), d)),
                _ => t.split_once("  ").map(|(fl, d)| (fl.trim().to_string(), d)),
            };
            if let Some((spec, raw_desc)) = parsed {
                let desc = raw_desc.split(" (").next().unwrap_or("").trim().to_string();
                out.push((spec, desc));
            }
        }
    }
    out.extend(extra_flags.iter().map(|&(s, d)| (s.into(), d.into())));
    out
}

/// Table-driven `bash`/`zsh`/`fish` shell completion generator shared by `zf` and `zfd`.
pub fn print_shell_completions(
    bin: &str,
    shell: &str,
    help: &str,
    extra_flags: &[(&str, &str)],
    extra_subcommands: &str,
) -> io::Result<()> {
    let flags = parse_help_options(help, extra_flags);
    let extras_list: Vec<&str> = extra_subcommands.split_whitespace().collect();
    let (subcmds, prefixes): (Vec<&str>, Vec<&str>) =
        extras_list.iter().copied().partition(|s| !s.ends_with(':'));
    let (subs_s, pfxs_s) = (subcmds.join(" "), prefixes.join(" "));
    let script = match shell.to_ascii_lowercase().as_str() {
        "bash" => {
            let opts = flags
                .iter()
                .flat_map(|(s, _)| flag_names(s))
                .collect::<Vec<_>>()
                .join(" ");
            if extras_list.is_empty() {
                format!("complete -W \"{opts}\" {bin}")
            } else {
                let extras = extras_list.join(" ");
                format!(
                    "_{bin}_completions() {{\n  local cur=\"${{COMP_WORDS[COMP_CWORD]}}\"\n  if [[ \"${{cur}}\" == -* ]]; then\n    COMPREPLY=( $(compgen -W \"{opts}\" -- \"${{cur}}\") )\n  elif [[ ${{COMP_CWORD}} -eq 1 ]]; then\n    COMPREPLY=( $(compgen -W \"{extras}\" -- \"${{cur}}\") )\n  else\n    COMPREPLY=( $(compgen -W \"{pfxs_s}\" -- \"${{cur}}\") )\n  fi\n  [[ ${{#COMPREPLY[@]}} -eq 1 && \"${{COMPREPLY[0]}}\" == *: ]] && compopt -o nospace 2>/dev/null\n}}\ncomplete -F _{bin}_completions {bin}"
                )
            }
        }
        "zsh" => {
            let opts = flags
                .iter()
                .flat_map(|(spec, desc)| {
                    let sfx = if spec.ends_with('=') { ":value:" } else { "" };
                    let clean: String = desc
                        .chars()
                        .filter(|&c| !matches!(c, '\'' | '[' | ']'))
                        .collect();
                    flag_names(spec)
                        .map(move |n| format!("'{n}[{clean}]{sfx}'"))
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
                .join(" ");
            if extras_list.is_empty() {
                format!("#compdef {bin}\n_arguments '*:pattern:_files' {opts}")
            } else {
                format!(
                    "#compdef {bin}\n_{bin}() {{\n  local -a subcmds=({subs_s}) prefixes=({pfxs_s})\n  _arguments -C '1: :->cmd' '*: :->args' {opts}\n  case $state in\n    cmd) compadd -a subcmds; compadd -S '' -a prefixes ;;\n    args) compadd -S '' -a prefixes ;;\n  esac\n}}\n_{bin} \"$@\""
                )
            }
        }
        "fish" => {
            use std::fmt::Write as _;
            let mut lines = Vec::with_capacity(flags.len() + 2);
            if !subcmds.is_empty() {
                lines.push(format!(
                    "complete -c {bin} -f -n '__fish_use_subcommand' -a '{subs_s}'"
                ));
            }
            if !prefixes.is_empty() {
                lines.push(format!("complete -c {bin} -f -a '{pfxs_s}'"));
            }
            for (spec, desc) in &flags {
                let mut line = format!("complete -c {bin}");
                for n in flag_names(spec) {
                    if let Some(l) = n.strip_prefix("--") {
                        let _ = write!(line, " -l {l}");
                    } else if let Some(s) = n.strip_prefix('-') {
                        let _ = write!(line, " -s {s}");
                    }
                }
                if spec.ends_with('=') {
                    line.push_str(" -r");
                }
                let _ = write!(line, " -d '{}'", desc.replace('\'', ""));
                lines.push(line);
            }
            lines.join("\n")
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported shell '{shell}' (use bash, zsh, or fish)"),
            ));
        }
    };
    write_line_safe(&script)
}

pub fn resolve_abs_from(base: &Path, p: &str) -> PathBuf {
    let pb = PathBuf::from(p);
    let joined = if pb.is_absolute() { pb } else { base.join(pb) };
    zenfind_core::paths::canonicalize(&joined).unwrap_or(joined)
}

pub fn resolve_abs_cwd(p: &str) -> PathBuf {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    resolve_abs_from(&cwd, p)
}

const IEC_UNITS: &[(&str, u64)] = &[
    ("kib", 1 << 10),
    ("ki", 1 << 10),
    ("mib", 1 << 20),
    ("mi", 1 << 20),
    ("gib", 1 << 30),
    ("gi", 1 << 30),
    ("tib", 1 << 40),
    ("ti", 1 << 40),
];
/// `b` comes last: it also ends every two-letter unit.
const SI_UNITS: &[(&str, u64)] = &[
    ("kb", 1_000),
    ("k", 1_000),
    ("mb", 1_000_000),
    ("m", 1_000_000),
    ("gb", 1_000_000_000),
    ("g", 1_000_000_000),
    ("tb", 1_000_000_000_000),
    ("t", 1_000_000_000_000),
    ("b", 1),
];
const FIND_UNITS: &[(&str, u64)] = &[
    ("c", 1),
    ("w", 2),
    ("b", 512),
    ("k", 1 << 10),
    ("M", 1 << 20),
    ("G", 1 << 30),
];

fn split_unit<'a>(s: &'a str, units: &[(&str, u64)]) -> Option<(&'a str, u64)> {
    units
        .iter()
        .find_map(|&(suffix, bytes)| Some((s.strip_suffix(suffix)?, bytes)))
}

pub fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// A numeric test's leading `+` or `-` (`=` when there is none) and the rest.
pub fn split_sign(s: &str) -> (char, &str) {
    match s.as_bytes().first() {
        Some(b'+') => ('+', &s[1..]),
        Some(b'-') => ('-', &s[1..]),
        _ => ('=', s),
    }
}

/// A `find -size` argument as sign, count and unit in bytes; a bare count is in 512-byte blocks.
pub fn split_find_size(spec: &str) -> Option<(char, u64, u64)> {
    let (sign, body) = split_sign(spec);
    let (num, unit) = split_unit(body, FIND_UNITS).unwrap_or((body, 512));
    let n = num.parse().ok().filter(|_| is_digits(num))?;
    Some((sign, n, unit))
}

pub fn normalize_size_spec(spec: &str) -> String {
    let (sign, body) = split_sign(spec.trim());
    let op = match sign {
        '+' => ">",
        '-' => "<",
        _ => "",
    };
    if let Some(num) = body.strip_suffix('c').filter(|n| is_digits(n)) {
        format!("{op}{num}b")
    } else if let Some(num) = body.strip_suffix('w')
        && let Ok(n) = num.parse::<u64>()
    {
        format!("{op}{}b", n.saturating_mul(2))
    } else if let Some((num, unit)) = split_unit(&body.to_ascii_lowercase(), IEC_UNITS)
        && let Ok(n) = num.trim().parse::<u64>()
    {
        format!("{op}{}b", n.saturating_mul(unit))
    } else {
        format!("{op}{body}")
    }
}

/// `fd`-compatible size normalizer: SI decimal suffixes (`k`/`kb` = 1000, `m`/`mb` = 10^6,
/// `g`/`gb` = 10^9, `t`/`tb` = 10^12) and IEC binary suffixes (`ki`/`kib` = 1024, etc.).
pub fn normalize_fd_size_spec(spec: &str) -> String {
    let (sign, body) = split_sign(spec.trim());
    let op = match sign {
        '+' => ">=",
        '-' => "<=",
        _ => "",
    };
    let low = body.trim().to_ascii_lowercase();
    let split = split_unit(&low, IEC_UNITS)
        .or_else(|| split_unit(&low, SI_UNITS))
        .or_else(|| is_digits(&low).then_some((&low, 1)));
    match split.and_then(|(num, unit)| Some((num.trim().parse::<u64>().ok()?, unit))) {
        Some((n, unit)) => format!("{op}{}b", n.saturating_mul(unit)),
        None => format!("{op}{body}"),
    }
}

/// POSIX / GNU `find -size` normalizer matching GNU `find` 4.10 `ceil(size / unit)` semantics:
/// `c` = 1, `w` = 2, `b` or bare = 512, `k` = 1024, `M` = 1048576, `G` = 1073741824.
pub fn parse_find_size(spec: &str) -> String {
    const NOTHING: &str = "1b..0b";
    let Some((sign, n, unit)) = split_find_size(spec.trim()) else {
        return normalize_size_spec(spec);
    };
    match (sign, n) {
        ('+', _) => n
            .checked_mul(unit)
            .map_or_else(|| NOTHING.into(), |v| format!(">{v}b")),
        ('-', 0) => NOTHING.into(),
        ('-', 1) | (_, 0) => "0b".into(),
        ('-', _) => format!("0b..{}b", (n - 1).saturating_mul(unit)),
        _ => {
            let Some(lo) = (n - 1).checked_mul(unit).and_then(|v| v.checked_add(1)) else {
                return NOTHING.into();
            };
            let hi = n.saturating_mul(unit);
            if lo == hi {
                format!("{hi}b")
            } else {
                format!("{lo}b..{hi}b")
            }
        }
    }
}

fn looks_like_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 10
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
}

pub fn normalize_changed_within(spec: &str) -> String {
    let low = spec.trim().to_ascii_lowercase();
    let named = matches!(&*low, "today" | "yesterday" | "week" | "month" | "year");
    if named || low.starts_with("past") || low.starts_with(['>', '<']) {
        low
    } else if looks_like_iso_date(&low) {
        format!(">={}", low.replacen(' ', "t", 1))
    } else {
        format!("past{low}")
    }
}

pub fn normalize_changed_before(spec: &str) -> String {
    let low = spec.trim().to_ascii_lowercase();
    if low.starts_with("before") || low.starts_with('<') {
        low
    } else if looks_like_iso_date(&low) {
        format!("<{}", low.replacen(' ', "t", 1))
    } else {
        format!("before{low}")
    }
}

pub fn require_next<'a>(args: &'a [String], i: &mut usize, bin: &str, flag: &str) -> &'a str {
    if *i + 1 >= args.len() {
        eprintln!("{bin}: option `{flag}` requires a value");
        std::process::exit(2);
    }
    *i += 1;
    &args[*i]
}

pub fn parse_flag_num<T: FromStr>(bin: &str, flag: &str, val: &str) -> T {
    val.parse::<T>().unwrap_or_else(|_| {
        eprintln!("{bin}: invalid numeric value for {flag}: '{val}'");
        std::process::exit(2);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn depths_the_index_cannot_tell_apart_have_no_exact_term() {
        assert_eq!(
            exact_depth_term("<=", 250, 4).as_deref(),
            Some("depth:<=254")
        );
        assert_eq!(exact_depth_term("<=", 250, 5), None);
        assert_eq!(exact_depth_term(">=", 3, usize::MAX), None);
    }

    /// Runs itself once per time zone, since a process reads `TZ` only once.
    #[test]
    #[cfg(unix)]
    fn cached_timestamps_equal_localtime_across_time_zone_changes() {
        const CHILD: &str = "ZF_TEST_TIMESTAMP_ZONE";
        if std::env::var_os(CHILD).is_none() {
            // Changes on the half hour, at 00:44:30 UTC, by 15 minutes, by a whole day, and leap seconds.
            let zones = "America/New_York Australia/Lord_Howe Africa/Monrovia Asia/Kathmandu \
                Pacific/Apia America/Sao_Paulo Africa/Casablanca right/Europe/London UTC";
            for tz in zones.split_whitespace() {
                let name =
                    "common::tests::cached_timestamps_equal_localtime_across_time_zone_changes";
                let out = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", name])
                    .env("TZ", tz)
                    .env(CHILD, tz)
                    .output()
                    .unwrap();
                let text = String::from_utf8_lossy(&out.stdout);
                assert!(
                    out.status.success() && text.contains("1 passed"),
                    "{tz}: {text}"
                );
            }
            return;
        }
        let mut stamps = TimestampWriter::default();
        let mut check = |t: i64| {
            let mut got = Vec::new();
            stamps.write(&mut got, t).unwrap();
            assert_eq!(String::from_utf8(got).unwrap(), format_timestamp(t), "{t}");
        };
        let edges = [
            i64::MIN,
            -86_400,
            -1,
            0,
            1,
            59,
            951_782_399,
            951_782_400,
            951_868_800,
            4_107_542_399,
            4_107_542_400,
            TimestampWriter::LAST_FAST - 1,
            TimestampWriter::LAST_FAST,
            253_402_300_800,
            i64::MAX,
        ];
        edges.into_iter().for_each(&mut check);
        const STEP: i64 = 6 * 3_600 + 7;
        let mut before = utc_offset(1);
        for t in (1..2_300_000_000).step_by(STEP as usize) {
            check(t);
            let now = utc_offset(t);
            if now != before {
                let (mut lo, mut hi) = (t - STEP, t);
                while hi - lo > 1 {
                    let mid = lo + (hi - lo) / 2;
                    *(if utc_offset(mid) == before {
                        &mut lo
                    } else {
                        &mut hi
                    }) = mid;
                }
                (hi - 90..hi + 90).for_each(&mut check);
                before = now;
            }
        }
    }

    #[test]
    fn find_size_handles_blocks_bytes_words_and_binary_units() {
        assert_eq!(parse_find_size("+10"), ">5120b");
        assert_eq!(parse_find_size("+10b"), ">5120b");
        assert_eq!(parse_find_size("-4b"), "0b..1536b");
        assert_eq!(parse_find_size("-8k"), "0b..7168b");
        assert_eq!(parse_find_size("-1M"), "0b");
        assert_eq!(parse_find_size("1M"), "1b..1048576b");
        assert_eq!(parse_find_size("2"), "513b..1024b");
        assert_eq!(parse_find_size("-0"), "1b..0b");
        assert_eq!(parse_find_size("0"), "0b");
        assert_eq!(parse_find_size("100c"), "100b");
        assert_eq!(parse_find_size("+10c"), ">10b");
        assert_eq!(parse_find_size("+5w"), ">10b");
        assert_eq!(parse_find_size("+2M"), ">2097152b");
        assert_eq!(parse_find_size("1G"), "1b..1073741824b");
    }
}
