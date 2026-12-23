//! Shared output streaming, EPIPE handling, and argument helpers for `zf`, `zfd`, and `zf-shim`.

use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use zenfind_core::search::SearchHit;
use zenfind_core::{csv_escape, format_bytes, format_timestamp};

#[inline]
pub fn is_broken_pipe(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::BrokenPipe
}

/// Ignore `SIGPIPE` so downstream pipes (`| head -n 5`) yield clean `EPIPE` exit 0.
pub fn install_sigpipe_ignore() {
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

/// Write raw OS-byte paths to stdout as their chunks arrive, with clean `EPIPE` exit-0 behavior.
/// Neutralizes terminal escape sequences when stdout is an interactive TTY (leaving pipes & `-0` raw).
/// Returns `Ok(true)` if all items were written, `Ok(false)` if downstream closed the pipe early.
pub fn write_raw_paths(
    chunks: impl Iterator<Item = io::Result<Vec<u8>>>,
    strip_prefix: Option<&[u8]>,
    print0: bool,
) -> io::Result<bool> {
    use std::io::IsTerminal;
    let stdout = io::stdout();
    let escape_tty = !print0 && stdout.is_terminal();
    let mut out = BufWriter::with_capacity(64 * 1024, stdout.lock());
    let end = if print0 { 0 } else { b'\n' };
    for chunk in chunks {
        let mut chunk = chunk?;
        let has_ctrl = escape_tty && zenfind_core::has_tty_control_bytes(&chunk);
        let res = match (strip_prefix, has_ctrl) {
            (None, false) => {
                if !print0 {
                    for b in &mut chunk {
                        if *b == 0 {
                            *b = end;
                        }
                    }
                }
                out.write_all(&chunk)
            }
            (pfx, _) => chunk
                .strip_suffix(&[0])
                .into_iter()
                .flat_map(|c| c.split(|&b| b == 0))
                .try_for_each(|p| {
                    let body = match pfx {
                        Some(pr) => p.strip_prefix(pr).unwrap_or(p),
                        None => p,
                    };
                    if has_ctrl {
                        out.write_all(&zenfind_core::escape_tty_bytes(body))?;
                    } else {
                        out.write_all(body)?;
                    }
                    out.write_all(&[end])
                }),
        };
        if let Err(e) = res {
            return if is_broken_pipe(&e) {
                Ok(false)
            } else {
                Err(e)
            };
        }
    }
    match out.flush() {
        Ok(()) => Ok(true),
        Err(e) if is_broken_pipe(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Write rich `SearchHit` results as JSONL, CSV, or long format with clean `EPIPE` handling.
pub fn write_rich_hits(
    hits: &[SearchHit],
    strip_prefix: Option<&str>,
    jsonl: bool,
    csv: bool,
) -> io::Result<bool> {
    use std::io::IsTerminal;
    let stdout = io::stdout();
    let escape_tty = stdout.is_terminal();
    let mut out = BufWriter::with_capacity(64 * 1024, stdout.lock());
    let write_res: io::Result<()> = (|| {
        if jsonl {
            for hit in hits {
                serde_json::to_writer(&mut out, hit)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                out.write_all(b"\n")?;
            }
        } else if csv {
            writeln!(out, "Name,Folder,Path,Size,Modified,Type")?;
            for hit in hits {
                let name = if escape_tty {
                    zenfind_core::escape_tty_str(&hit.name)
                } else {
                    std::borrow::Cow::Borrowed(hit.name.as_str())
                };
                let parent = if escape_tty {
                    zenfind_core::escape_tty_str(&hit.parent)
                } else {
                    std::borrow::Cow::Borrowed(hit.parent.as_str())
                };
                let path = if escape_tty {
                    zenfind_core::escape_tty_str(&hit.path)
                } else {
                    std::borrow::Cow::Borrowed(hit.path.as_str())
                };
                writeln!(
                    out,
                    "{},{},{},{},{},{}",
                    csv_escape(&name),
                    csv_escape(&parent),
                    csv_escape(&path),
                    hit.size,
                    format_timestamp(hit.mtime_sec),
                    if hit.is_dir { "Folder" } else { "File" },
                )?;
            }
        } else {
            for hit in hits {
                let raw_disp = match strip_prefix {
                    Some(pfx) => hit.path.strip_prefix(pfx).unwrap_or(&hit.path),
                    None => hit.path.as_str(),
                };
                let disp = if escape_tty {
                    zenfind_core::escape_tty_str(raw_disp)
                } else {
                    std::borrow::Cow::Borrowed(raw_disp)
                };
                if hit.is_dir {
                    writeln!(
                        out,
                        "{:>9}  {}  {}",
                        "<DIR>",
                        format_timestamp(hit.mtime_sec),
                        disp
                    )?;
                } else {
                    writeln!(
                        out,
                        "{:>9}  {}  {}",
                        format_bytes(hit.size),
                        format_timestamp(hit.mtime_sec),
                        disp
                    )?;
                }
            }
        }
        out.flush()
    })();

    match write_res {
        Ok(()) => Ok(true),
        Err(e) if is_broken_pipe(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

pub fn write_line_safe(line: &str) -> io::Result<()> {
    let stdout = io::stdout();
    let mut lock = stdout.lock();
    match writeln!(lock, "{line}") {
        Ok(()) => Ok(()),
        Err(e) if is_broken_pipe(&e) => Ok(()),
        Err(e) => Err(e),
    }
}

pub fn resolve_abs_from(base: &Path, p: &str) -> PathBuf {
    let pb = PathBuf::from(p);
    let joined = if pb.is_absolute() { pb } else { base.join(pb) };
    joined.canonicalize().unwrap_or(joined)
}

pub fn resolve_abs_cwd(p: &str) -> PathBuf {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    resolve_abs_from(&cwd, p)
}

pub fn normalize_size_spec(spec: &str) -> String {
    let s = spec.trim();
    let (op, body) = if let Some(rest) = s.strip_prefix('+') {
        (">", rest)
    } else if let Some(rest) = s.strip_prefix('-') {
        ("<", rest)
    } else {
        ("", s)
    };
    if let Some(num) = body.strip_suffix('c')
        && !num.is_empty()
        && num.bytes().all(|b| b.is_ascii_digit())
    {
        format!("{op}{num}b")
    } else if let Some(num) = body.strip_suffix('w')
        && let Ok(n) = num.parse::<u64>()
    {
        format!("{op}{}b", n.saturating_mul(2))
    } else if !op.is_empty() {
        format!("{op}{body}")
    } else {
        s.to_string()
    }
}

pub fn normalize_changed_within(spec: &str) -> String {
    let low = spec.trim().to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "today" | "yesterday" | "week" | "month" | "year"
    ) || low.starts_with("past")
    {
        low
    } else {
        format!("past{low}")
    }
}

pub fn normalize_changed_before(spec: &str) -> String {
    let low = spec.trim().to_ascii_lowercase();
    if low.starts_with("before") {
        low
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
