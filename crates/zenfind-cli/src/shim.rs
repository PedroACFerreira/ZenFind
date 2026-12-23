//! Loop-safe `find`, `fd`/`fdfind`, and `plocate`/`locate` accelerator shim for ZenFind (`zf-shim`).
//!
//! Safety & parity invariants:
//! 1. Loop immunity via `(st_dev, st_ino)` self-check, embedded `SHIM_BINARY_MARKER`,
//!    root-owned `/usr/bin/<prog>` fast path, and a `ZF_SHIM_DEPTH` ceiling.
//! 2. Any unsupported flag, action (`-exec`, `-delete`, `-printf`, `-prune`, `fd -x/-X`),
//!    `--help` / `--version`, symlinked root prefix or volatile tree (`/tmp`, `/proc`, `/sys`, `/dev`)
//!    immediately `exec`s the real system binary. So does a folder `zenfindd` cannot vouch for, unless
//!    the search leaves it out, reports it as closed, or it is small enough to read from disk here.
//! 3. The index only narrows candidates: every printed path passed the real tool's own matching rules.
//! 4. Nothing is written before the daemon vouched for every target, so handing over never repeats output.
//! 5. Zero personal or hardcoded user paths.

use std::cell::RefCell;
use std::collections::HashSet;
use std::env;
use std::ffi::{CStr, OsStr, OsString};
use std::fs;
use std::hint::black_box;
use std::io::{self, IsTerminal, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use memchr::memmem;
use zenfind_cli::common::{
    escape_query_quotes, install_sigpipe_ignore, is_broken_pipe, is_trivial_pattern,
};
use zenfind_cli::fd_engine::{
    FdMode, FdPatKind, TYPE_DIR, TYPE_FILE, TYPE_SYMLINK, parse_fd_flags,
};
use zenfind_cli::fd_rules::{FdRules, RULE_NAMES};
use zenfind_core::paths::{is_umbrella_canon_root, lexical_clean_abs, slash_depth};
use zenfind_core::protocol::{
    RawPathsStream, UNVOUCHED_PREFIX, WatchedGuard, query_live_plocate_paths, query_live_shim_paths,
};
use zenfind_core::query::{
    QueryModes, SortBy, extract_regex_required_literals, glob_match_fnmatch, match_glob_bracket,
};
use zenfind_core::scanner::is_excluded_path;
use zenfind_core::search::{IGNORED_DIR_NAMES, SearchOptions};
use zenfind_core::telemetry::record_event;

#[used]
static SHIM_BINARY_MARKER: &[u8; 32] = b"ZENFIND_SHIM_BINARY_MARKER_V01\0\0";

type FileId = (u64, u64, u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProgKind {
    Find,
    Fd,
    Fdfind,
    Plocate,
    Locate,
}

impl ProgKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Find => "find",
            Self::Fd => "fd",
            Self::Fdfind => "fdfind",
            Self::Plocate => "plocate",
            Self::Locate => "locate",
        }
    }

    fn override_env(self) -> &'static str {
        match self {
            Self::Find => "ZF_REAL_FIND",
            Self::Fd | Self::Fdfind => "ZF_REAL_FD",
            Self::Plocate | Self::Locate => "ZF_REAL_PLOCATE",
        }
    }

    fn search_names(self) -> &'static [&'static str] {
        match self {
            Self::Find => &["find"],
            Self::Fd => &["fd", "fdfind"],
            Self::Fdfind => &["fdfind", "fd"],
            Self::Plocate => &["plocate", "locate"],
            Self::Locate => &["locate", "plocate"],
        }
    }

    fn system_candidates(self) -> &'static [&'static str] {
        match self {
            Self::Find => &["/usr/bin/find", "/bin/find", "/usr/local/bin/find"],
            Self::Fd | Self::Fdfind => &[
                "/usr/bin/fd",
                "/usr/bin/fdfind",
                "/bin/fd",
                "/usr/local/bin/fd",
            ],
            Self::Plocate | Self::Locate => &[
                "/usr/bin/plocate",
                "/usr/bin/locate",
                "/bin/plocate",
                "/bin/locate",
            ],
        }
    }
}

fn file_id(p: &Path) -> Option<FileId> {
    fs::metadata(p)
        .ok()
        .filter(|m| m.is_file())
        .map(|m| (m.dev(), m.ino(), m.uid()))
}

fn same_file_id(self_id: Option<&FileId>, dev: u64, ino: u64) -> bool {
    self_id.is_some_and(|&(sdev, sino, _)| sdev == dev && sino == ino)
}

const fn xor_bytes<const N: usize>(src: &[u8; N], key: u8) -> [u8; N] {
    let (mut out, mut i) = ([0u8; N], 0);
    while i < N {
        out[i] = src[i] ^ key;
        i += 1;
    }
    out
}

fn has_shim_name(cand: &Path) -> bool {
    let check = |p: &Path| {
        p.file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.starts_with("zf-shim") || n.starts_with("zenfind-shim"))
    };
    check(cand)
        || (fs::symlink_metadata(cand).is_ok_and(|m| m.file_type().is_symlink())
            && fs::canonicalize(cand).is_ok_and(|c| check(&c)))
}

/// Zero-heap-allocation rolling scan for `SHIM_BINARY_MARKER` using `memmem`.
fn contains_shim_marker(cand: &Path) -> bool {
    const MASKED: [u8; 30] = xor_bytes(b"ZENFIND_SHIM_BINARY_MARKER_V01", 0x5a);
    let k = black_box(0x5au8);
    let needle: [u8; 30] = std::array::from_fn(|i| black_box(MASKED[i]) ^ k);
    const CHUNK: usize = 16 * 1024;
    const CARRY: usize = 29;

    let Ok(mut f) = fs::File::open(cand) else {
        return false;
    };
    let mut win = [0u8; CARRY + CHUNK];
    let mut carry_len = 0usize;
    let mut total = 0usize;
    while total < (2 << 20) {
        let Ok(n) = f.read(&mut win[carry_len..carry_len + CHUNK]) else {
            break;
        };
        if n == 0 {
            break;
        }
        total += n;
        let end = carry_len + n;
        if memmem::find(&win[..end], &needle).is_some() {
            return true;
        }
        carry_len = end.min(CARRY);
        win.copy_within(end - carry_len..end, 0);
    }
    false
}

fn is_root_owned_system_bin(cand: &Path, kind: ProgKind, self_id: Option<&FileId>) -> bool {
    if let Some(s) = cand.to_str()
        && kind.system_candidates().contains(&s)
        && let Ok(m) = fs::metadata(cand)
        && m.is_file()
        && m.uid() == 0
        && unsafe { libc::geteuid() } != 0
    {
        return !same_file_id(self_id, m.dev(), m.ino()) && !contains_shim_marker(cand);
    }
    false
}

fn is_valid_real_bin(cand: &Path, kind: ProgKind, self_id: Option<&FileId>) -> bool {
    if is_root_owned_system_bin(cand, kind, self_id) {
        return true;
    }
    let Some((dev, ino, _)) = file_id(cand) else {
        return false;
    };
    !same_file_id(self_id, dev, ino) && !has_shim_name(cand) && !contains_shim_marker(cand)
}

fn current_shim_depth() -> u32 {
    env::var("ZF_SHIM_DEPTH")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

/// Nested real tools (`find -exec sh -c 'find …'`) are normal; only a wrapper script that keeps calling
/// itself through the shim ever gets this deep.
const MAX_SHIM_DEPTH: u32 = 32;

fn resolve_real_bin(kind: ProgKind, self_id: Option<&FileId>) -> Option<PathBuf> {
    let ok = |p: &PathBuf| is_valid_real_bin(p, kind, self_id);
    let from_system = || kind.system_candidates().iter().map(PathBuf::from).find(ok);
    let from_env = || {
        env::var_os(kind.override_env())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute() && ok(p))
    };
    // `<name>.stock` is where `zf --wire-agents` moves a real binary it had to displace.
    let from_path = |suffix: &str| {
        let pv = env::var_os("PATH")?;
        env::split_paths(&pv)
            .filter(|d| d.is_absolute())
            .flat_map(|d| {
                kind.search_names()
                    .iter()
                    .map(move |n| d.join(format!("{n}{suffix}")))
            })
            .find(ok)
    };
    match current_shim_depth() {
        0 => from_env()
            .or_else(|| from_path(""))
            .or_else(from_system)
            .or_else(|| from_path(".stock")),
        // Below a real tool, prefer binaries that cannot be wrappers calling back into the shim.
        1..=MAX_SHIM_DEPTH => from_system()
            .or_else(from_env)
            .or_else(|| from_path(""))
            .or_else(|| from_path(".stock")),
        _ => None,
    }
}

fn detect_prog_and_argv0(raw_args: &mut Vec<OsString>) -> (ProgKind, OsString) {
    let arg0 = env::args_os()
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "find".into());
    let bn = Path::new(&arg0)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    if (bn == "zf-shim" || bn == "zenfind-shim")
        && let Some(first) = raw_args.first().and_then(|s| s.to_str())
    {
        let sub = match first {
            "find" => Some(ProgKind::Find),
            "fd" => Some(ProgKind::Fd),
            "fdfind" => Some(ProgKind::Fdfind),
            "plocate" => Some(ProgKind::Plocate),
            "locate" => Some(ProgKind::Locate),
            _ => None,
        };
        if let Some(k) = sub {
            let sub_arg0 = raw_args.remove(0);
            return (k, sub_arg0);
        }
    }
    let kind = match bn.as_str() {
        "fd" => ProgKind::Fd,
        "fdfind" => ProgKind::Fdfind,
        "plocate" => ProgKind::Plocate,
        "locate" => ProgKind::Locate,
        _ => ProgKind::Find,
    };
    (kind, arg0)
}

fn exec_real(kind: ProgKind, argv0: &OsStr, raw_args: &[OsString], reason: Option<&str>) -> ! {
    let self_exe = env::current_exe().ok();
    let self_id = self_exe.as_deref().and_then(file_id);
    let Some(real_bin) = resolve_real_bin(kind, self_id.as_ref()) else {
        eprintln!(
            "zf-shim: could not locate system `{}` binary (set {}=/path/to/{})",
            kind.as_str(),
            kind.override_env(),
            kind.as_str()
        );
        std::process::exit(127);
    };
    if let Some(r) = reason {
        record_event(kind.as_str(), &format!("passthrough:{r}"), 0, 0);
    }
    let mut cmd = Command::new(&real_bin);
    let cur_depth = current_shim_depth();
    if cur_depth > 0 || !is_root_owned_system_bin(&real_bin, kind, self_id.as_ref()) {
        cmd.env("ZF_SHIM_DEPTH", cur_depth.saturating_add(1).to_string());
    }
    cmd.arg0(argv0);
    cmd.args(raw_args);
    let err = cmd.exec();
    eprintln!("zf-shim: failed to exec {}: {err}", real_bin.display());
    std::process::exit(127);
}

fn is_utf8_locale() -> bool {
    ["LC_ALL", "LC_CTYPE", "LANG"]
        .iter()
        .find_map(|k| env::var(k).ok().filter(|v| !v.is_empty()))
        .is_some_and(|v| {
            let v = v.to_ascii_lowercase();
            v.contains("utf-8") || v.contains("utf8")
        })
}

/// Whether `glob_match` agrees with `fnmatch(3)` on `pat`. Left to the real tool: character
/// classes, accented bracket members, bracket ranges (`[0-9]` also matches `½` in most locales), a
/// dangling backslash, and non-UTF-8 locales.
fn is_portable_glob(pat: &str) -> bool {
    let dangling = pat.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 1;
    let bracket = pat.contains('[');
    let exotic =
        bracket && (!pat.is_ascii() || ["[:", "[.", "[=", "-"].iter().any(|c| pat.contains(c)));
    !dangling && !exotic && (is_utf8_locale() || !(bracket || pat.contains('?')))
}

/// A `*`-only glob matching everything `pat` matches and possibly more. The index has its own rules for
/// brackets, escapes, accents and `?`, so it only narrows candidates and `pat` itself decides.
fn superset_glob(pat: &str) -> String {
    let b = pat.as_bytes();
    let mut out = String::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        let mut c = b[i];
        i += 1;
        if c == b'[' {
            i += match_glob_bracket(&b[i..], 0, true).map_or(0, |(_, len)| len);
        } else if c == b'\\' && i < b.len() {
            c = b[i];
            i += 1;
        }
        if c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'/') {
            out.push(c as char);
        } else if !out.ends_with('*') {
            out.push('*');
        }
    }
    out
}

/// Longest literal run every match of `pat` contains.
fn longest_literal(pat: &str) -> String {
    let glob = superset_glob(pat);
    let best = glob.split('*').max_by_key(|s| s.len());
    best.unwrap_or("").to_string()
}

fn has_glob_meta(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, b'*' | b'?' | b'[' | b'\\'))
}

fn contains_bytes_ci(hay: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if hay.len() < needle_lower.len() {
        return false;
    }
    hay.windows(needle_lower.len()).any(|w| {
        w.iter()
            .zip(needle_lower.iter())
            .all(|(&a, &b)| a.to_ascii_lowercase() == b)
    })
}

// ============================================================================
// Output and index access shared by all three tools
// ============================================================================

/// Why a run stopped before its listing was complete.
enum Stop {
    /// The reader went away (`| head`): a normal ending.
    Pipe,
    Write(io::Error),
    /// The daemon refused, vanished, or broke off mid-listing.
    Source(&'static str),
}

impl From<io::Error> for Stop {
    fn from(e: io::Error) -> Self {
        if is_broken_pipe(&e) {
            Self::Pipe
        } else {
            Self::Write(e)
        }
    }
}

/// Stdout that remembers whether anything left the process, i.e. whether the real tool can still take over.
struct Sink {
    buf: Vec<u8>,
    end: u8,
    tty_guard: bool,
    sent: bool,
    lines: u64,
}

impl Sink {
    const FLUSH_AT: usize = 64 * 1024;

    fn new(print0: bool) -> Self {
        Self {
            buf: Vec::with_capacity(Self::FLUSH_AT + 4096),
            end: if print0 { 0 } else { b'\n' },
            tty_guard: !print0 && io::stdout().is_terminal(),
            sent: false,
            lines: 0,
        }
    }

    fn line(&mut self, parts: &[&[u8]]) -> Result<(), Stop> {
        if self.tty_guard && parts.iter().any(|p| zenfind_core::has_tty_control_bytes(p)) {
            if !self.sent {
                // Hand off to the stock binary so tool-native TTY quoting (`?`, `\x1b`, `'...'`) applies.
                return Err(Stop::Source("tty_control_char"));
            }
            for p in parts {
                self.buf
                    .extend_from_slice(&zenfind_core::escape_tty_bytes(p));
            }
        } else {
            for p in parts {
                self.buf.extend_from_slice(p);
            }
        }
        self.buf.push(self.end);
        self.lines += 1;
        if self.buf.len() >= Self::FLUSH_AT {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Stop> {
        if !self.buf.is_empty() {
            self.sent = true;
            let mut out = io::stdout().lock();
            out.write_all(&self.buf)?;
            out.flush()?;
            self.buf.clear();
        }
        Ok(())
    }

    /// Turn the outcome of a run into an exit code, or into a reason to run the real tool instead.
    fn finish(
        mut self,
        kind: ProgKind,
        t0: Instant,
        outcome: Result<i32, Stop>,
    ) -> Result<i32, &'static str> {
        let code = match outcome.and_then(|code| self.flush().map(|()| code)) {
            Ok(code) => code,
            Err(Stop::Pipe) => 0,
            Err(Stop::Source(reason)) if !self.sent => return Err(reason),
            Err(Stop::Source(_)) => {
                eprintln!(
                    "{}: lost the ZenFind daemon mid-listing; results are incomplete",
                    kind.as_str()
                );
                return Ok(1);
            }
            Err(Stop::Write(e)) => {
                eprintln!("{}: write error: {e}", kind.as_str());
                return Ok(1);
            }
        };
        let us = t0.elapsed().as_micros() as u64;
        record_event(kind.as_str(), "daemon_paths", us, self.lines);
        Ok(code)
    }
}

/// Call `f` with every path of a listing until it returns `false`. Returns `false` if it did.
fn each_path(
    chunks: impl Iterator<Item = io::Result<Vec<u8>>>,
    mut f: impl FnMut(&[u8]) -> Result<bool, Stop>,
) -> Result<bool, Stop> {
    for chunk in chunks {
        let chunk = chunk.map_err(|_| Stop::Source("stream_error"))?;
        let Some(body) = chunk.strip_suffix(&[0]) else {
            continue;
        };
        for path in body.split(|&b| b == 0) {
            if !f(path)? {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// One starting folder of `find` or `fd`.
struct Target {
    raw: String,
    canon: String,
    /// What the tool prints in front of paths below this folder.
    prefix: Vec<u8>,
}

fn logical_cwd() -> Result<PathBuf, &'static str> {
    let cwd = env::current_dir().map_err(|_| "no_cwd")?;
    let canon = fs::canonicalize(&cwd).map_err(|_| "bad_cwd")?;
    // CWD itself traverses a symlink: preserve exact logical paths via the system tool.
    (canon == lexical_clean_abs(&cwd, Path::new("/")))
        .then_some(canon)
        .ok_or("symlink_cwd")
}

fn resolve_target(raw: &str, cwd: &Path) -> Result<Target, &'static str> {
    if raw.is_empty() {
        return Err("empty_root");
    }
    let p = Path::new(raw);
    let meta = fs::symlink_metadata(p).map_err(|_| "missing_root")?;
    if !meta.is_dir() {
        return Err("non_dir_root");
    }
    let canon = fs::canonicalize(p).map_err(|_| "canon_failed")?;
    if canon != lexical_clean_abs(p, cwd) {
        return Err("symlink_in_root");
    }
    let canon = canon.to_str().ok_or("non_utf8_root")?.to_string();
    if is_excluded_path(&canon) {
        return Err("excluded_root");
    }
    Ok(Target {
        prefix: with_slash(raw),
        raw: raw.to_string(),
        canon,
    })
}

fn with_slash(dir: &str) -> Vec<u8> {
    let mut v = dir.as_bytes().to_vec();
    if v.last() != Some(&b'/') {
        v.push(b'/');
    }
    v
}

/// The listing mode that yields the wanted entry types in a single daemon pass.
#[derive(Clone, Copy, PartialEq)]
enum Pass {
    Any,
    Dirs,
    Symlinks,
    Regular,
}

/// Pipes, sockets and devices.
const TYPE_OTHER: u8 = 1 << 7;

fn pass_for(mask: Option<u8>) -> Pass {
    match mask {
        None => Pass::Any,
        Some(TYPE_DIR) => Pass::Dirs,
        Some(TYPE_SYMLINK) => Pass::Symlinks,
        _ => Pass::Regular,
    }
}

/// What the caller makes of a folder the index cannot answer for.
enum Verdict {
    /// The real tool walks it but would print nothing from it.
    Filtered,
    /// The real tool stops at it.
    Skipped(String),
    /// Its contents matter: read them from disk.
    Walk(String),
}

/// Reading unwatched folders may take this long before the real tool is the better choice.
const WALK_BUDGET: Duration = Duration::from_millis(150);

/// What to list below each target. `narrow` may let extra paths through but must never drop a match.
struct Listing<'a> {
    targets: &'a [Target],
    pass: Pass,
    narrow: &'a str,
    min_depth: Option<usize>,
    max_depth: Option<usize>,
    collapse_ignored: bool,
    walk_keep: &'a (dyn Fn(&[u8], u8) -> bool + Sync),
    filtered: Vec<String>,
    /// Folders the index is not asked about, whether skipped or walked.
    skipped: Vec<String>,
    /// Everything inside the walked ones, with its type.
    walked: Vec<(Vec<u8>, u8)>,
    /// The daemon answered for every target already; one look at the disk serves the whole call.
    vouched: bool,
}

/// Zero-allocation comparator between a slash-terminated directory byte slice `d` (`".../"`)
/// and `path` virtually followed by `'/'`.
#[inline]
fn cmp_dir_vs_path_slash(d: &[u8], path: &[u8]) -> std::cmp::Ordering {
    let common = d.len().min(path.len());
    match d[..common].cmp(&path[..common]) {
        std::cmp::Ordering::Equal => {
            if d.len() <= path.len() {
                std::cmp::Ordering::Less
            } else if d.len() == path.len() + 1 {
                d[path.len()].cmp(&b'/')
            } else {
                match d[path.len()].cmp(&b'/') {
                    std::cmp::Ordering::Equal => std::cmp::Ordering::Greater,
                    ord => ord,
                }
            }
        }
        ord => ord,
    }
}

#[inline]
fn is_in_sorted_slash_dirs(left_out: &[Vec<u8>], path: &[u8]) -> bool {
    let before = left_out.partition_point(|d| {
        cmp_dir_vs_path_slash(d.as_slice(), path) != std::cmp::Ordering::Greater
    });
    if before == 0 {
        return false;
    }
    let cand = left_out[before - 1].as_slice();
    path.starts_with(cand) || &cand[..cand.len() - 1] == path
}

impl Listing<'_> {
    /// Call `f(target, path below the target, whether it is a folder)` for every candidate. The first
    /// request makes the daemon vouch for ALL targets at once, so nothing is printed unless every one
    /// can be answered. `judge` settles the folders it cannot vouch for, or gives up.
    fn run(
        &mut self,
        mut judge: impl FnMut(&str, bool) -> Result<Verdict, &'static str>,
        mut on_target: impl FnMut(&Target) -> Result<bool, Stop>,
        mut f: impl FnMut(&Target, &[u8], bool) -> Result<bool, Stop>,
    ) -> Result<(), Stop> {
        let mut left_out: Option<Vec<Vec<u8>>> = None;
        for target in self.targets {
            let base = slash_depth(&target.canon);
            let mut q = String::new();
            q += match self.pass {
                Pass::Any => "",
                Pass::Dirs => "folder: ",
                Pass::Symlinks => "symlink: ",
                Pass::Regular => "regular: ",
            };
            if let Some(d) = self.max_depth {
                q += &format!("depth:<={} ", base.saturating_add(d).min(255));
            }
            if let Some(d) = self.min_depth.filter(|&d| d > 1) {
                q += &format!("depth:>={} ", base.saturating_add(d).min(255));
            }
            q += self.narrow;
            let target_scope = if target.canon == "/" {
                Vec::new()
            } else {
                vec![target.canon.clone()]
            };
            let resp = self
                .ask_vouched(&q, target_scope, &mut judge)
                .map_err(Stop::Source)?;
            let left_out = left_out.get_or_insert_with(|| {
                let mut dirs: Vec<_> = self.skipped.iter().map(|p| with_slash(p)).collect();
                dirs.sort_unstable();
                // Without nested ones, only the last entry sorting before `path + "/"` can contain it.
                dirs.dedup_by(|b, a| b.starts_with(a));
                dirs
            });
            if !on_target(target)? {
                return Ok(());
            }
            let strip = with_slash(&target.canon);
            let more = each_path(resp.chunks, |path| {
                let (path, is_dir) = match path.strip_suffix(b"/") {
                    Some(p) => (p, true),
                    None => (path, false),
                };
                let Some(rel) = path.strip_prefix(&strip[..]).filter(|r| !r.is_empty()) else {
                    return Ok(true);
                };
                if is_in_sorted_slash_dirs(left_out, path) {
                    return Ok(true);
                }
                f(target, rel, is_dir)
            })?;
            if !more {
                return Ok(());
            }
            let wanted = match self.pass {
                Pass::Any => u8::MAX,
                Pass::Dirs => TYPE_DIR,
                Pass::Symlinks => TYPE_SYMLINK,
                Pass::Regular => TYPE_FILE,
            };
            let depths = self.min_depth.unwrap_or(0)..=self.max_depth.unwrap_or(usize::MAX);
            for (path, kind) in &self.walked {
                let rel = path.strip_prefix(&strip[..]);
                if let Some(rel) = rel.filter(|_| kind & wanted != 0)
                    && depths.contains(&(1 + rel.iter().filter(|&&b| b == b'/').count()))
                    && !f(target, rel, *kind == TYPE_DIR)?
                {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// Read matching entries inside all `dirs` straight from disk via zero-alloc `SYS_getdents64`.
    fn walk_many(&mut self, dirs: &[String], deadline: Instant) -> Result<(), &'static str> {
        let mut frontier: Vec<(Vec<u8>, usize)> = Vec::with_capacity(dirs.len());
        for dir in dirs {
            if (self.walk_keep)(base_name(dir.as_bytes()), TYPE_DIR) {
                self.walked.push((dir.as_bytes().to_vec(), TYPE_DIR));
            }
            let start_depth = self
                .targets
                .iter()
                .filter_map(|t| {
                    if t.canon == *dir {
                        Some(0usize)
                    } else {
                        below(t, dir).map(|r| 1 + slash_depth(r))
                    }
                })
                .min()
                .unwrap_or(0);
            if self.max_depth.is_none_or(|m| start_depth < m) {
                frontier.push((dir.as_bytes().to_vec(), start_depth));
            }
        }
        let (max_depth, skipped, keep) = (self.max_depth, &self.skipped, self.walk_keep);
        let scan_worker = |items: &[(Vec<u8>, usize)], cursor: &std::sync::atomic::AtomicUsize| {
            let mut subdirs = Vec::new();
            let mut hits = Vec::new();
            let mut dent_buf = vec![0u8; 16 * 1024];
            let mut cstr_buf = Vec::with_capacity(512);
            let mut path_buf = Vec::with_capacity(512);
            loop {
                let idx = cursor.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some((d, depth)) = items.get(idx) else {
                    break;
                };
                if Instant::now() > deadline {
                    return Err("busy_unwatched_folder");
                }
                cstr_buf.clear();
                cstr_buf.extend_from_slice(d);
                cstr_buf.push(0);
                let fd = unsafe {
                    libc::open(
                        cstr_buf.as_ptr() as *const libc::c_char,
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    return Err("unwatched_target");
                }
                let next_depth = depth + 1;
                let descend = max_depth.is_none_or(|m| next_depth < m);
                let mut inner_err = false;
                let mut timed_out = false;
                let mut entries_seen = 0usize;
                let read_res =
                    zenfind_core::scanner::read_dirents64(fd, &mut dent_buf, |name, raw_dt, _| {
                        if inner_err {
                            return;
                        }
                        entries_seen += 1;
                        if (entries_seen & 4095) == 0 && Instant::now() > deadline {
                            inner_err = true;
                            timed_out = true;
                            return;
                        }
                        let Ok(dt) = zenfind_core::scanner::resolve_dirent_type(
                            fd,
                            name,
                            raw_dt,
                            &mut cstr_buf,
                        ) else {
                            inner_err = true;
                            return;
                        };
                        let kind = match dt {
                            libc::DT_DIR => TYPE_DIR,
                            libc::DT_LNK => TYPE_SYMLINK,
                            libc::DT_REG => TYPE_FILE,
                            _ => TYPE_OTHER,
                        };
                        let want_push = keep(name, kind);
                        let maybe_descend = kind == TYPE_DIR && descend;
                        if !want_push && !maybe_descend {
                            return;
                        }
                        path_buf.clear();
                        path_buf.extend_from_slice(d);
                        if d.as_slice() != b"/" {
                            path_buf.push(b'/');
                        }
                        path_buf.extend_from_slice(name);
                        if maybe_descend
                            && !skipped.iter().any(|s| s.as_bytes() == path_buf.as_slice())
                        {
                            subdirs.push((path_buf.clone(), next_depth));
                        }
                        if want_push {
                            hits.push((path_buf.clone(), kind));
                        }
                    });
                unsafe { libc::close(fd) };
                if timed_out {
                    return Err("busy_unwatched_folder");
                }
                if read_res.is_err() || inner_err {
                    return Err("unwatched_target");
                }
            }
            Ok((subdirs, hits))
        };
        while !frontier.is_empty() {
            let cursor = std::sync::atomic::AtomicUsize::new(0);
            if frontier.len() < 4 {
                let (next, hits) = scan_worker(&frontier, &cursor)?;
                self.walked.extend(hits);
                frontier = next;
            } else {
                type WalkBatch = Result<(Vec<(Vec<u8>, usize)>, Vec<(Vec<u8>, u8)>), &'static str>;
                let n_threads = frontier.len().min(8);
                let results = std::thread::scope(|s| -> Result<Vec<WalkBatch>, &'static str> {
                    let mut handles = Vec::with_capacity(n_threads);
                    for _ in 0..n_threads {
                        match std::thread::Builder::new()
                            .name("zf-shim-walk".into())
                            .spawn_scoped(s, || scan_worker(&frontier, &cursor))
                        {
                            Ok(h) => handles.push(h),
                            Err(_) if !handles.is_empty() => break,
                            Err(_) => return Ok(vec![scan_worker(&frontier, &cursor)]),
                        }
                    }
                    let mut out = Vec::with_capacity(handles.len());
                    for h in handles {
                        out.push(h.join().map_err(|_| "unwatched_target")?);
                    }
                    Ok(out)
                })?;
                let mut next = Vec::new();
                for r in results {
                    let (sub, hits) = r?;
                    next.extend(sub);
                    self.walked.extend(hits);
                }
                frontier = next;
            }
        }
        Ok(())
    }

    fn ask_vouched(
        &mut self,
        q: &str,
        target_dirs: Vec<String>,
        judge: &mut impl FnMut(&str, bool) -> Result<Verdict, &'static str>,
    ) -> Result<RawPathsStream, &'static str> {
        if !self.vouched {
            let dirs = self.targets.iter().map(|t| t.canon.clone()).collect();
            match self.ask(q, dirs, target_dirs.clone()) {
                Ok(resp) => {
                    self.vouched = true;
                    return Ok(resp);
                }
                Err(Refusal::Other) => return Err("unwatched_or_offline"),
                // This names every folder in the way, so the rest is vouched for.
                Err(Refusal::Unvouched(folders)) => self.settle(&folders, judge)?,
            }
            self.vouched = true;
        }
        self.ask(q, Vec::new(), target_dirs)
            .map_err(|_| "unwatched_or_offline")
    }

    /// Deal with the folders the daemon cannot vouch for, or give up.
    fn settle(
        &mut self,
        folders: &str,
        judge: &mut impl FnMut(&str, bool) -> Result<Verdict, &'static str>,
    ) -> Result<(), &'static str> {
        let mut to_walk: Vec<String> = Vec::new();
        for named in folders.split('\0') {
            let closed = named.starts_with('!');
            match judge(named.get(1..).unwrap_or(""), closed)? {
                Verdict::Filtered => {}
                Verdict::Skipped(p) => self.skipped.push(p),
                Verdict::Walk(p) => to_walk.push(p),
            }
        }
        // Overlapping targets can name a folder twice, or one inside another.
        self.skipped.sort_by_key(|p| with_slash(p));
        self.skipped
            .dedup_by(|b, a| with_slash(b).starts_with(&with_slash(a)));
        to_walk.sort_by_key(|p| with_slash(p));
        to_walk.dedup_by(|b, a| with_slash(b).starts_with(&with_slash(a)));
        for s in &self.skipped {
            let in_walk = to_walk
                .iter()
                .any(|w| s == w || s.strip_prefix(w).is_some_and(|r| r.starts_with('/')));
            if !in_walk
                && fs::symlink_metadata(s).is_ok_and(|m| m.is_dir())
                && (self.walk_keep)(base_name(s.as_bytes()), TYPE_DIR)
            {
                self.walked.push((s.as_bytes().to_vec(), TYPE_DIR));
            }
        }
        if !to_walk.is_empty() {
            let deadline = Instant::now() + WALK_BUDGET;
            self.walk_many(&to_walk, deadline)?;
            self.skipped.extend(to_walk);
            self.skipped.sort_by_key(|p| with_slash(p));
            self.skipped
                .dedup_by(|b, a| with_slash(b).starts_with(&with_slash(a)));
        }
        Ok(())
    }

    fn ask(
        &self,
        q: &str,
        dirs: Vec<String>,
        target_dirs: Vec<String>,
    ) -> Result<RawPathsStream, Refusal> {
        query_live_shim_paths(
            q,
            QueryModes::default(),
            &SearchOptions {
                sort: SortBy::PathAsc,
                limit: usize::MAX / 2,
                offset: 0,
                include_hidden: true,
                skip_ignored: false,
            },
            WatchedGuard {
                dirs,
                filtered: self.filtered.clone(),
                target_dirs,
                skip_dirs: self.skipped.clone(),
                dir_trailing_slash: true,
                max_depth: self.max_depth,
                collapse_ignored: self.collapse_ignored,
            },
        )
        .map_err(|e| match e.to_string().strip_prefix(UNVOUCHED_PREFIX) {
            Some(folders) => Refusal::Unvouched(folders.to_string()),
            None => Refusal::Other,
        })
    }
}

enum Refusal {
    Unvouched(String),
    Other,
}

/// Path of `canon` below `target`, or `None` when it lies elsewhere.
fn below<'a>(target: &Target, canon: &'a str) -> Option<&'a str> {
    let rest = canon.strip_prefix(target.canon.trim_end_matches('/'))?;
    rest.strip_prefix('/').filter(|r| !r.is_empty())
}

/// Whether this process, not just the daemon, is kept out of a folder.
fn is_closed(path: &str) -> bool {
    fs::read_dir(path).is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied)
}

fn base_name(path: &[u8]) -> &[u8] {
    path.rsplit(|&b| b == b'/').next().unwrap_or(path)
}

/// `a | b` in the index's query language, or nothing when a branch would match everything.
fn any_of(globs: &[String]) -> String {
    if globs.is_empty() || globs.len() > 8 || globs.iter().any(|g| is_trivial_pattern(g)) {
        return String::new();
    }
    let terms: Vec<String> = globs.iter().map(|g| format!("glob:\"{g}\"")).collect();
    format!("<{}>", terms.join(" | "))
}

// ============================================================================
// 1. `plocate` / `locate` accelerator
// ============================================================================

#[derive(Default)]
struct PlocatePlan {
    basename_only: bool,
    count_only: bool,
    ignore_case: bool,
    print0: bool,
    existing_only: bool,
    regex_mode: Option<bool>, // Some(true) = BRE (-r/--regexp), Some(false) = ERE (--regex)
    compiled_regexes: Vec<regex::bytes::Regex>,
    limit: Option<usize>,
    patterns: Vec<String>,
}

/// Convert a clean POSIX BRE (`is_bre = true`) or ERE (`is_bre = false`) into a Rust regex.
/// Returns `None` if backreferences (`\1`..`\9`), word bounds (`\<`, `\>`), PCRE `(?...)` groups,
/// or POSIX character classes (`[[:...:]]`) are used so those edge cases delegate untouched to `/usr/bin/plocate`.
fn posix_to_rust_regex(pat: &str, is_bre: bool) -> Option<String> {
    if pat.contains("[[:")
        || pat.contains("[.")
        || pat.contains("[=")
        || (!is_bre && pat.contains("(?"))
    {
        return None;
    }
    let bytes = pat.as_bytes();
    let mut out = String::with_capacity(pat.len() + 8);
    let mut i = 0usize;
    let mut in_bracket = false;
    while i < bytes.len() {
        let ch = pat[i..].chars().next()?;
        let clen = ch.len_utf8();
        if in_bracket {
            // POSIX takes these literally inside brackets; Rust would see escapes and set operators.
            if matches!(ch, '\\' | '[' | '&' | '~') {
                out.push('\\');
            }
            in_bracket = ch != ']';
            out.push(ch);
            i += clen;
            continue;
        }
        if ch == '[' {
            in_bracket = true;
            out.push('[');
            i += 1;
            // In POSIX BRE/ERE, `^` is bracket negation (`!` is literal `'!'`, NOT glob negation!).
            if i < bytes.len() && bytes[i] == b'^' {
                out.push('^');
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b']' {
                out.push_str("\\]");
                i += 1;
            }
            continue;
        }
        if ch == '\\' {
            i += 1;
            if i >= bytes.len() {
                return None;
            }
            let next = pat[i..].chars().next()?;
            let nlen = next.len_utf8();
            match next {
                '1'..='9' | '<' | '>' | 'b' | 'B' | 'w' | 'W' | 's' | 'S' | '`' | '\'' => {
                    return None;
                }
                '(' | ')' | '{' | '}' | '+' | '?' | '|' if is_bre => out.push(next),
                '(' | ')' | '{' | '}' | '+' | '?' | '|' => {
                    out.push('\\');
                    out.push(next);
                }
                '.' | '*' | '^' | '$' | '[' | ']' | '\\' => {
                    out.push('\\');
                    out.push(next);
                }
                other => out.push(other),
            }
            i += nlen;
            continue;
        }
        // In a BRE these are operators only in certain positions.
        if is_bre
            && (ch == '^' && i > 0
                || ch == '$' && i + 1 < bytes.len()
                || ch == '*' && (out.is_empty() || out.ends_with(['^', '(', '|'])))
        {
            return None;
        }
        if is_bre && matches!(ch, '(' | ')' | '{' | '}' | '+' | '?' | '|') {
            out.push('\\');
            out.push(ch);
        } else {
            out.push(ch);
        }
        i += clen;
    }
    if in_bracket || out.contains("(?") {
        return None;
    }
    Some(out)
}

fn parse_plocate_args(raw_args: &[OsString]) -> Result<PlocatePlan, &'static str> {
    let args: Vec<&str> = raw_args
        .iter()
        .map(|os| os.to_str().ok_or("non_utf8"))
        .collect::<Result<_, _>>()?;
    let parse_lim = |v: &str| match v.parse::<usize>() {
        Ok(0) => Err("zero_limit"),
        Ok(n) => Ok(Some(n)),
        Err(_) => Err("bad_limit"),
    };
    let mut plan = PlocatePlan::default();
    let mut i = 0usize;
    let mut positional_only = false;
    while i < args.len() {
        let a = args[i];
        if !positional_only && a == "--" {
            positional_only = true;
            i += 1;
            continue;
        }
        if !positional_only && a.starts_with("--") {
            if let Some(val) = a.strip_prefix("--limit=") {
                plan.limit = parse_lim(val)?;
            } else {
                match a {
                    "--basename" => plan.basename_only = true,
                    "--wholename" => plan.basename_only = false,
                    "--count" => plan.count_only = true,
                    "--ignore-case" => plan.ignore_case = true,
                    "--null" => plan.print0 = true,
                    "--existing" => plan.existing_only = true,
                    "--limit" => {
                        i += 1;
                        plan.limit = parse_lim(args.get(i).copied().ok_or("missing_limit")?)?;
                    }
                    "--help" | "--version" => return Err("help_or_version"),
                    "--regexp" => plan.regex_mode = Some(true),
                    "--regex" => plan.regex_mode = Some(false),
                    _ => return Err("unsupported_flag"),
                }
            }
            i += 1;
            continue;
        }
        if !positional_only && a.starts_with('-') && a.len() > 1 {
            let bytes = a.as_bytes();
            let mut j = 1usize;
            while j < bytes.len() {
                match bytes[j] {
                    b'b' => plan.basename_only = true,
                    b'w' => plan.basename_only = false,
                    b'c' => plan.count_only = true,
                    b'i' => plan.ignore_case = true,
                    b'0' => plan.print0 = true,
                    b'e' => plan.existing_only = true,
                    b'l' | b'n' => {
                        let val = if j + 1 < bytes.len() {
                            &a[j + 1..]
                        } else {
                            i += 1;
                            args.get(i).copied().ok_or("missing_limit")?
                        };
                        plan.limit = parse_lim(val)?;
                        break;
                    }
                    b'h' | b'V' => return Err("help_or_version"),
                    b'r' => plan.regex_mode = Some(true),
                    _ => return Err("unsupported_flag"),
                }
                j += 1;
            }
            i += 1;
            continue;
        }
        plan.patterns.push(a.to_string());
        i += 1;
    }
    if plan.patterns.is_empty() {
        return Err("empty_patterns");
    }
    if plan
        .patterns
        .iter()
        .any(|p| !p.is_ascii() && plan.ignore_case)
    {
        return Err("unicode_fold");
    }
    if plan.patterns.iter().any(String::is_empty) {
        return Err("empty_pattern");
    }
    if plan.regex_mode.is_none()
        && plan.patterns.iter().any(|p| {
            p.contains('\\') || !is_portable_glob(p) || plan.basename_only && p.contains('/')
        })
    {
        return Err("complex_glob");
    }
    if let Some(is_bre) = plan.regex_mode {
        for pat in &plan.patterns {
            let rust_re = posix_to_rust_regex(pat, is_bre).ok_or("posix_regex")?;
            let compiled = regex::bytes::RegexBuilder::new(&rust_re)
                .case_insensitive(plan.ignore_case)
                .dot_matches_new_line(true)
                .size_limit(4 * 1024 * 1024)
                .build()
                .map_err(|_| "bad_regex")?;
            plan.compiled_regexes.push(compiled);
        }
    }
    Ok(plan)
}

fn plocate_matches_entry(plan: &PlocatePlan, full_path: &[u8]) -> bool {
    let target = if plan.basename_only {
        match full_path.iter().rposition(|&b| b == b'/') {
            Some(pos) => &full_path[pos + 1..],
            None => full_path,
        }
    } else {
        full_path
    };
    if !plan.compiled_regexes.is_empty() {
        for rx in &plan.compiled_regexes {
            if !rx.is_match(target) {
                return false;
            }
        }
    } else {
        for pat in &plan.patterns {
            let pb = pat.as_bytes();
            let ok = if has_glob_meta(pat) {
                glob_match_fnmatch(pb, target, !plan.ignore_case)
            } else if plan.ignore_case {
                let lower: Vec<u8> = pb.iter().map(|b| b.to_ascii_lowercase()).collect();
                contains_bytes_ci(target, &lower)
            } else {
                memmem::find(target, pb).is_some()
            };
            if !ok {
                return false;
            }
        }
    }
    if plan.existing_only {
        let p = Path::new(OsStr::from_bytes(full_path));
        if fs::symlink_metadata(p).is_err() {
            return false;
        }
    }
    true
}

fn run_plocate(plan: &PlocatePlan, sink: &mut Sink) -> Result<i32, Stop> {
    let field = if plan.basename_only { "lit" } else { "path" };
    let mut exact = !plan.existing_only && plan.regex_mode.is_none();
    let mut literals: Vec<String> = Vec::new();
    for pat in &plan.patterns {
        if let Some(is_bre) = plan.regex_mode {
            let rx = posix_to_rust_regex(pat, is_bre).unwrap_or_default();
            literals.extend(extract_regex_required_literals(&rx, !plan.ignore_case));
        } else if has_glob_meta(pat) {
            exact = false;
            literals.push(longest_literal(pat));
        } else {
            literals.push(pat.clone());
        }
    }
    literals.retain(|l| !l.is_empty());
    if literals.is_empty() {
        return Err(Stop::Source("broad_glob"));
    }
    let terms: Vec<String> = literals
        .iter()
        .map(|l| format!("{field}:\"{}\"", escape_query_quotes(l)))
        .collect();
    let limit = plan.limit.unwrap_or(usize::MAX / 2);
    let resp = query_live_plocate_paths(
        &terms.join(" "),
        QueryModes {
            match_case: !plan.ignore_case,
            match_diacritics: true,
            ..QueryModes::default()
        },
        &SearchOptions {
            sort: SortBy::PathAsc,
            limit: match (exact, plan.count_only) {
                (true, true) => 0,
                (true, false) => limit,
                _ => usize::MAX / 2,
            },
            offset: 0,
            include_hidden: true,
            skip_ignored: false,
        },
    )
    .map_err(|_| Stop::Source("index_unavailable"))?;

    let mut matched = 0u64;
    if exact && plan.count_only {
        matched = resp.total_matches.min(limit as u64);
    } else {
        each_path(resp.chunks, |path| {
            if !exact && !plocate_matches_entry(plan, path) {
                return Ok(true);
            }
            matched += 1;
            if !plan.count_only {
                sink.line(&[path])?;
            }
            Ok(matched < limit as u64)
        })?;
    }
    if plan.count_only {
        sink.end = b'\n';
        sink.line(&[matched.to_string().as_bytes()])?;
        sink.lines = matched;
    }
    Ok(if matched > 0 { 0 } else { 1 })
}

// ============================================================================
// 2. GNU `find` accelerator
// ============================================================================

#[derive(Clone, Debug)]
enum FindExpr {
    True,
    False,
    Name { pat: String, case_fold: bool },
    Path { pat: String, case_fold: bool },
    Type(u8),
    Not(Box<FindExpr>),
    And(Box<FindExpr>, Box<FindExpr>),
    Or(Box<FindExpr>, Box<FindExpr>),
}

struct FindPlan {
    targets: Vec<Target>,
    expr: FindExpr,
    /// Wanted entry type; `Some(0)` when the types asked for exclude each other.
    type_mask: Option<u8>,
    max_depth: Option<usize>,
    min_depth: Option<usize>,
    print0: bool,
    quit_first: bool,
}

fn parse_find_args(raw_args: &[OsString]) -> Result<FindPlan, &'static str> {
    let mut args = Vec::with_capacity(raw_args.len());
    for os in raw_args {
        args.push(os.to_str().ok_or("non_utf8")?);
    }
    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx] {
            "-P" => idx += 1,
            "-H" | "-L" | "--help" | "--version" => return Err("mode_or_help"),
            s if s.starts_with("-D") || s.starts_with("-O") => return Err("debug_or_opt"),
            _ => break,
        }
    }

    let mut raw_roots: Vec<&str> = Vec::new();
    while idx < args.len() {
        let a = args[idx];
        if a == "!" || a == "(" || a == "," || (a.starts_with('-') && a.len() > 1) {
            break;
        }
        raw_roots.push(a);
        idx += 1;
    }
    if raw_roots.is_empty() {
        raw_roots.push(".");
    }

    let cwd = logical_cwd()?;
    let targets = raw_roots
        .iter()
        .map(|raw| resolve_target(raw, &cwd))
        .collect::<Result<Vec<_>, _>>()?;

    // Extract top-level `-maxdepth` / `-mindepth` and trailing `-print` / `-print0` / `-quit`
    // only when safe (never across unparenthesized `-o`!).
    let expr_tokens = &args[idx..];
    let mut depth_parens = 0i32;
    let mut has_top_or = false;
    for &tok in expr_tokens {
        match tok {
            "(" => depth_parens += 1,
            ")" => depth_parens -= 1,
            "-o" | "-or" if depth_parens == 0 => has_top_or = true,
            "," => return Err("comma_operator"),
            _ => {}
        }
        if !(0..=256).contains(&depth_parens) {
            return Err("deep_or_unbalanced_parens");
        }
    }
    if depth_parens != 0 {
        return Err("unbalanced_parens");
    }

    let mut filtered_tokens: Vec<&str> = Vec::with_capacity(expr_tokens.len());
    let mut max_depth: Option<usize> = None;
    let mut min_depth: Option<usize> = None;
    let mut print0 = false;
    let mut quit_first = false;
    let mut printed = false;

    let mut ti = 0usize;
    let mut pdepth = 0i32;
    while ti < expr_tokens.len() {
        let tok = expr_tokens[ti];
        match tok {
            "(" => {
                pdepth += 1;
                filtered_tokens.push(tok);
            }
            ")" => {
                pdepth -= 1;
                filtered_tokens.push(tok);
            }
            "-maxdepth" | "-mindepth" => {
                if pdepth != 0 || has_top_or {
                    return Err("nested_depth_opt");
                }
                ti += 1;
                let v = expr_tokens.get(ti).copied().ok_or("missing_depth")?;
                let d = parse_find_depth(v).ok_or("bad_depth")?;
                if tok == "-maxdepth" {
                    if d == 0 {
                        return Err("maxdepth_zero");
                    }
                    max_depth = Some(d);
                } else {
                    min_depth = Some(d);
                }
            }
            "-print" | "-print0" | "-quit" => {
                // Only as the closing action: `… -print`, `… -print0`, or either one and `-quit`.
                // A lone `-quit` suppresses the implied `-print`.
                let rest = &expr_tokens[ti + 1..];
                let closes = rest.is_empty() || (tok != "-quit" && rest == ["-quit"]);
                if pdepth != 0 || has_top_or || !closes || (tok == "-quit" && !printed) {
                    return Err("mid_action");
                }
                printed = true;
                print0 |= tok == "-print0";
                quit_first = tok == "-quit";
            }
            _ => filtered_tokens.push(tok),
        }
        ti += 1;
    }

    let expr = if filtered_tokens.is_empty() {
        FindExpr::True
    } else {
        let mut pos = 0usize;
        let parsed = parse_find_or(&filtered_tokens, &mut pos)?;
        if pos != filtered_tokens.len() {
            return Err("trailing_tokens");
        }
        parsed
    };

    // `-maxdepth 1` on a single directory is one `getdents64` syscall (<0.5ms) in `/usr/bin/find`.
    if max_depth == Some(1) && targets.len() == 1 {
        return Err("shallow_single_dir");
    }

    let type_mask = extract_single_top_type(&expr)?;
    let has_narrow = max_depth.is_some_and(|d| d <= 2) || expr_has_narrowing(&expr);
    if targets
        .iter()
        .any(|t| is_umbrella_canon_root(Path::new(&t.canon)) && !has_narrow)
    {
        return Err("umbrella_root");
    }

    Ok(FindPlan {
        targets,
        expr,
        type_mask,
        max_depth,
        min_depth,
        print0,
        quit_first,
    })
}

/// Digits only: `find` rejects the `+2` that Rust would take.
fn parse_find_depth(v: &str) -> Option<usize> {
    v.parse().ok().filter(|_| !v.starts_with('+'))
}

fn parse_find_or(toks: &[&str], pos: &mut usize) -> Result<FindExpr, &'static str> {
    let mut lhs = parse_find_and(toks, pos)?;
    while let Some(&tok) = toks.get(*pos) {
        if tok == "-o" || tok == "-or" {
            *pos += 1;
            let rhs = parse_find_and(toks, pos)?;
            lhs = FindExpr::Or(Box::new(lhs), Box::new(rhs));
        } else {
            break;
        }
    }
    Ok(lhs)
}

fn parse_find_and(toks: &[&str], pos: &mut usize) -> Result<FindExpr, &'static str> {
    let mut lhs = parse_find_not(toks, pos)?;
    while let Some(&tok) = toks.get(*pos) {
        if tok == ")" || tok == "-o" || tok == "-or" {
            break;
        }
        if tok == "-a" || tok == "-and" {
            *pos += 1;
        }
        let rhs = parse_find_not(toks, pos)?;
        lhs = FindExpr::And(Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_find_not(toks: &[&str], pos: &mut usize) -> Result<FindExpr, &'static str> {
    let mut negations = 0usize;
    while matches!(toks.get(*pos).copied(), Some("!" | "-not")) {
        negations += 1;
        if negations > 256 {
            return Err("deep_not_chain");
        }
        *pos += 1;
    }
    let mut expr = parse_find_atom(toks, pos)?;
    if negations % 2 == 1 {
        expr = FindExpr::Not(Box::new(expr));
    }
    Ok(expr)
}

fn parse_find_atom(toks: &[&str], pos: &mut usize) -> Result<FindExpr, &'static str> {
    let Some(&tok) = toks.get(*pos) else {
        return Err("unexpected_eof");
    };
    *pos += 1;
    match tok {
        "(" => {
            let inner = parse_find_or(toks, pos)?;
            if toks.get(*pos).copied() != Some(")") {
                return Err("missing_rparen");
            }
            *pos += 1;
            Ok(inner)
        }
        "-true" => Ok(FindExpr::True),
        "-false" => Ok(FindExpr::False),
        "-name" | "-iname" => {
            let pat = toks.get(*pos).copied().ok_or("missing_name_arg")?;
            *pos += 1;
            if tok == "-iname" && !pat.is_ascii() {
                return Err("unicode_iname");
            }
            if pat.contains('/') || !is_portable_glob(pat) {
                return Err("complex_glob");
            }
            Ok(FindExpr::Name {
                pat: pat.to_string(),
                case_fold: tok == "-iname",
            })
        }
        "-path" | "-wholename" | "-ipath" | "-iwholename" => {
            let pat = toks.get(*pos).copied().ok_or("missing_path_arg")?;
            *pos += 1;
            let case_fold = tok == "-ipath" || tok == "-iwholename";
            if case_fold && !pat.is_ascii() {
                return Err("unicode_ipath");
            }
            // `find` warns that this never matches.
            if pat.ends_with('/') {
                return Err("trailing_slash_path");
            }
            if !is_portable_glob(pat) {
                return Err("complex_glob");
            }
            Ok(FindExpr::Path {
                pat: pat.to_string(),
                case_fold,
            })
        }
        "-type" => {
            let spec = toks.get(*pos).copied().ok_or("missing_type_arg")?;
            *pos += 1;
            let mut mask = 0u8;
            for part in spec.split(',') {
                match part {
                    "f" => mask |= TYPE_FILE,
                    "d" => mask |= TYPE_DIR,
                    "l" => mask |= TYPE_SYMLINK,
                    _ => return Err("unsupported_type"),
                }
            }
            if mask == 0 {
                return Err("unsupported_type");
            }
            Ok(FindExpr::Type(mask))
        }
        _ => Err("unsupported_predicate"),
    }
}

fn expr_contains_type(e: &FindExpr) -> bool {
    match e {
        FindExpr::Type(_) => true,
        FindExpr::Not(x) => expr_contains_type(x),
        FindExpr::And(a, b) | FindExpr::Or(a, b) => expr_contains_type(a) || expr_contains_type(b),
        _ => false,
    }
}

fn expr_has_path_or_false(e: &FindExpr) -> bool {
    match e {
        FindExpr::Path { .. } | FindExpr::False => true,
        FindExpr::Not(x) => expr_has_path_or_false(x),
        FindExpr::And(a, b) | FindExpr::Or(a, b) => {
            expr_has_path_or_false(a) || expr_has_path_or_false(b)
        }
        _ => false,
    }
}

/// Extract a single top-level `-type f` / `-type d` / `-type l` pushdown if unambiguous.
/// Mixed `-type` predicates inside `-o` or `!` delegate to `/usr/bin/find` so zero extra `stat`s are needed.
fn extract_single_top_type(e: &FindExpr) -> Result<Option<u8>, &'static str> {
    fn collect_top_types(e: &FindExpr, masks: &mut Vec<u8>) -> Result<(), &'static str> {
        match e {
            FindExpr::Type(m) => {
                masks.push(*m);
                Ok(())
            }
            FindExpr::And(a, b) => {
                collect_top_types(a, masks)?;
                collect_top_types(b, masks)
            }
            other => {
                if expr_contains_type(other) {
                    Err("nested_type_predicate")
                } else {
                    Ok(())
                }
            }
        }
    }
    let mut masks = Vec::new();
    collect_top_types(e, &mut masks)?;
    if masks.is_empty() {
        return Ok(None);
    }
    let combined = masks.into_iter().fold(0xFFu8, |acc, m| acc & m);
    match combined {
        0 | TYPE_FILE | TYPE_DIR | TYPE_SYMLINK => Ok(Some(combined)),
        _ => Err("multi_type_mask"),
    }
}

fn eval_find_expr(e: &FindExpr, formatted_path: &[u8], basename: &[u8], entry_type: u8) -> bool {
    match e {
        FindExpr::True => true,
        FindExpr::False => false,
        FindExpr::Name { pat, case_fold } => {
            glob_match_fnmatch(pat.as_bytes(), basename, !*case_fold)
        }
        FindExpr::Path { pat, case_fold } => {
            glob_match_fnmatch(pat.as_bytes(), formatted_path, !*case_fold)
        }
        FindExpr::Type(mask) => (mask & entry_type) != 0,
        FindExpr::Not(x) => !eval_find_expr(x, formatted_path, basename, entry_type),
        FindExpr::And(a, b) => {
            eval_find_expr(a, formatted_path, basename, entry_type)
                && eval_find_expr(b, formatted_path, basename, entry_type)
        }
        FindExpr::Or(a, b) => {
            eval_find_expr(a, formatted_path, basename, entry_type)
                || eval_find_expr(b, formatted_path, basename, entry_type)
        }
    }
}

fn expr_has_narrowing(e: &FindExpr) -> bool {
    match e {
        FindExpr::Name { pat, .. } | FindExpr::Path { pat, .. } => {
            !is_trivial_pattern(&superset_glob(pat))
        }
        FindExpr::And(a, b) => expr_has_narrowing(a) || expr_has_narrowing(b),
        FindExpr::Or(a, b) => expr_has_narrowing(a) && expr_has_narrowing(b),
        _ => false,
    }
}

/// Globs of which every match of `e` satisfies at least one, on files, folders and dot-names alike.
fn required_name_globs(e: &FindExpr) -> Option<Vec<String>> {
    match e {
        FindExpr::Name { pat, .. } => {
            Some(vec![superset_glob(pat)]).filter(|g| !is_trivial_pattern(&g[0]))
        }
        FindExpr::And(a, b) => required_name_globs(a).or_else(|| required_name_globs(b)),
        FindExpr::Or(a, b) => {
            let mut globs = required_name_globs(a)?;
            globs.extend(required_name_globs(b)?);
            Some(globs)
        }
        _ => None,
    }
}

/// The value `e` has for everything inside a folder printed as `folder` (ending in `/`), if it is the
/// same throughout. With `anywhere`, `folder` is `/name/` and stands for that name at any depth.
fn value_inside(e: &FindExpr, folder: &[u8], anywhere: bool) -> Option<bool> {
    let both = |a, b| {
        (
            value_inside(a, folder, anywhere),
            value_inside(b, folder, anywhere),
        )
    };
    match e {
        FindExpr::True => Some(true),
        FindExpr::False => Some(false),
        FindExpr::Path { pat, case_fold } => (pat.ends_with('*')
            && !pat.ends_with("\\*")
            && (!anywhere || pat.starts_with('*'))
            && glob_match_fnmatch(pat.as_bytes(), folder, !*case_fold))
        .then_some(true),
        FindExpr::Name { .. } | FindExpr::Type(_) => None,
        FindExpr::Not(x) => value_inside(x, folder, anywhere).map(|v| !v),
        FindExpr::And(a, b) => match both(a, b) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        },
        FindExpr::Or(a, b) => match both(a, b) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), Some(false)) => Some(false),
            _ => None,
        },
    }
}

/// How `find` quotes a path in its messages, or `None` if they could be in another language.
fn error_quotes() -> Option<[&'static str; 2]> {
    let english = |v: &str| {
        let lang = v.split(['.', '@']).next().unwrap_or("");
        matches!(lang, "" | "C" | "POSIX" | "en_US")
    };
    let messages = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .find_map(|k| env::var(k).ok().filter(|v| !v.is_empty()))
        .unwrap_or_default();
    if !english(&messages) || env::var_os("LANGUAGE").is_some_and(|v| !v.is_empty()) {
        return None;
    }
    // SAFETY: called before any other thread exists; the returned string is copied from at once.
    let utf8 = unsafe {
        if libc::setlocale(libc::LC_ALL, c"".as_ptr()).is_null() {
            return None;
        }
        CStr::from_ptr(libc::nl_langinfo(libc::CODESET)).to_bytes() == b"UTF-8"
    };
    Some(if utf8 {
        ["\u{2018}", "\u{2019}"]
    } else {
        ["'", "'"]
    })
}

fn run_find(plan: &FindPlan, argv0: &OsStr, sink: &mut Sink) -> Result<i32, Stop> {
    if plan.type_mask == Some(0) {
        return Err(Stop::Source("impossible_type"));
    }
    let req_globs = required_name_globs(&plan.expr);
    let narrow = req_globs.as_deref().map_or_else(String::new, any_of);
    let req_globs_lower: Option<Vec<Vec<u8>>> = req_globs.as_ref().map(|gs| {
        gs.iter()
            .map(|g| g.to_ascii_lowercase().into_bytes())
            .collect()
    });
    let has_path = expr_has_path_or_false(&plan.expr);
    // Types are settled by the listing itself, so the expression sees its own type as given.
    let kind = plan
        .type_mask
        .unwrap_or(TYPE_FILE | TYPE_DIR | TYPE_SYMLINK);
    let wanted = plan.type_mask.unwrap_or(u8::MAX);
    let list_root = plan.min_depth.unwrap_or(0) == 0 && kind & TYPE_DIR != 0;

    let excluded = IGNORED_DIR_NAMES
        .iter()
        .filter(|n| value_inside(&plan.expr, &[b"/", **n, b"/"].concat(), true) == Some(false));
    let filtered = excluded
        .map(|n| String::from_utf8_lossy(n).into_owned())
        .collect();

    let printed = |t: &Target, rel: &[u8]| [&t.prefix[..], rel].concat();
    // Folders `find` may not open: it says so on stderr and carries on.
    let mut denied: Vec<Vec<u8>> = Vec::new();
    let mut quotes = ["", ""];
    let judge = |canon: &str, closed: bool| {
        let deeper = |rel: &str| plan.max_depth.is_none_or(|m| slash_depth(rel) + 1 < m);
        let inside = plan
            .targets
            .iter()
            .filter_map(|t| Some((t, below(t, canon)?)));
        let is_target = plan.targets.iter().any(|t| t.canon == canon);
        if !closed {
            let settled = !is_target
                && inside.clone().all(|(t, rel)| {
                    let folder = [&printed(t, rel.as_bytes())[..], b"/"].concat();
                    !deeper(rel) || value_inside(&plan.expr, &folder, false) == Some(false)
                });
            return Ok(if settled {
                Verdict::Filtered
            } else {
                Verdict::Walk(canon.to_string())
            });
        }
        let plain = |b: u8| b.is_ascii_alphanumeric() || b"/._-+@:,=% ".contains(&b);
        if is_target || plan.quit_first || !is_closed(canon) || !canon.bytes().all(plain) {
            return Err("unreadable_folder");
        }
        quotes = error_quotes().ok_or("localized_errors")?;
        for (t, rel) in inside.filter(|(_, rel)| deeper(rel)) {
            if !t.raw.bytes().all(plain) {
                return Err("unreadable_folder");
            }
            denied.push(printed(t, rel.as_bytes()));
        }
        Ok(Verdict::Skipped(canon.to_string()))
    };

    let out = RefCell::new(sink);
    let mut path_buf: Vec<u8> = Vec::with_capacity(512);
    let walk_keep = |name: &[u8], entry_kind: u8| -> bool {
        if entry_kind & wanted == 0 {
            return false;
        }
        if !has_path {
            eval_find_expr(&plan.expr, b"", name, kind)
        } else {
            req_globs_lower
                .as_ref()
                .is_none_or(|gs| gs.iter().any(|g| glob_match_fnmatch(g, name, false)))
        }
    };
    let mut listing = Listing {
        targets: &plan.targets,
        pass: pass_for(plan.type_mask),
        narrow: &narrow,
        min_depth: plan.min_depth,
        max_depth: plan.max_depth,
        collapse_ignored: !has_path,
        walk_keep: &walk_keep,
        filtered,
        skipped: Vec::new(),
        walked: Vec::new(),
        vouched: false,
    };
    listing.run(
        judge,
        |t| {
            let raw = t.raw.as_bytes();
            let name = base_name(t.raw.trim_end_matches('/').as_bytes());
            let name = if name.is_empty() { b"/" } else { name };
            if !list_root || !eval_find_expr(&plan.expr, raw, name, TYPE_DIR) {
                return Ok(true);
            }
            out.borrow_mut().line(&[raw])?;
            Ok(!plan.quit_first)
        },
        |t, rel, _| {
            path_buf.clear();
            path_buf.extend_from_slice(&t.prefix);
            path_buf.extend_from_slice(rel);
            if !eval_find_expr(&plan.expr, &path_buf, base_name(rel), kind) {
                return Ok(true);
            }
            out.borrow_mut().line(&[&path_buf])?;
            Ok(!plan.quit_first)
        },
    )?;
    let [open, close] = quotes;
    for path in &denied {
        eprintln!(
            "{}: {open}{}{close}: Permission denied",
            argv0.to_string_lossy(),
            String::from_utf8_lossy(path)
        );
    }
    Ok(i32::from(!denied.is_empty()))
}

// ============================================================================
// 3. `fd` / `fdfind` accelerator
// ============================================================================

struct FdPlan {
    matcher: Option<regex::bytes::Regex>,
    narrow: String,
    exts: Vec<String>,
    type_mask: Option<u8>,
    print0: bool,
    quiet: bool,
    read_ignore_files: bool,
    max_results: Option<usize>,
    max_depth: Option<usize>,
    min_depth: Option<usize>,
    targets: Vec<Target>,
    /// One per target.
    rules: Vec<FdRules>,
}

/// Translate an `fd` pattern into the regex `fd` itself runs on file names, plus a query for the index.
/// `None` when its meaning (or smart-case effect) is left to the real `fd`.
fn fd_name_regex(pat: &str, kind: FdPatKind, match_case: bool) -> Option<(String, String)> {
    if pat.contains('/') {
        return None;
    }
    let literals = |rx: &str| -> String {
        extract_regex_required_literals(rx, match_case)
            .iter()
            .map(|lit| format!("lit:\"{}\" ", escape_query_quotes(lit)))
            .collect()
    };
    match kind {
        FdPatKind::Fixed => {
            let rx = regex::escape(pat);
            let narrow = literals(&rx);
            Some((rx, narrow))
        }
        FdPatKind::Glob => {
            if pat.is_empty() || !pat.is_ascii() {
                return None;
            }
            let glob = globset::GlobBuilder::new(pat)
                .literal_separator(true)
                .build()
                .ok()?;
            // Alternatives in braces say nothing definite, so only what is around them narrows.
            let narrow = match (pat.find('{'), pat.rfind('}')) {
                (None, _) => superset_glob(pat),
                (Some(a), Some(b)) if a < b => {
                    superset_glob(&pat[..a]) + "*" + &superset_glob(&pat[b + 1..])
                }
                _ => return None,
            };
            Some((glob.regex().to_string(), any_of(&[narrow])))
        }
        FdPatKind::Regex | FdPatKind::Auto => {
            // `\W`, `\pL`, and `\x41` or `\u{41}`, which `fd` counts as an uppercase letter.
            let class_escape = pat.as_bytes().windows(2).any(|w| {
                w[0] == b'\\' && (w[1].is_ascii_uppercase() || matches!(w[1], b'p' | b'x' | b'u'))
            });
            (!class_escape && !pat.contains("(?")).then(|| (pat.to_string(), literals(pat)))
        }
    }
}

/// Whether `fd`'s rules depend on configuration this shim does not read.
fn has_unusual_fd_config() -> bool {
    let set = |k: &str| env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    let config = set("XDG_CONFIG_HOME").or_else(|| Some(set("HOME")?.join(".config")));
    config.is_none_or(|c| c.join("fd/ignore").exists())
        || set("GIT_CONFIG_GLOBAL").is_some()
        || set("GIT_CONFIG_SYSTEM").is_some()
        || Path::new("/etc/gitconfig").exists()
}

fn parse_fd_args(raw_args: &[OsString]) -> Result<FdPlan, &'static str> {
    let flags = parse_fd_flags(raw_args, FdMode::StrictShim)?;
    // Preserve LS_COLORS when invoked interactively in a terminal unless `--color=never`.
    match flags.color.as_str() {
        "never" => {}
        "auto" if flags.quiet || !io::stdout().is_terminal() => {}
        _ => return Err("tty_color"),
    }
    let type_mask = match flags.type_mask {
        0 => None,
        TYPE_FILE | TYPE_DIR | TYPE_SYMLINK => Some(flags.type_mask),
        _ => return Err("multi_fd_type"),
    };
    if flags.max_depth == Some(0) || flags.max_results == Some(0) {
        return Err("zero_limit");
    }
    let mut positionals = flags.positionals.into_iter();
    let pattern = positionals.next();
    let explicit: Vec<String> = if flags.search_paths.is_empty() {
        positionals.collect()
    } else if positionals.next().is_some() {
        return Err("pattern_and_paths");
    } else {
        flags.search_paths
    };
    // As a regex, `.` matches every name.
    let is_regex = flags.pat_kind == FdPatKind::Regex;
    let pattern = pattern.filter(|p| !p.is_empty() && !(p == "." && is_regex));

    let cwd = logical_cwd()?;
    let mut targets = Vec::new();
    for raw in &explicit {
        let mut t = resolve_target(raw, &cwd)?;
        if flags.absolute_path {
            if raw.split('/').any(|c| c == "..") {
                return Err("dotdot_absolute");
            }
            t.prefix = with_slash(&t.canon);
        } else if raw.starts_with('.') && raw.split('/').all(|c| c.is_empty() || c == ".") {
            // `fd` prints `./x` however the current folder is spelled.
            t.prefix = b"./".to_vec();
        }
        targets.push(t);
    }
    if targets.is_empty() {
        let mut t = resolve_target(".", &cwd)?;
        if flags.absolute_path {
            t.prefix = with_slash(&t.canon);
        } else if !flags.print0 {
            t.prefix.clear();
        }
        targets.push(t);
    }

    let mut matcher = None;
    let mut narrow = String::new();
    if let Some(pat) = &pattern {
        // `fd` stops with a hint when only hidden names could match and those are off.
        let after_anchor = pat.trim_start_matches(['(', '^']);
        let only_hidden = match flags.pat_kind {
            FdPatKind::Fixed => false,
            FdPatKind::Glob => pat.starts_with(['.', '\\', '{']) || pat.starts_with("[."),
            _ => {
                pat[..pat.len() - after_anchor.len()].contains('^')
                    && after_anchor.starts_with(['\\', '['])
                    && after_anchor.get(1..2) == Some(".")
            }
        };
        if only_hidden && !flags.include_hidden {
            return Err("hidden_only_pattern");
        }
        let match_case = flags
            .case_sensitive
            .unwrap_or_else(|| pat.chars().any(char::is_uppercase));
        let (rx, query) =
            fd_name_regex(pat, flags.pat_kind, match_case).ok_or("complex_pattern")?;
        let built = regex::bytes::RegexBuilder::new(&rx)
            .case_insensitive(!match_case)
            .dot_matches_new_line(true)
            .build();
        matcher = Some(built.map_err(|_| "bad_regex")?);
        narrow = query;
    }
    if flags.exts.iter().any(|e| !e.is_ascii() || e.contains('/')) {
        return Err("complex_extension");
    }
    let ext_globs: Vec<String> = flags
        .exts
        .iter()
        .map(|e| superset_glob(&format!("*.{e}")))
        .collect();
    narrow = format!("{narrow} {}", any_of(&ext_globs));

    let has_narrow = !narrow.trim().is_empty() || flags.max_depth.is_some_and(|d| d <= 2);
    if !has_narrow
        && targets
            .iter()
            .any(|t| is_umbrella_canon_root(Path::new(&t.canon)))
    {
        return Err("umbrella_dir");
    }
    let within = |a: &Target, b: &Target| a.canon == b.canon || below(b, &a.canon).is_some();
    if (1..targets.len()).any(|i| {
        let (t, before) = (&targets[i], &targets[..i]);
        before.iter().any(|u| within(t, u) || within(u, t))
    }) {
        return Err("overlapping_targets");
    }
    // `fd` anchors `-E a/b` at its first folder only, and versions differ on an empty `-E`.
    if flags
        .excludes
        .iter()
        .any(|e| e.is_empty() || targets.len() > 1 && e.contains('/'))
    {
        return Err("complex_exclude");
    }
    if flags.skip_ignored && has_unusual_fd_config() {
        return Err("fd_config");
    }
    let rules = targets
        .iter()
        .map(|t| {
            FdRules::new(
                &t.canon,
                &cwd,
                &flags.excludes,
                flags.skip_ignored,
                flags.include_hidden,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;

    Ok(FdPlan {
        matcher,
        narrow,
        exts: flags.exts,
        type_mask,
        print0: flags.print0,
        quiet: flags.quiet,
        read_ignore_files: flags.skip_ignored,
        max_results: flags.max_results,
        max_depth: flags.max_depth,
        min_depth: flags.min_depth,
        targets,
        rules,
    })
}

fn fd_name_matches(plan: &FdPlan, name: &[u8]) -> bool {
    plan.matcher.as_ref().is_none_or(|m| m.is_match(name))
        && (plan.exts.is_empty()
            || plan.exts.iter().any(|e| {
                name.len() > e.len() + 1
                    && name[name.len() - e.len() - 1] == b'.'
                    && name[name.len() - e.len()..].eq_ignore_ascii_case(e.as_bytes())
            }))
}

fn run_fd(plan: &mut FdPlan, sink: &mut Sink) -> Result<i32, Stop> {
    /// `fd` sorts what it finds unless there is a lot of it.
    const SORT_UP_TO: usize = 1_000;
    let mut rules = std::mem::take(&mut plan.rules);
    let plan = &*plan;
    let index_of = |t: &Target| plan.targets.iter().position(|x| std::ptr::eq(x, t));
    // `fd` passes over folders it may not open without a word, and never opens those its rules skip.
    let judge = |rules: &mut [FdRules], canon: &str, closed: bool| {
        if closed {
            return if is_closed(canon) && plan.targets.iter().all(|t| t.canon != canon) {
                Ok(Verdict::Skipped(canon.to_string()))
            } else {
                Err("unreadable_folder")
            };
        }
        let dir = plan
            .targets
            .iter()
            .zip(rules)
            .filter(|(t, _)| below(t, canon).is_some())
            .find_map(|(_, r)| r.first_skipped(canon.as_bytes()));
        Ok(match dir.map(String::from_utf8) {
            Some(Ok(dir)) => Verdict::Skipped(dir),
            _ => Verdict::Walk(canon.to_string()),
        })
    };
    let names = RULE_NAMES.map(|n| format!("glob:\"{n}\""));
    let rule_files = format!("<{}>", names.join(" | "));
    let wanted_fd = plan.type_mask.unwrap_or(u8::MAX);
    let walk_keep_fd = |name: &[u8], kind: u8| -> bool {
        (plan.read_ignore_files
            && kind == TYPE_FILE
            && RULE_NAMES.iter().any(|r| r.as_bytes() == name))
            || (kind & wanted_fd != 0 && fd_name_matches(plan, name))
    };
    let mut listing = Listing {
        targets: &plan.targets,
        pass: Pass::Any,
        narrow: "",
        min_depth: None,
        max_depth: plan.max_depth,
        collapse_ignored: true,
        walk_keep: &walk_keep_fd,
        filtered: Vec::new(),
        skipped: Vec::new(),
        walked: Vec::new(),
        vouched: false,
    };
    if plan.read_ignore_files {
        let mut found: Vec<HashSet<Vec<u8>>> = vec![HashSet::new(); plan.targets.len()];
        listing.narrow = &rule_files;
        listing.run(
            |canon, closed| judge(&mut rules, canon, closed),
            |_| Ok(true),
            |t, rel, _| {
                if !RULE_NAMES.iter().any(|n| n.as_bytes() == base_name(rel)) {
                    return Ok(true);
                }
                let dir = &rel[..rel.len() - base_name(rel).len()];
                let dir = [t.canon.trim_end_matches('/').as_bytes(), b"/", dir].concat();
                if let Some(i) = index_of(t) {
                    found[i].insert(dir[..dir.len() - 1].to_vec());
                }
                Ok(true)
            },
        )?;
        for (r, dirs) in rules.iter_mut().zip(found) {
            r.only_in(dirs);
        }
    }
    listing.pass = pass_for(plan.type_mask);
    listing.narrow = &plan.narrow;
    listing.min_depth = plan.min_depth;

    // Without a folder in front, `fd` keeps names like `-x` from looking like options.
    let bare = plan.targets[0].prefix.is_empty();
    let dot = |line: &[u8]| -> &'static [u8] {
        if bare && line.starts_with(b"-") {
            b"./"
        } else {
            b""
        }
    };
    let mut sorted: Vec<Vec<u8>> = Vec::new();
    let mut found = 0usize;
    let max = plan.max_results.unwrap_or(usize::MAX);
    let mut path: Vec<u8> = Vec::with_capacity(512);
    let shared = RefCell::new(rules);
    listing.run(
        |canon, closed| judge(&mut shared.borrow_mut(), canon, closed),
        |_| Ok(true),
        |t, rel, is_dir| {
            if !fd_name_matches(plan, base_name(rel)) {
                return Ok(true);
            }
            path.clear();
            path.extend_from_slice(t.canon.trim_end_matches('/').as_bytes());
            path.push(b'/');
            path.extend_from_slice(rel);
            let rules = &mut shared.borrow_mut()[index_of(t).unwrap_or(0)];
            let admitted = rules.admits(&path, is_dir);
            if rules.unsure {
                return Err(Stop::Source("unusual_ignore_file"));
            }
            if !admitted {
                return Ok(true);
            }
            found += 1;
            if plan.quiet {
                return Ok(false);
            }
            let slash: &[u8] = if is_dir { b"/" } else { b"" };
            if found <= SORT_UP_TO {
                sorted.push([&t.prefix[..], rel, slash].concat());
            } else {
                for line in sorted.drain(..) {
                    sink.line(&[dot(&line), &line])?;
                }
                sink.line(&[dot(rel), &t.prefix, rel, slash])?;
            }
            Ok(found < max)
        },
    )?;
    sorted.sort_by(|a, b| Path::new(OsStr::from_bytes(a)).cmp(Path::new(OsStr::from_bytes(b))));
    for line in &sorted {
        sink.line(&[dot(line), line])?;
    }
    Ok(i32::from(plan.quiet && found == 0))
}

fn main() {
    install_sigpipe_ignore();
    let mut raw_args: Vec<OsString> = env::args_os().skip(1).collect();
    let (kind, argv0) = detect_prog_and_argv0(&mut raw_args);

    let t0 = Instant::now();
    let outcome = match kind {
        ProgKind::Plocate | ProgKind::Locate => parse_plocate_args(&raw_args).and_then(|plan| {
            let mut sink = Sink::new(plan.print0);
            let res = run_plocate(&plan, &mut sink);
            sink.finish(kind, t0, res)
        }),
        // No socket (daemon stopped, or a sandbox that hides it): straight to the real tool.
        ProgKind::Find | ProgKind::Fd | ProgKind::Fdfind
            if fs::symlink_metadata(zenfind_core::paths::preferred_socket_path()).is_err() =>
        {
            exec_real(kind, &argv0, &raw_args, None)
        }
        ProgKind::Find => parse_find_args(&raw_args).and_then(|plan| {
            let mut sink = Sink::new(plan.print0);
            let res = run_find(&plan, &argv0, &mut sink);
            sink.finish(kind, t0, res)
        }),
        ProgKind::Fd | ProgKind::Fdfind => parse_fd_args(&raw_args).and_then(|mut plan| {
            let mut sink = Sink::new(plan.print0);
            let res = run_fd(&mut plan, &mut sink);
            sink.finish(kind, t0, res)
        }),
    };

    match outcome {
        Ok(code) => std::process::exit(code),
        Err(reason) => exec_real(kind, &argv0, &raw_args, Some(reason)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_parser_supports_boolean_ast_and_rejects_side_effect_actions() {
        let ok = parse_find_args(&[
            OsString::from("."),
            OsString::from("-maxdepth"),
            OsString::from("4"),
            OsString::from("("),
            OsString::from("-name"),
            OsString::from("*.rs"),
            OsString::from("-o"),
            OsString::from("-name"),
            OsString::from("*.toml"),
            OsString::from(")"),
            OsString::from("-not"),
            OsString::from("-path"),
            OsString::from("*/target/*"),
        ])
        .unwrap();
        assert_eq!(ok.max_depth, Some(4));
        let inside = |name: &str| value_inside(&ok.expr, format!("/{name}/").as_bytes(), true);
        assert_eq!((inside("target"), inside("vendor")), (Some(false), None));

        // `-exec` and `-delete` MUST delegate to `/usr/bin/find`.
        assert!(
            parse_find_args(&[
                OsString::from("."),
                OsString::from("-name"),
                OsString::from("*.tmp"),
                OsString::from("-delete"),
            ])
            .is_err()
        );
        // Unparenthesized `-o` before `-print0` binds tightly in GNU `find` -> must delegate!
        assert!(
            parse_find_args(&[
                OsString::from("."),
                OsString::from("-name"),
                OsString::from("a"),
                OsString::from("-o"),
                OsString::from("-name"),
                OsString::from("b"),
                OsString::from("-print0"),
            ])
            .is_err()
        );
    }

    #[test]
    fn plocate_parser_covers_common_agent_flags() {
        let p = parse_plocate_args(&[
            OsString::from("-il"),
            OsString::from("50"),
            OsString::from("-b"),
            OsString::from("Cargo.toml"),
        ])
        .unwrap();
        assert!(p.ignore_case);
        assert!(p.basename_only);
        assert_eq!(p.limit, Some(50));
        assert_eq!(p.patterns, vec!["Cargo.toml"]);

        // POSIX regex `[!a]` keeps literal `!` (`^` negates), and PCRE `(?` delegates!
        assert_eq!(
            posix_to_rust_regex("ws/[!a]foo", true).as_deref(),
            Some("ws/[!a]foo")
        );
        assert_eq!(
            posix_to_rust_regex("ws/[^a]foo", true).as_deref(),
            Some("ws/[^a]foo")
        );
        assert!(posix_to_rust_regex("(?i)readme", false).is_none());

        // sibling `foo-bar/` (`'-' < '/'`) never shadows `foo/` or `foo`!
        let mut left_out = vec![b"/repo/foo-bar/".to_vec(), b"/repo/foo/".to_vec()];
        left_out.sort_unstable();
        assert!(is_in_sorted_slash_dirs(&left_out, b"/repo/foo"));
        assert!(is_in_sorted_slash_dirs(&left_out, b"/repo/foo/child.rs"));
        assert!(is_in_sorted_slash_dirs(&left_out, b"/repo/foo-bar"));
        assert!(is_in_sorted_slash_dirs(&left_out, b"/repo/foo-bar/x"));
        assert!(!is_in_sorted_slash_dirs(&left_out, b"/repo/foo-baz"));
        assert!(!is_in_sorted_slash_dirs(&left_out, b"/repo/fo"));

        // deeply nested `(` delegates cleanly instead of stack-overflowing
        let mut deep: Vec<OsString> = vec![OsString::from(".")];
        deep.extend((0..300).map(|_| OsString::from("(")));
        deep.push(OsString::from("-true"));
        deep.extend((0..300).map(|_| OsString::from(")")));
        assert!(parse_find_args(&deep).is_err());
    }
}
