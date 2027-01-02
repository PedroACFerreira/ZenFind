//! Loop-safe `find`, `fd`/`fdfind`, and `plocate`/`locate` accelerator shim for ZenFind (`zf-shim`).
//!
//! Safety & parity invariants:
//! 1. Loop immunity via `(st_dev, st_ino)` self-check, embedded `SHIM_BINARY_MARKER`,
//!    root-owned `/usr/bin/<prog>` fast path, and a `ZF_SHIM_DEPTH` ceiling.
//! 2. Any unsupported flag, action (`-exec`, `-delete`, `-ok`, `-ls`, `fd -x/-X`),
//!    `--help` / `--version`, unfollowed symlinked root prefix or volatile tree (`/tmp`, `/proc`, `/sys`, `/dev`)
//!    immediately `exec`s the real system binary. So does a folder `zenfindd` cannot vouch for, unless
//!    the search leaves it out, reports it as closed, or it is small enough to read from disk here.
//! 3. The index only narrows candidates: every printed path passed the real tool's own matching rules.
//! 4. Nothing is written before the daemon vouched for every target, so handing over never repeats output.
//! 5. Zero personal or hardcoded user paths.

mod fd;
mod find;
mod listing;
mod plocate;
#[cfg(test)]
mod tests;

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::hint::black_box;
use std::io::{self, IsTerminal, Read, Write};
#[cfg(unix)]
use std::os::unix::{fs::MetadataExt, process::CommandExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
#[cfg(unix)]
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::common::{install_sigpipe_ignore, is_broken_pipe, is_trivial_pattern};
use crate::fd_engine::is_fd_exec_reason;
use memchr::memmem;
use zenfind_core::query::match_glob_bracket;
use zenfind_core::telemetry::record_event;

#[cfg(not(unix))]
use portable::MetadataExt;

/// Lets this module compile where files have no Unix metadata. [`shim_main`] starts the real tool there
/// before any of it is asked for.
#[cfg(not(unix))]
pub(crate) mod portable {
    use std::ffi::OsStr;

    pub const R_OK: i32 = 4;
    pub const W_OK: i32 = 2;
    pub const X_OK: i32 = 1;

    pub trait OsStrExt {
        fn as_bytes(&self) -> &[u8];
        fn from_bytes(bytes: &[u8]) -> &Self;
    }

    impl OsStrExt for OsStr {
        fn as_bytes(&self) -> &[u8] {
            self.as_encoded_bytes()
        }

        fn from_bytes(bytes: &[u8]) -> &Self {
            Self::new(std::str::from_utf8(bytes).unwrap_or(""))
        }
    }

    macro_rules! no_metadata {
        ($($field:ident: $ty:ty),+) => {
            pub trait MetadataExt {
                $(fn $field(&self) -> $ty {
                    0
                })+
            }
        };
    }
    no_metadata!(
        dev: u64, ino: u64, uid: u32, gid: u32, mode: u32, nlink: u64, blocks: u64,
        mtime: i64, mtime_nsec: i64, atime: i64, atime_nsec: i64, ctime: i64, ctime_nsec: i64
    );

    impl MetadataExt for std::fs::Metadata {}
}

#[used]
static SHIM_BINARY_MARKER: &[u8; 32] = b"ZENFIND_SHIM_BINARY_MARKER_V01\0\0";

static STDOUT_WAS_CLOSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[used]
#[cfg_attr(target_os = "linux", unsafe(link_section = ".init_array"))]
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__DATA,__mod_init_func,mod_init_funcs")
)]
static INIT_CHECK_STDOUT: extern "C" fn() = {
    extern "C" fn check() {
        if unsafe { libc::fcntl(libc::STDOUT_FILENO, libc::F_GETFD) } < 0 {
            STDOUT_WAS_CLOSED.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
    check
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ProgKind {
    Find,
    Fd,
    Fdfind,
    Plocate,
    Locate,
}

const SYS_FIND: &[&str] = &[
    "/usr/bin/find",
    "/bin/find",
    "/usr/local/bin/find",
    "/opt/homebrew/bin/gfind",
];
/// Debian and Ubuntu call it `fdfind` and keep an `fd` outside `PATH`.
const SYS_FD: &[&str] = &[
    "/usr/bin/fd",
    "/usr/bin/fdfind",
    "/bin/fd",
    "/bin/fdfind",
    "/usr/lib/cargo/bin/fd",
    "/usr/local/bin/fd",
    "/opt/homebrew/bin/fd",
];
const SYS_PLOCATE: &[&str] = &[
    "/usr/bin/plocate",
    "/usr/bin/locate",
    "/usr/bin/mlocate",
    "/bin/plocate",
    "/bin/locate",
];

type ProgSpec = (
    &'static str,
    &'static str,
    &'static [&'static str],
    &'static [&'static str],
);

impl ProgKind {
    fn from_name(s: &str) -> Option<Self> {
        match s {
            "find" => Some(Self::Find),
            "fd" => Some(Self::Fd),
            "fdfind" => Some(Self::Fdfind),
            "plocate" => Some(Self::Plocate),
            "locate" => Some(Self::Locate),
            _ => None,
        }
    }

    fn spec(self) -> ProgSpec {
        match self {
            Self::Find => ("find", "ZF_REAL_FIND", &["find"], SYS_FIND),
            Self::Fd => ("fd", "ZF_REAL_FD", &["fd", "fdfind"], SYS_FD),
            Self::Fdfind => ("fdfind", "ZF_REAL_FD", &["fdfind", "fd"], SYS_FD),
            Self::Plocate => (
                "plocate",
                "ZF_REAL_PLOCATE",
                &["plocate", "locate"],
                SYS_PLOCATE,
            ),
            Self::Locate => (
                "locate",
                "ZF_REAL_PLOCATE",
                &["locate", "plocate"],
                SYS_PLOCATE,
            ),
        }
    }

    fn as_str(self) -> &'static str {
        self.spec().0
    }
}

#[cfg(unix)]
fn is_this_exe(_cand: &Path, meta: &fs::Metadata) -> bool {
    static SELF_ID: OnceLock<Option<(u64, u64)>> = OnceLock::new();
    let id = |m: &fs::Metadata| (m.dev(), m.ino());
    let own = SELF_ID.get_or_init(|| {
        env::current_exe()
            .and_then(fs::metadata)
            .ok()
            .map(|m| id(&m))
    });
    *own == Some(id(meta))
}

#[cfg(not(unix))]
fn is_this_exe(cand: &Path, _meta: &fs::Metadata) -> bool {
    let own = env::current_exe().and_then(fs::canonicalize);
    own.is_ok_and(|own| fs::canonicalize(cand).is_ok_and(|c| c == own))
}

#[cfg(unix)]
fn is_superuser() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// Without file owners no binary can be trusted for belonging to root.
#[cfg(not(unix))]
fn is_superuser() -> bool {
    true
}

/// `name` without the `.exe` that programs have on Windows.
fn without_exe_suffix(name: &str) -> &str {
    name.strip_suffix(env::consts::EXE_SUFFIX).unwrap_or(name)
}

const fn xor_bytes<const N: usize>(src: &[u8; N], key: u8) -> [u8; N] {
    let (mut out, mut i) = ([0u8; N], 0);
    while i < N {
        out[i] = src[i] ^ key;
        i += 1;
    }
    out
}

fn is_shim_filename(p: &Path) -> bool {
    p.file_name().and_then(|s| s.to_str()).is_some_and(|n| {
        matches!(without_exe_suffix(n), "zf" | "zfd")
            || n.starts_with("zf-shim")
            || n.starts_with("zenfind-shim")
    })
}

fn has_shim_name(cand: &Path) -> bool {
    is_shim_filename(cand)
        || (fs::symlink_metadata(cand).is_ok_and(|m| m.file_type().is_symlink())
            && fs::canonicalize(cand).is_ok_and(|c| is_shim_filename(&c)))
}

/// Zero-heap-allocation rolling scan for `SHIM_BINARY_MARKER` using `memmem`.
fn contains_shim_marker(cand: &Path) -> bool {
    const MASKED: [u8; 30] = xor_bytes(b"ZENFIND_SHIM_BINARY_MARKER_V01", 0x5a);
    let k = black_box(0x5au8);
    let needle: [u8; 30] = std::array::from_fn(|i| black_box(MASKED[i]) ^ k);
    const CHUNK: usize = 64 * 1024;
    const CARRY: usize = MASKED.len() - 1;
    const MAX_SCAN: usize = 8 * 1024 * 1024;

    let Ok(mut f) = fs::File::open(cand) else {
        return false;
    };
    let mut win = [0u8; CARRY + CHUNK];
    let (mut carry_len, mut total) = (0usize, 0usize);
    while total < MAX_SCAN {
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

pub(super) fn is_self_binary(cand: &Path, meta: &fs::Metadata) -> bool {
    if is_this_exe(cand, meta) {
        return true;
    }
    let in_sys_dir = matches!(
        cand.parent().and_then(Path::to_str),
        Some("/usr/bin" | "/bin" | "/sbin" | "/usr/sbin")
    );
    if meta.uid() == 0 && in_sys_dir && !is_shim_filename(cand) {
        return false;
    }
    has_shim_name(cand) || contains_shim_marker(cand)
}

fn classify_real_bin(cand: &Path, kind: ProgKind) -> Option<bool> {
    let meta = fs::metadata(cand).ok().filter(|m| m.is_file())?;
    if is_self_binary(cand, &meta) {
        return None;
    }
    let sys_cands = kind.spec().3;
    let is_root_sys =
        meta.uid() == 0 && !is_superuser() && cand.to_str().is_some_and(|s| sys_cands.contains(&s));
    Some(is_root_sys)
}

fn current_shim_depth() -> u32 {
    env::var("ZF_SHIM_DEPTH")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

const MAX_SHIM_DEPTH: u32 = 32;

pub(super) fn resolve_real_bin(kind: ProgKind) -> Option<(PathBuf, bool)> {
    let (_, env_var, search_names, sys_cands) = kind.spec();
    let check = |p: PathBuf| classify_real_bin(&p, kind).map(|sys| (p, sys));
    let from_system = || sys_cands.iter().map(PathBuf::from).find_map(check);
    let from_env = || {
        env::var_os(env_var)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .and_then(check)
    };
    let from_path = |suffix: &str| {
        #[cfg(windows)]
        let exts: Vec<String> = env::var("PATHEXT")
            .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string())
            .split(';')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        #[cfg(not(windows))]
        let exts: Vec<String> = vec![env::consts::EXE_SUFFIX.to_string()];
        env::split_paths(&env::var_os("PATH")?)
            .filter(|d| d.is_absolute())
            .flat_map(|d| {
                let exts = &exts;
                search_names.iter().flat_map(move |n| {
                    let d = d.clone();
                    exts.iter()
                        .map(move |ext| d.join(format!("{n}{suffix}{ext}")))
                })
            })
            .find_map(check)
    };
    let d = current_shim_depth();
    if d > MAX_SHIM_DEPTH {
        return None;
    }
    let primary = if d == 0 {
        from_env().or_else(|| from_path("")).or_else(from_system)
    } else {
        from_system().or_else(from_env).or_else(|| from_path(""))
    };
    primary.or_else(|| from_path(".stock"))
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
    let bn = without_exe_suffix(&bn);
    if matches!(bn, "zf-shim" | "zenfind-shim")
        && let Some(k) = raw_args
            .first()
            .and_then(|s| s.to_str())
            .and_then(ProgKind::from_name)
    {
        return (k, raw_args.remove(0));
    }
    (ProgKind::from_name(bn).unwrap_or(ProgKind::Find), arg0)
}

/// Ends this process the way the real tool ended, so the caller sees the signal itself. Shells act on
/// that: a script stops at Ctrl+C only if the tool died of `SIGINT`.
#[cfg(unix)]
fn die_by_signal(sig: i32) -> ! {
    unsafe {
        // The tool already left a core dump if it was going to.
        let no_core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &no_core);
        libc::signal(sig, libc::SIG_DFL);
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, sig);
        libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        libc::raise(sig);
    }
    std::process::exit(128 + sig);
}

fn exit_like(status: ExitStatus) -> ! {
    #[cfg(unix)]
    if let Some(sig) = std::os::unix::process::ExitStatusExt::signal(&status) {
        die_by_signal(sig);
    }
    std::process::exit(status.code().unwrap_or(1));
}

/// Runs the real tool as a child that gets Ctrl+C itself and does not outlive this process.
#[cfg(unix)]
fn run_child(mut cmd: Command, stdout_closed: bool) -> io::Result<ExitStatus> {
    let shim_pid = std::process::id() as libc::pid_t;
    let prev_int = unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };
    let prev_quit = unsafe { libc::signal(libc::SIGQUIT, libc::SIG_IGN) };
    unsafe {
        cmd.pre_exec(move || {
            #[cfg(target_os = "linux")]
            let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
            if libc::getppid() != shim_pid {
                libc::_exit(1);
            }
            if stdout_closed {
                libc::close(libc::STDOUT_FILENO);
            }
            libc::signal(libc::SIGINT, prev_int);
            libc::signal(libc::SIGQUIT, prev_quit);
            Ok(())
        });
    }
    let status = cmd.status();
    unsafe {
        libc::signal(libc::SIGINT, prev_int);
        libc::signal(libc::SIGQUIT, prev_quit);
    }
    status
}

#[cfg(not(unix))]
fn run_child(mut cmd: Command, _stdout_closed: bool) -> io::Result<ExitStatus> {
    cmd.status()
}

/// Turns this process into `cmd`, or runs it and exits like it where a process cannot be replaced.
/// Returns only if `cmd` could not be started.
#[cfg(unix)]
fn become_command(mut cmd: Command, stdout_closed: bool) -> io::Error {
    if stdout_closed {
        unsafe { libc::close(libc::STDOUT_FILENO) };
    }
    cmd.exec()
}

#[cfg(not(unix))]
fn become_command(cmd: Command, stdout_closed: bool) -> io::Error {
    match run_child(cmd, stdout_closed) {
        Ok(status) => exit_like(status),
        Err(e) => e,
    }
}

fn exec_real(kind: ProgKind, argv0: &OsStr, raw_args: &[OsString], reason: Option<&str>) -> ! {
    let Some((real_bin, is_root_sys)) = resolve_real_bin(kind) else {
        let (name, env_var, _, _) = kind.spec();
        eprintln!(
            "zf-shim: could not locate system `{name}` binary (set {env_var}=/path/to/{name})"
        );
        std::process::exit(127);
    };
    let cur_depth = current_shim_depth();
    let next_depth =
        (cur_depth > 0 || !is_root_sys).then(|| cur_depth.saturating_add(1).to_string());
    let build_cmd = || {
        let mut c = Command::new(&real_bin);
        if let Some(ref d) = next_depth {
            c.env("ZF_SHIM_DEPTH", d);
        }
        #[cfg(unix)]
        c.arg0(argv0);
        #[cfg(not(unix))]
        let _ = argv0;
        c.args(raw_args);
        c
    };

    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let stdout_closed = STDOUT_WAS_CLOSED.load(std::sync::atomic::Ordering::Relaxed);

    if let Some(r) = reason {
        let is_exec = r == "exec_flag" || is_fd_exec_reason(r);
        if !is_exec && zenfind_core::telemetry::is_telemetry_enabled() {
            let child_cmd = build_cmd();
            let t0 = Instant::now();
            if let Ok(status) = run_child(child_cmd, stdout_closed) {
                zenfind_core::telemetry::record_event_with_metrics(
                    kind.as_str(),
                    &format!("passthrough:{r}"),
                    t0.elapsed().as_micros() as u64,
                    zenfind_core::telemetry::child_cpu_us(),
                    zenfind_core::protocol::current_hwm_kib(),
                    0,
                    None,
                );
                exit_like(status);
            }
        }
        record_event(kind.as_str(), &format!("passthrough:{r}"), 0, 0);
    }
    let err = become_command(build_cmd(), stdout_closed);
    eprintln!("zf-shim: failed to exec {}: {err}", real_bin.display());
    std::process::exit(127);
}

#[cfg(unix)]
pub(super) fn ensure_locale_init() {
    static LOCALE_INIT: OnceLock<()> = OnceLock::new();
    LOCALE_INIT.get_or_init(|| unsafe {
        let empty = c"".as_ptr();
        let _ = libc::setlocale(libc::LC_CTYPE, empty);
        let _ = libc::setlocale(libc::LC_COLLATE, empty);
    });
}

pub(super) fn is_utf8_locale() -> bool {
    match ["LC_ALL", "LC_CTYPE", "LANG"]
        .iter()
        .find_map(|k| env::var(k).ok().filter(|v| !v.is_empty()))
    {
        Some(v) => {
            let v = v.to_ascii_lowercase();
            v.contains("utf-8") || v.contains("utf8")
        }
        // musl `setlocale(LC_CTYPE, "")` installs `C.UTF-8` when locale env vars are unset.
        None => cfg!(target_env = "musl"),
    }
}

fn skip_posix_glob_bracket(rest: &[u8]) -> Option<usize> {
    let mut k = usize::from(matches!(rest.first(), Some(b'!' | b'^')));
    k += usize::from(rest.get(k) == Some(&b']'));
    while k < rest.len() {
        if rest[k] == b'\\' {
            k = k.checked_add(2)?;
            if k > rest.len() {
                return None;
            }
            continue;
        }
        if rest[k] == b'['
            && let Some(&d @ (b':' | b'.' | b'=')) = rest.get(k + 1)
            && let Some(rel) = rest.get(k + 2..)?.windows(2).position(|w| w == [d, b']'])
        {
            k += 4 + rel;
            continue;
        }
        if rest[k] == b']' {
            return Some(k + 1);
        }
        k += 1;
    }
    None
}

/// Whether `glob_match_fnmatch` agrees with `fnmatch(3)` on `pat` without calling into libc.
pub(super) fn is_portable_glob(pat: &str) -> bool {
    let dangling = pat.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 1;
    let bracket = pat.contains('[');
    let exotic =
        bracket && (!pat.is_ascii() || ["[:", "[.", "[=", "-"].iter().any(|c| pat.contains(c)));
    !dangling && !exotic && (is_utf8_locale() || !(bracket || pat.contains('?')))
}

/// Whether `match_posix_glob` can evaluate `pat` with exact `fnmatch(3)` semantics.
pub(super) fn is_supported_glob(pat: &str, case_fold: bool) -> bool {
    if pat.contains('\0') {
        return false;
    }
    if cfg!(all(
        unix,
        not(target_os = "illumos"),
        not(target_os = "solaris")
    )) || (cfg!(unix) && !case_fold)
    {
        true
    } else {
        (!case_fold || pat.is_ascii()) && is_portable_glob(pat)
    }
}

#[cfg(unix)]
fn fnmatch_os(pat: &[u8], text: &[u8], case_sensitive: bool) -> bool {
    if pat.contains(&0) || text.contains(&0) {
        return false;
    }
    ensure_locale_init();
    #[cfg(not(any(target_os = "illumos", target_os = "solaris")))]
    let flags: libc::c_int = if case_sensitive {
        0
    } else {
        libc::FNM_CASEFOLD
    };
    #[cfg(any(target_os = "illumos", target_os = "solaris"))]
    let flags: libc::c_int = {
        if !case_sensitive {
            return zenfind_core::query::glob_match_fnmatch(pat, text, false);
        }
        0
    };
    let mut p_stack = [0u8; 256];
    let mut t_stack = [0u8; 512];
    let p_heap;
    let t_heap;
    let p_ptr = if pat.len() < p_stack.len() {
        p_stack[..pat.len()].copy_from_slice(pat);
        p_stack[pat.len()] = 0;
        p_stack.as_ptr().cast::<libc::c_char>()
    } else {
        p_heap = [pat, b"\0"].concat();
        p_heap.as_ptr().cast::<libc::c_char>()
    };
    let t_ptr = if text.len() < t_stack.len() {
        t_stack[..text.len()].copy_from_slice(text);
        t_stack[text.len()] = 0;
        t_stack.as_ptr().cast::<libc::c_char>()
    } else {
        t_heap = [text, b"\0"].concat();
        t_heap.as_ptr().cast::<libc::c_char>()
    };
    unsafe { libc::fnmatch(p_ptr, t_ptr, flags) == 0 }
}

/// Evaluates `pat` against `text` using zero-alloc `glob_match_fnmatch` when portable and
/// libc `fnmatch(3)` for locale ranges, POSIX classes, backslash escapes, or non-ASCII `-iname`.
pub(super) fn match_posix_glob(pat: &str, text: &[u8], case_sensitive: bool) -> bool {
    if (case_sensitive || pat.is_ascii()) && is_portable_glob(pat) {
        return zenfind_core::query::glob_match_fnmatch(pat.as_bytes(), text, case_sensitive);
    }
    #[cfg(unix)]
    {
        fnmatch_os(pat.as_bytes(), text, case_sensitive)
    }
    #[cfg(not(unix))]
    {
        zenfind_core::query::glob_match_fnmatch(pat.as_bytes(), text, case_sensitive)
    }
}

/// A `*`-only glob matching everything `pat` matches and possibly more.
pub(super) fn superset_glob(pat: &str) -> String {
    let b = pat.as_bytes();
    let mut out = String::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        let mut c = b[i];
        i += 1;
        if c == b'[' {
            let skip = skip_posix_glob_bracket(&b[i..])
                .or_else(|| match_glob_bracket(&b[i..], 0, true).map(|(_, len)| len))
                .unwrap_or(0);
            i += skip;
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

pub(super) fn longest_literal(pat: &str) -> String {
    superset_glob(pat)
        .split('*')
        .max_by_key(|s| s.len())
        .unwrap_or("")
        .to_string()
}

pub(super) fn has_glob_meta(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, b'*' | b'?' | b'[' | b'\\'))
}

pub(super) fn compile_bytes_regex(
    rx: &str,
    ignore_case: bool,
    unicode: bool,
    size_limit: Option<usize>,
) -> Result<regex::bytes::Regex, &'static str> {
    let mut b = regex::bytes::RegexBuilder::new(rx);
    b.case_insensitive(ignore_case)
        .unicode(unicode)
        .dot_matches_new_line(true);
    if let Some(lim) = size_limit {
        b.size_limit(lim);
    }
    b.build().map_err(|_| "bad_regex")
}

pub(super) fn base_name(path: &[u8]) -> &[u8] {
    path.rsplit(|&b| b == b'/').next().unwrap_or(path)
}

pub(super) fn any_of(globs: &[String]) -> String {
    if globs.is_empty() || globs.len() > 32 || globs.iter().any(|g| is_trivial_pattern(g)) {
        return String::new();
    }
    let terms: Vec<String> = globs.iter().map(|g| format!("glob:\"{g}\"")).collect();
    format!("<{}>", terms.join(" | "))
}

// ============================================================================
// Output and index access shared by all three tools
// ============================================================================

pub(super) enum Stop {
    Pipe,
    Write(io::Error),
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
pub(super) struct Sink {
    buf: Vec<u8>,
    pub(super) end: u8,
    tty_guard: bool,
    hold_flush: bool,
    stdout_closed: bool,
    sent: bool,
    pub(super) lines: u64,
    pub(super) telem_mode: &'static str,
}

impl Sink {
    const FLUSH_AT: usize = 64 * 1024;

    fn new(kind: ProgKind, print0: bool, hold_flush: bool) -> Self {
        Self {
            buf: Vec::with_capacity(Self::FLUSH_AT + 4096),
            end: if print0 { 0 } else { b'\n' },
            tty_guard: !print0 && io::stdout().is_terminal(),
            hold_flush,
            stdout_closed: kind == ProgKind::Find
                && STDOUT_WAS_CLOSED.load(std::sync::atomic::Ordering::Relaxed),
            sent: false,
            lines: 0,
            telem_mode: "daemon_paths",
        }
    }

    /// Queue `parts`, escaped for a terminal if any of `shown` holds control characters.
    fn put(&mut self, shown: &[&[u8]], parts: &[&[u8]], end: Option<u8>) -> Result<(), Stop> {
        let guard = self.tty_guard && shown.iter().any(|p| zenfind_core::has_tty_control_bytes(p));
        if guard && !self.sent {
            return Err(Stop::Source("tty_control_char"));
        }
        for p in parts {
            if guard {
                self.buf
                    .extend_from_slice(&zenfind_core::escape_tty_bytes(p));
            } else {
                self.buf.extend_from_slice(p);
            }
        }
        self.buf.extend(end);
        self.lines += 1;
        if !self.hold_flush && self.buf.len() >= Self::FLUSH_AT {
            self.flush()?;
        }
        Ok(())
    }

    pub(super) fn line(&mut self, parts: &[&[u8]]) -> Result<(), Stop> {
        self.put(parts, parts, Some(self.end))
    }

    pub(super) fn is_tty_guarded(&self) -> bool {
        self.tty_guard
    }

    pub(super) fn disable_tty_guard(&mut self) {
        self.tty_guard = false;
    }

    pub(super) fn has_sent(&self) -> bool {
        self.sent
    }

    pub(super) fn raw_formatted(&mut self, rendered: &[u8]) -> Result<(), Stop> {
        self.buf.extend_from_slice(rendered);
        self.lines += 1;
        if !self.hold_flush && self.buf.len() >= Self::FLUSH_AT {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Stop> {
        if !self.buf.is_empty() {
            if self.stdout_closed {
                return Err(Stop::Write(io::Error::from_raw_os_error(libc::EBADF)));
            }
            self.sent = true;
            let mut out = io::stdout().lock();
            out.write_all(&self.buf)?;
            out.flush()?;
            self.buf.clear();
        }
        Ok(())
    }

    fn finish(
        mut self,
        kind: ProgKind,
        t0: Instant,
        outcome: Result<i32, Stop>,
    ) -> Result<i32, &'static str> {
        let name = kind.as_str();
        let outcome = outcome.and_then(|c| self.flush().map(|()| c));
        if matches!(outcome, Ok(_) | Err(Stop::Pipe)) {
            let us = t0.elapsed().as_micros() as u64;
            record_event(name, self.telem_mode, us, self.lines);
        }
        match outcome {
            Ok(code) => Ok(code),
            Err(Stop::Pipe) => match kind {
                ProgKind::Find => {
                    #[cfg(unix)]
                    die_by_signal(libc::SIGPIPE);
                    #[cfg(not(unix))]
                    Ok(141)
                }
                ProgKind::Fd | ProgKind::Fdfind => Ok(1),
                ProgKind::Plocate | ProgKind::Locate => Ok(0),
            },
            Err(Stop::Source(r)) if !self.sent => Err(r),
            Err(Stop::Source(_)) => {
                eprintln!("{name}: lost the ZenFind daemon mid-listing; results are incomplete");
                Ok(1)
            }
            Err(Stop::Write(e)) => {
                eprintln!("{name}: write error: {e}");
                Ok(1)
            }
        }
    }
}

fn run_with_sink(
    kind: ProgKind,
    t0: Instant,
    print0: bool,
    hold_flush: bool,
    f: impl FnOnce(&mut Sink) -> Result<i32, Stop>,
) -> Result<i32, &'static str> {
    let mut sink = Sink::new(kind, print0, hold_flush);
    let res = f(&mut sink);
    sink.finish(kind, t0, res)
}

pub(super) fn each_path(
    chunks: impl Iterator<Item = io::Result<Vec<u8>>>,
    mut f: impl FnMut(&[u8]) -> Result<bool, Stop>,
) -> Result<bool, Stop> {
    for chunk in chunks {
        let chunk = chunk.map_err(|_| Stop::Source("stream_error"))?;
        if let Some(body) = chunk.strip_suffix(&[0]) {
            for path in body.split(|&b| b == b'\0') {
                if !f(path)? {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}

fn current_realtime_ns() -> i128 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |d| d.as_nanos() as i128)
}

/// Run as `find`, `fd`, `fdfind`, `plocate` or `locate`, whichever name this was started with.
pub fn shim_main() {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        // Keep the Mach-O / ELF early-constructor `.o` member pulled in from `libzenfind_cli.rlib`.
        std::hint::black_box(&INIT_CHECK_STDOUT);
    }
    install_sigpipe_ignore();
    let mut raw_args: Vec<OsString> = env::args_os().skip(1).collect();
    let (kind, argv0) = detect_prog_and_argv0(&mut raw_args);
    if cfg!(not(unix)) {
        exec_real(kind, &argv0, &raw_args, None);
    }

    let start_ns = current_realtime_ns();
    let t0 = Instant::now();
    let outcome = match kind {
        ProgKind::Plocate | ProgKind::Locate => {
            plocate::parse_plocate_args(&raw_args).and_then(|p| {
                if kind == ProgKind::Locate
                    && p.patterns.len() > 1
                    && !resolve_real_bin(ProgKind::Locate)
                        .and_then(|(b, _)| fs::canonicalize(b).ok())
                        .and_then(|c| c.file_name().map(|n| n == "plocate"))
                        .unwrap_or(false)
                {
                    return Err("locate_multi_pattern");
                }
                run_with_sink(kind, t0, p.print0, p.has_locale_regex, |s| {
                    plocate::run_plocate(&p, s)
                })
            })
        }
        ProgKind::Find if find::real_find_is_bsd() && !find::is_alike_in_bsd_find(&raw_args) => {
            Err("bsd_find_differs")
        }
        ProgKind::Find => find::parse_find_args(&raw_args, start_ns).and_then(|p| {
            let hold = p.needs_hold_flush() || p.targets.len() > 1 || p.follow_all_links;
            run_with_sink(kind, t0, p.print0(), hold, |s| {
                find::run_find(&p, &argv0, s)
            })
        }),
        ProgKind::Fd | ProgKind::Fdfind => {
            fd::parse_fd_args(&raw_args, start_ns).and_then(|mut p| {
                // An ignore file or stat cap met late in the listing can still hand the search over to the real `fd`.
                let hold = p.needs_hold_flush();
                run_with_sink(kind, t0, p.flags.print0, hold, |s| fd::run_fd(&mut p, s))
            })
        }
    };

    match outcome {
        Ok(code) => std::process::exit(code),
        Err(reason) => exec_real(kind, &argv0, &raw_args, Some(reason)),
    }
}
