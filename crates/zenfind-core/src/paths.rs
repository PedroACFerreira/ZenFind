//! Standard XDG / system paths, atomic private file helpers, and umbrella-root safety guard
//! for ZenFind (never writes to `/tmp`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const SYSTEM_SOCKET_PATH: &str = "/run/zenfind/zenfind.sock";
pub const SYSTEM_INDEX_PATH: &str = "/var/cache/zenfind/index.zfn";

#[inline]
pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

pub fn user_config_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("zenfind");
    }
    home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".config")
        .join("zenfind")
}

pub fn user_cache_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("zenfind");
    }
    home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".cache")
        .join("zenfind")
}

pub fn user_index_path() -> PathBuf {
    if let Ok(p) = std::env::var("ZENFIND_INDEX")
        && !p.is_empty()
    {
        return PathBuf::from(p);
    }
    user_cache_dir().join("index.zfn")
}

pub fn user_socket_path() -> PathBuf {
    if let Ok(p) = std::env::var("ZENFIND_SOCKET")
        && !p.is_empty()
    {
        return PathBuf::from(p);
    }
    if let Ok(rt) = std::env::var("XDG_RUNTIME_DIR")
        && !rt.is_empty()
    {
        return PathBuf::from(rt).join("zenfind.sock");
    }
    user_cache_dir().join("zenfind.sock")
}

/// Prefer running system daemon socket if accessible for connect, else user daemon socket.
/// Uses a single `access(R_OK | W_OK)` syscall instead of `statx` + `access`.
pub fn preferred_socket_path() -> PathBuf {
    if let Ok(p) = std::env::var("ZENFIND_SOCKET")
        && !p.is_empty()
    {
        return PathBuf::from(p);
    }
    let sys = Path::new(SYSTEM_SOCKET_PATH);
    if is_access_ok(sys, libc::R_OK | libc::W_OK) {
        return sys.to_path_buf();
    }
    user_socket_path()
}

/// Prefer user index if present, falling back to accessible system index if present.
pub fn preferred_index_path() -> PathBuf {
    if let Ok(p) = std::env::var("ZENFIND_INDEX")
        && !p.is_empty()
    {
        return PathBuf::from(p);
    }
    let user = user_index_path();
    if is_access_ok(&user, libc::R_OK) {
        return user;
    }
    let sys = Path::new(SYSTEM_INDEX_PATH);
    if is_access_ok(sys, libc::R_OK) {
        return sys.to_path_buf();
    }
    user
}

#[inline]
fn is_access_ok(p: &Path, mode: libc::c_int) -> bool {
    let Ok(cpath) = std::ffi::CString::new(p.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { libc::access(cpath.as_ptr(), mode) == 0 }
}

/// Locate a sibling ZenFind binary next to `current_exe()`, `~/.local/bin`, or `PATH`.
pub fn find_sibling_binary(name: &str) -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sib = dir.join(name);
        if sib.is_file() {
            return Some(sib);
        }
    }
    if let Some(home) = home_dir() {
        let local = home.join(".local/bin").join(name);
        if local.is_file() {
            return Some(local);
        }
    }
    std::env::var_os("PATH")
        .into_iter()
        .flat_map(|v| std::env::split_paths(&v).collect::<Vec<_>>())
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

/// Create a directory tree with explicit mode (refusing symlink target) if missing.
/// Only applies `mode` when ZenFind creates the directory (never modifies pre-existing directories!).
pub fn ensure_dir_mode(dir: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing non-directory or symlink path: {}", dir.display()),
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            let _ = fs::set_permissions(dir, std::fs::Permissions::from_mode(mode));
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Create a private (`0700`) directory tree if missing.
pub fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    ensure_dir_mode(dir, 0o700)
}

/// Atomically write a private (`0600`) file via a sibling `.tmp.<pid>` + `rename`.
pub fn write_private_file(path: &Path, content: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config");
    let tmp = path.with_file_name(format!(".{fname}.tmp.{}", std::process::id()));
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(content)?;
    fs::rename(&tmp, path)
}

/// True if `path` equals `root` or lies strictly beneath `root` on a `/` boundary.
#[inline]
pub fn bytes_is_under_root(path: &[u8], root: &[u8]) -> bool {
    path == root
        || root == b"/"
        || path
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with(b"/"))
}

/// Count `/` path depth identically to `EntryRec::depth` (`"/" -> 0`, `"/a" -> 1`, `"/a/b" -> 2`).
#[inline]
pub fn slash_depth(norm_abs: &str) -> usize {
    if norm_abs == "/" {
        0
    } else {
        norm_abs
            .trim_end_matches('/')
            .bytes()
            .filter(|&b| b == b'/')
            .count()
    }
}

/// Clean `.` and `..` lexically relative to `base` without resolving symlinks (`/`-rooted).
pub fn lexical_clean_abs(p: &Path, base: &Path) -> PathBuf {
    use std::path::Component;
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        base.join(p)
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(pr) => out.push(pr.as_os_str()),
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() {
        out.push("/");
    }
    out
}

fn cached_canon_home() -> Option<&'static str> {
    static CANON_HOME: OnceLock<Option<String>> = OnceLock::new();
    CANON_HOME
        .get_or_init(|| {
            let h = home_dir()?;
            let resolved = h.canonicalize().unwrap_or(h);
            Some(resolved.to_string_lossy().trim_end_matches('/').to_string())
        })
        .as_deref()
}

/// Fast zero-`realpath` umbrella check when `resolved` is already canonicalized or lexically cleaned.
pub fn is_umbrella_canon_root(resolved: &Path) -> bool {
    let s = resolved.to_string_lossy();
    let trimmed = s.trim_end_matches('/');
    if trimmed.is_empty()
        || matches!(
            trimmed,
            "/home"
                | "/usr"
                | "/var"
                | "/opt"
                | "/etc"
                | "/mnt"
                | "/media"
                | "/srv"
                | "/root"
                | "/run"
                | "/run/media"
        )
    {
        return true;
    }
    if let Some(h) = cached_canon_home()
        && (trimmed == h
            || trimmed
                .strip_prefix(h)
                .is_some_and(|sub| matches!(sub, "/Desktop" | "/.cache" | "/.local/share")))
    {
        return true;
    }
    for prefix in ["/run/media/", "/media/"] {
        if let Some(rest) = trimmed.strip_prefix(prefix)
            && rest.split('/').count() <= 2
        {
            return true;
        }
    }
    if let Ok(extra) = std::env::var("ZENFIND_EXTRA_UMBRELLA_DIRS") {
        for raw in extra.split(':').filter(|s| !s.is_empty()) {
            let ex = Path::new(raw)
                .canonicalize()
                .unwrap_or_else(|_| PathBuf::from(raw));
            if ex.to_string_lossy().trim_end_matches('/') == trimmed {
                return true;
            }
        }
    }
    false
}

/// Shared umbrella-root detector for `zfd`, `zf find`, and `zf tree` hang/crawl protection.
pub fn is_umbrella_root(p: &Path) -> bool {
    let resolved = p.canonicalize().unwrap_or_else(|_| {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
        lexical_clean_abs(p, &cwd)
    });
    is_umbrella_canon_root(&resolved)
}
