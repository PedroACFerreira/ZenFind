//! Standard XDG / system paths, atomic private file helpers, and umbrella-root safety guard
//! for ZenFind (never writes to `/tmp`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
pub(crate) use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
#[cfg(windows)]
pub(crate) use windows_ext::{MetadataExt, OsStrExt};

/// What the rest of the code expects of names and file details, for Windows.
#[cfg(windows)]
mod windows_ext {
    use std::ffi::OsStr;

    pub(crate) trait OsStrExt {
        fn as_bytes(&self) -> &[u8];
        fn from_bytes(bytes: &[u8]) -> &Self;
    }

    impl OsStrExt for OsStr {
        fn as_bytes(&self) -> &[u8] {
            self.as_encoded_bytes()
        }

        /// A name that is not valid Unicode reads as one that does not exist.
        fn from_bytes(bytes: &[u8]) -> &Self {
            OsStr::new(std::str::from_utf8(bytes).unwrap_or("\u{fffd}"))
        }
    }

    pub(crate) trait MetadataExt {
        fn mtime(&self) -> i64;
    }

    impl MetadataExt for std::fs::Metadata {
        fn mtime(&self) -> i64 {
            self.modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs() as i64)
        }
    }
}

/// `bytes` starts at the top of a drive: `/...`, or `C:/...` on Windows.
#[inline]
pub(crate) fn is_abs_bytes(bytes: &[u8]) -> bool {
    bytes.starts_with(b"/") || drive_root_len(bytes) > 0
}

/// Length of a leading `C:/` or Windows UNC `//server/share` root, always 0 off Windows.
#[inline]
pub(crate) fn drive_root_len(bytes: &[u8]) -> usize {
    match bytes {
        [d, b':', b'/', ..] if cfg!(windows) && d.is_ascii_alphabetic() => 3,
        [b'/', b'/', rest @ ..] if cfg!(windows) && !rest.is_empty() && rest[0] != b'/' => {
            if let Some(s1) = rest.iter().position(|&b| b == b'/') {
                let after = &rest[s1 + 1..];
                if !after.is_empty() && after[0] != b'/' {
                    return match after.iter().position(|&b| b == b'/') {
                        Some(s2) => 2 + s1 + 1 + s2,
                        None => bytes.len(),
                    };
                }
            }
            0
        }
        _ => 0,
    }
}

/// `path` without trailing slashes, except the one that is all there is of `/` or `C:/`.
#[inline]
pub fn trim_trailing_slash(path: &str) -> &str {
    let keep = drive_root_len(path.as_bytes()).max(usize::from(path.starts_with('/')));
    &path[..path.trim_end_matches('/').len().max(keep)]
}

/// A path typed or reported the Windows way (`\\\\?\\c:\\a`) as the index spells it (`C:/a`).
#[cfg(any(windows, test))]
pub(crate) fn index_spelling(path: &str) -> String {
    let plain = match path.strip_prefix(r"\\?\") {
        Some(rest)
            if rest
                .get(..4)
                .is_some_and(|p| p.eq_ignore_ascii_case(r"UNC\")) =>
        {
            format!("//{}", &rest[4..])
        }
        Some(rest) => rest.to_string(),
        None => path.to_string(),
    };
    let mut out = plain.replace('\\', "/");
    if out.as_bytes().get(1) == Some(&b':') {
        out[..1].make_ascii_uppercase();
        if out.len() == 2 {
            out.push('/');
        }
    }
    out
}

/// Bytes of a path from outside as the index spells it. Changes nothing off Windows.
pub(crate) fn to_index_bytes(raw: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    #[cfg(windows)]
    if (raw.contains(&b'\\') || !raw.first().is_some_and(u8::is_ascii_uppercase) || raw.len() == 2)
        && let Ok(s) = std::str::from_utf8(raw)
    {
        return std::borrow::Cow::Owned(index_spelling(s).into_bytes());
    }
    std::borrow::Cow::Borrowed(raw)
}

/// `path` spelled as the index spells it: `C:/a/b`, never `C:/a\\b`. Changes nothing off Windows.
#[inline(always)]
pub(crate) fn index_path(path: &Path) -> std::borrow::Cow<'_, Path> {
    #[cfg(windows)]
    {
        let raw = path.as_os_str().as_bytes();
        if (raw.contains(&b'\\')
            || !raw.first().is_some_and(u8::is_ascii_uppercase)
            || raw.len() == 2)
            && let Some(s) = path.to_str()
        {
            return std::borrow::Cow::Owned(index_spelling(s).into());
        }
    }
    std::borrow::Cow::Borrowed(path)
}

/// `path` as a string without trailing slashes, spelled as the index spells it.
pub(crate) fn index_string(path: &Path) -> String {
    let bytes = path.as_os_str().as_bytes();
    let s = String::from_utf8_lossy(&to_index_bytes(bytes)).into_owned();
    trim_trailing_slash(&s).to_string()
}

/// `fs::canonicalize`, spelled as the index spells paths.
pub fn canonicalize(path: &Path) -> std::io::Result<PathBuf> {
    let canon = fs::canonicalize(path)?;
    #[cfg(windows)]
    if let Some(s) = canon.to_str() {
        return Ok(index_spelling(s).into());
    }
    Ok(canon)
}

/// Options for creating a file only its owner can read (on Windows its folder sees to that), never
/// through a symlink.
pub(crate) fn private_file_options() -> OpenOptions {
    let mut opts = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    opts.write(true);
    opts
}

pub const SYSTEM_SOCKET_PATH: &str = "/run/zenfind/zenfind.sock";
pub const SYSTEM_INDEX_PATH: &str = "/var/cache/zenfind/index.zfn";

#[inline]
pub fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    if let Some(profile) = env_nonempty("USERPROFILE") {
        return Some(profile);
    }
    env_nonempty("HOME")
}

#[inline]
fn env_nonempty(key: &str) -> Option<PathBuf> {
    std::env::var_os(key)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// `<env_key>/zenfind`, or on Windows `<win_key>\\zenfind`, or `~/<dot_rel>/zenfind`.
fn xdg_zenfind_dir(env_key: &str, win_key: &str, dot_rel: &str) -> PathBuf {
    env_nonempty(env_key)
        .or_else(|| cfg!(windows).then(|| env_nonempty(win_key))?)
        .unwrap_or_else(|| {
            home_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join(dot_rel)
        })
        .join("zenfind")
}

pub fn user_config_dir() -> PathBuf {
    xdg_zenfind_dir("XDG_CONFIG_HOME", "APPDATA", ".config")
}

pub fn user_cache_dir() -> PathBuf {
    xdg_zenfind_dir("XDG_CACHE_HOME", "LOCALAPPDATA", ".cache")
}

pub fn user_index_path() -> PathBuf {
    env_nonempty("ZENFIND_INDEX").unwrap_or_else(|| user_cache_dir().join("index.zfn"))
}

pub fn user_socket_path() -> PathBuf {
    env_nonempty("ZENFIND_SOCKET").unwrap_or_else(|| {
        let cand = env_nonempty("XDG_RUNTIME_DIR")
            .unwrap_or_else(user_cache_dir)
            .join("zenfind.sock");
        #[cfg(unix)]
        if cand.as_os_str().len() > 100 {
            let uid = unsafe { libc::geteuid() };
            let fallback_dir = PathBuf::from(format!("/var/tmp/zenfind-{uid}"));
            use std::os::unix::fs::{DirBuilderExt, MetadataExt};
            let _ = fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&fallback_dir);
            if let Ok(md) = fs::symlink_metadata(&fallback_dir)
                && md.is_dir()
                && !md.file_type().is_symlink()
                && md.uid() == uid
                && (md.mode() & 0o077) == 0
            {
                return fallback_dir.join("zenfind.sock");
            }
        }
        cand
    })
}

/// Prefer running system daemon socket if accessible for connect, else user daemon socket.
/// Uses a single `access(R_OK | W_OK)` syscall instead of `statx` + `access`.
pub fn preferred_socket_path() -> PathBuf {
    if let Some(p) = env_nonempty("ZENFIND_SOCKET") {
        return p;
    }
    let sys = Path::new(SYSTEM_SOCKET_PATH);
    // There is no system daemon on Windows, and anyone may create such a path there.
    if !cfg!(windows) && is_access_ok(sys, R_OK | W_OK) {
        return sys.to_path_buf();
    }
    user_socket_path()
}

/// Prefer user index if present, falling back to accessible system index if present.
pub fn preferred_index_path() -> PathBuf {
    if let Some(p) = env_nonempty("ZENFIND_INDEX") {
        return p;
    }
    let user = user_index_path();
    if is_access_ok(&user, R_OK) {
        return user;
    }
    let sys = Path::new(SYSTEM_INDEX_PATH);
    if !cfg!(windows) && is_access_ok(sys, R_OK) {
        return sys.to_path_buf();
    }
    user
}

#[cfg(unix)]
pub(crate) use libc::{R_OK, W_OK};
#[cfg(windows)]
pub(crate) const R_OK: libc::c_int = 4;
#[cfg(windows)]
pub(crate) const W_OK: libc::c_int = 2;

/// Whether this user may use `p` that way. Windows keeps no such bits, so there it means "exists".
#[cfg(windows)]
pub fn is_access_ok(p: &Path, _mode: libc::c_int) -> bool {
    p.exists()
}

#[cfg(unix)]
#[inline]
pub fn is_access_ok(p: &Path, mode: libc::c_int) -> bool {
    let Ok(cpath) = std::ffi::CString::new(p.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { libc::access(cpath.as_ptr(), mode) == 0 }
}

/// Read the user's saved folder-watch limit spec (`auto`, `max`, or count) from `~/.config/zenfind/daemon.tsv`.
pub fn load_saved_watch_limit() -> Option<String> {
    let raw = fs::read(user_config_dir().join("daemon.tsv")).ok()?;
    for line in String::from_utf8_lossy(&raw).lines() {
        if let Some((k, v)) = line.split_once('\t')
            && k.trim() == "max_watches"
        {
            let v = v.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// Lexically normalize one `skip_watch` path (collapse `//` and `/./`, resolve `..`, strip trailing `/`).
/// Returns `None` for non-absolute paths or `"/"`.
pub fn normalize_watch_skip_path(raw: &str) -> Option<String> {
    let v = to_index_bytes(raw.trim().as_bytes());
    let v = std::str::from_utf8(&v).ok()?;
    if !is_abs_bytes(v.as_bytes()) {
        return None;
    }
    let cleaned = lexical_clean_abs(Path::new(v), Path::new("/"));
    let cleaned = to_index_bytes(cleaned.as_os_str().as_bytes()).into_owned();
    let norm = String::from_utf8(cleaned).ok()?;
    let norm = trim_trailing_slash(&norm);
    (is_abs_bytes(norm.as_bytes()) && !norm.ends_with('/')).then(|| norm.to_string())
}

/// Normalize one exclude path without `.trim()` stripping legitimate leading/trailing spaces in
/// folder names. Collapses `//` and `/./`, resolves `..`, strips trailing `/`, and returns `None`
/// for empty, non-absolute, or umbrella `"/"` paths.
pub fn normalize_exclude_path(raw: &Path) -> Option<String> {
    if raw.as_os_str().is_empty() {
        return None;
    }
    let lossy = raw.to_string_lossy();
    let v = to_index_bytes(lossy.as_bytes());
    let v = String::from_utf8_lossy(&v);
    if !is_abs_bytes(v.as_bytes()) {
        return None;
    }
    let cleaned = lexical_clean_abs(Path::new(v.as_ref()), Path::new("/"));
    let cleaned_lossy = cleaned.to_string_lossy();
    let cleaned_idx = to_index_bytes(cleaned_lossy.as_bytes());
    let norm = String::from_utf8_lossy(&cleaned_idx);
    let norm = trim_trailing_slash(&norm);
    (is_abs_bytes(norm.as_bytes()) && !norm.ends_with('/')).then(|| norm.to_string())
}

/// Parse normalized `skip_watch\t<abs_path>` directives from `daemon.tsv` content.
pub fn parse_watch_skips(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('\t')
            && k.trim() == "skip_watch"
            && let Some(norm) = normalize_watch_skip_path(v)
            && !out.contains(&norm)
        {
            out.push(norm);
        }
    }
    out
}

/// [`parse_watch_skips`] line by line, so one path that is not valid UTF-8 costs only its own line.
fn parse_watch_skips_bytes(raw: &[u8]) -> Vec<String> {
    let text: Vec<&str> = raw
        .split(|&b| b == b'\n')
        .filter_map(|line| std::str::from_utf8(line).ok())
        .collect();
    parse_watch_skips(&text.join("\n"))
}

/// Read user-configured static archive/recovery folder prefixes (`skip_watch\t<abs_path>`)
/// from `~/.config/zenfind/daemon.tsv` that stay 100% indexed & searchable while skipping live `inotify` watches.
pub fn load_saved_watch_skips() -> Vec<String> {
    let Ok(raw) = fs::read(user_config_dir().join("daemon.tsv")) else {
        return Vec::new();
    };
    parse_watch_skips_bytes(&raw)
}

/// Atomically persist the user's folder-watch limit spec (`auto`, `max`, or count) to `~/.config/zenfind/daemon.tsv`,
/// leaving every other line (such as `skip_watch\t...`) byte for byte as it was.
pub fn save_watch_limit_spec(spec: &str) -> std::io::Result<()> {
    save_watch_limit_to(&user_config_dir().join("daemon.tsv"), spec)
}

fn save_watch_limit_to(cfg_path: &Path, spec: &str) -> std::io::Result<()> {
    let clean: String = spec
        .chars()
        .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
        .collect();
    // Settings that are there but cannot be read must not be written over.
    let existing = match fs::read(cfg_path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    let is_limit = |line: &[u8]| {
        line.iter()
            .position(|&b| b == b'\t')
            .is_some_and(|tab| line[..tab].trim_ascii() == b"max_watches")
    };
    let mut out = format!("max_watches\t{}\n", clean.trim()).into_bytes();
    for line in existing.split_inclusive(|&b| b == b'\n') {
        if !is_limit(line) {
            out.extend_from_slice(line);
        }
    }
    if !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    write_private_file(cfg_path, &out)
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
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(mode));
            }
            #[cfg(windows)]
            let _ = mode;
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Create a private (`0700`) directory tree if missing, verifying ownership on Unix.
pub fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    ensure_dir_mode(dir, 0o700)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(dir)?;
        let my_uid = unsafe { libc::geteuid() };
        if meta.uid() != my_uid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "refusing private directory owned by uid {} (expected {}): {}",
                    meta.uid(),
                    my_uid,
                    dir.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Atomically write a private (`0600`) file via a sibling `.tmp.<pid>.<n>` + `rename`: after a crash or
/// a full disk, `path` holds either what it held before or all of `content`.
pub fn write_private_file(path: &Path, content: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config");
    // Threads writing the same file at once must not share the temporary one.
    static WRITES: AtomicU64 = AtomicU64::new(0);
    let n = WRITES.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_file_name(format!(".{fname}.tmp.{}.{n}", std::process::id()));
    let mut f = private_file_options()
        .create(true)
        .truncate(true)
        .open(&tmp)?;
    let written = f.write_all(content).and_then(|()| f.sync_all());
    drop(f);
    let done = written.and_then(|()| fs::rename(&tmp, path));
    if done.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    done
}

/// True if `path` equals `root` or lies strictly beneath `root` on a `/` boundary.
#[inline]
pub fn bytes_is_under_root(path: &[u8], root: &[u8]) -> bool {
    path == root
        || (root.ends_with(b"/") && is_abs_bytes(root) && path.starts_with(root))
        || path
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with(b"/"))
}

/// True if `path` equals `dir` or lies strictly beneath `dir` on a `/` boundary (handling trailing `/`).
#[inline]
pub fn str_is_under_dir(path: &str, dir: &str) -> bool {
    let d = dir.trim_end_matches('/');
    if d.is_empty() {
        return path.starts_with('/');
    }
    bytes_is_under_root(path.trim_end_matches('/').as_bytes(), d.as_bytes())
}

/// True if `path` lies strictly beneath `dir` (`path != dir`) on a `/` boundary.
#[inline]
pub fn str_is_strictly_under(path: &str, dir: &str) -> bool {
    let p = path.trim_end_matches('/');
    let d = dir.trim_end_matches('/');
    if d.is_empty() {
        return p.len() > 1 && p.starts_with('/');
    }
    p.strip_prefix(d).is_some_and(|rest| rest.starts_with('/'))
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

/// Clean `.` and `..` lexically relative to `base` without resolving symlinks (`/`-rooted), spelled as
/// the index spells paths.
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
    #[cfg(windows)]
    if let Some(s) = out.to_str() {
        return index_spelling(s).into();
    }
    out
}

/// Whether two cleaned paths are the same, for a system that may ignore case.
pub fn is_same_path(a: &Path, b: &Path) -> bool {
    a == b || (cfg!(windows) && a.as_os_str().eq_ignore_ascii_case(b))
}

fn cached_canon_home() -> Option<&'static str> {
    static CANON_HOME: OnceLock<Option<String>> = OnceLock::new();
    CANON_HOME
        .get_or_init(|| {
            let h = home_dir()?;
            let resolved = canonicalize(&h).unwrap_or(h);
            Some(resolved.to_string_lossy().trim_end_matches('/').to_string())
        })
        .as_deref()
}

fn strip_apple_volume_prefix(s: &str) -> &str {
    for pfx in ["/System/Volumes/Data/", "/private/"] {
        if s.starts_with(pfx) {
            return &s[pfx.len() - 1..];
        }
    }
    s
}

/// Fast zero-`realpath` umbrella check when `resolved` is already canonicalized or lexically cleaned.
pub fn is_umbrella_canon_root(resolved: &Path) -> bool {
    let s = resolved.to_string_lossy();
    let raw_trimmed = s.trim_end_matches('/');
    if raw_trimmed.is_empty() || raw_trimmed == "/System/Volumes/Data" || raw_trimmed == "/private"
    {
        return true;
    }
    let trimmed = strip_apple_volume_prefix(raw_trimmed);
    if (cfg!(windows) && (trimmed.len() == 2 || trimmed.ends_with(":/Users")))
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
                | "/Users"
                | "/Volumes"
        )
    {
        return true;
    }
    if let Some(h) = cached_canon_home() {
        let h_norm = strip_apple_volume_prefix(h.trim_end_matches('/'));
        if trimmed == h_norm
            || trimmed.strip_prefix(h_norm).is_some_and(|sub| {
                matches!(
                    sub,
                    "/Desktop" | "/Library" | "/.cache" | "/.local/share" | "/.cursor"
                )
            })
        {
            return true;
        }
    }
    for prefix in ["/run/media/", "/media/"] {
        if let Some(rest) = trimmed.strip_prefix(prefix)
            && rest.split('/').count() <= 2
        {
            return true;
        }
    }
    if let Some(extra) = std::env::var_os("ZENFIND_EXTRA_UMBRELLA_DIRS") {
        for raw in std::env::split_paths(&extra).filter(|p| !p.as_os_str().is_empty()) {
            let ex = canonicalize(&raw).unwrap_or(raw);
            if ex.to_string_lossy().trim_end_matches('/') == trimmed {
                return true;
            }
        }
    }
    false
}

/// Shared umbrella-root detector for `zfd`, `zf find`, and `zf tree` hang/crawl protection.
pub fn is_umbrella_root(p: &Path) -> bool {
    let resolved = canonicalize(p).unwrap_or_else(|_| {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
        lexical_clean_abs(p, &cwd)
    });
    is_umbrella_canon_root(&resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_paths_are_spelled_the_way_the_index_does() {
        for (given, want) in [
            (r"\\?\c:\Users\Ann", "C:/Users/Ann"),
            (r"D:\", "D:/"),
            ("d:", "D:/"),
            (r"\\?\UNC\nas\share\a", "//nas/share/a"),
            ("C:/a/b", "C:/a/b"),
        ] {
            assert_eq!(index_spelling(given), want);
        }
        assert_eq!(trim_trailing_slash("/"), "/");
        assert_eq!(trim_trailing_slash("//"), "/");
        assert_eq!(trim_trailing_slash("/a/b//"), "/a/b");
        assert_eq!(trim_trailing_slash(""), "");
        assert_eq!(drive_root_len(b"C:/a"), if cfg!(windows) { 3 } else { 0 });
    }

    #[test]
    fn saving_the_watch_limit_keeps_every_other_setting() {
        let dir = crate::TestScratchDir::new("zenfind-paths", "limit");
        let cfg = dir.join("daemon.tsv");
        save_watch_limit_to(&cfg, "500k").unwrap();
        assert_eq!(fs::read(&cfg).unwrap(), b"max_watches\t500k\n");

        let rest = b"# mine\n\nskip_watch\t/data/caf\xe9\nskip_watch\t/data/ok\r\nother\tx";
        fs::write(&cfg, [b"max_watches\tauto\n".as_slice(), rest].concat()).unwrap();
        save_watch_limit_to(&cfg, "1.5m").unwrap();
        let want = [b"max_watches\t1.5m\n".as_slice(), rest, b"\n"].concat();
        assert_eq!(fs::read(&cfg).unwrap(), want);
        // The unreadable path costs its own line, not the setting after it.
        assert_eq!(parse_watch_skips_bytes(&want), ["/data/ok"]);
        assert_eq!(fs::read_dir(&*dir).unwrap().count(), 1, "no temp file left");

        // Settings that cannot be read are an error, not an empty file to replace.
        let blocked = dir.join("blocked.tsv");
        fs::create_dir(&blocked).unwrap();
        assert!(save_watch_limit_to(&blocked, "auto").is_err());
        assert!(blocked.is_dir());
    }

    #[test]
    fn private_files_are_written_whole_or_not_at_all() {
        let dir = crate::TestScratchDir::new("zenfind-test", "private_write");
        let path = dir.join("conf.tsv");
        let names = || {
            let mut v: Vec<_> = fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            v.sort();
            v
        };
        let texts: Vec<String> = (0..8).map(|i| i.to_string().repeat(20_000)).collect();
        write_private_file(&path, texts[0].as_bytes()).unwrap();
        // Windows may refuse to replace a file that another thread is replacing.
        std::thread::scope(|s| {
            for text in &texts {
                let path = &path;
                s.spawn(move || {
                    let done = write_private_file(path, text.as_bytes());
                    assert!(done.is_ok() || cfg!(windows), "{done:?}");
                });
            }
        });
        assert!(texts.contains(&fs::read_to_string(&path).unwrap()));
        assert_eq!(names(), ["conf.tsv"]);

        // A folder with something in it cannot be replaced.
        fs::create_dir_all(dir.join("taken/x")).unwrap();
        assert!(write_private_file(&dir.join("taken"), b"x").is_err());
        assert_eq!(names(), ["conf.tsv", "taken"]);
    }

    // A leading `//` is one slash on Unix and a network share on Windows.
    #[cfg(unix)]
    #[test]
    fn skip_watch_path_normalization_collapses_slashes_dots_and_parents() {
        let raw = "\
max_watches\tauto
skip_watch\t/home/alice//Archive/./old/../2024/
skip_watch\t/home/alice/Archive/2024
skip_watch\t//run/media/alice/Backup/./
skip_watch\t/
skip_watch\t/a/..
skip_watch\trelative/path
";
        assert_eq!(
            parse_watch_skips(raw),
            vec![
                "/home/alice/Archive/2024".to_string(),
                "/run/media/alice/Backup".to_string(),
            ]
        );
    }

    #[test]
    fn apple_apfs_firmlink_and_private_umbrella_roots_are_guarded() {
        for u in [
            "/System/Volumes/Data",
            "/System/Volumes/Data/home",
            "/System/Volumes/Data/Users",
            "/System/Volumes/Data/Volumes",
            "/System/Volumes/Data/opt",
            "/private",
            "/private/var",
            "/private/etc",
        ] {
            assert!(
                is_umbrella_canon_root(Path::new(u)),
                "expected umbrella: {u}"
            );
        }
        for ok in [
            "/System/Volumes/Data/Users/alice/projects/repo",
            "/private/var/folders/ab/cd/T/work",
        ] {
            assert!(
                !is_umbrella_canon_root(Path::new(ok)),
                "expected project/scratch path to be allowed: {ok}"
            );
        }
        assert_eq!(
            index_spelling(r"\\?\unc\srv\share\sub\a.rs"),
            "//srv/share/sub/a.rs"
        );
        assert_eq!(index_spelling(r"\\?\UNC\Srv\Share"), "//Srv/Share");
        assert_eq!(index_spelling("c:"), "C:/");
        assert_eq!(index_spelling("d:/work\\b.txt"), "D:/work/b.txt");
    }
}
