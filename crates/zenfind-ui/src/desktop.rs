//! Desktop actions (Open, Open at Line, Reveal, Terminal, Trash, CSV Export, SHA-256 verify):
//! - `RENAME_NOREPLACE` atomic Trash moves (`0o700` dirs, 200-byte stem cap, non-UTF8 hex suffix)
//! - Per-item Trash outcomes so partial failures accurately report moved vs failed files
//! - Test interception gated strictly behind explicit `--self-test` / `--headless-tour` mode.

use std::collections::{HashMap, HashSet};
#[cfg(unix)]
use std::ffi::CString;
use std::ffi::{OsStr, OsString};
#[cfg(unix)]
use std::fs::DirBuilder;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use zenfind_core::paths::home_dir;

/// File identity, times, and non-blocking opens, which std exposes differently on each system.
#[cfg(unix)]
pub(crate) mod plat {
    use std::fs::{File, Metadata, OpenOptions};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::Path;

    /// `(device, inode)`. Two paths with the same value are the same file.
    pub fn file_id(m: &Metadata) -> Option<(u64, u64)> {
        Some((m.dev(), m.ino()))
    }

    pub fn link_count(m: &Metadata) -> u64 {
        m.nlink()
    }

    /// Seconds and nanoseconds of the last content change.
    pub fn mtime(m: &Metadata) -> (i64, i64) {
        (m.mtime(), m.mtime_nsec())
    }

    pub fn ctime(m: &Metadata) -> (i64, i64) {
        (m.ctime(), m.ctime_nsec())
    }

    /// Opens for reading without waiting, so a named pipe or device can never hang the caller.
    pub fn open_nonblocking(path: &Path) -> std::io::Result<File> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
    }
}

#[cfg(not(unix))]
pub(crate) mod plat {
    use std::fs::{File, Metadata};
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn split(t: std::io::Result<SystemTime>) -> (i64, i64) {
        t.ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or((0, 0), |d| {
                (d.as_secs() as i64, i64::from(d.subsec_nanos()))
            })
    }

    /// Stable Rust has no file identity here, so callers must treat every path as its own file.
    pub fn file_id(_: &Metadata) -> Option<(u64, u64)> {
        None
    }

    pub fn link_count(_: &Metadata) -> u64 {
        1
    }

    pub fn mtime(m: &Metadata) -> (i64, i64) {
        split(m.modified())
    }

    pub fn ctime(m: &Metadata) -> (i64, i64) {
        split(m.created())
    }

    pub fn open_nonblocking(path: &Path) -> std::io::Result<File> {
        File::open(path)
    }
}

/// The command that opens a file or folder with the user's default app.
const SYSTEM_OPENER: &str = if cfg!(target_os = "macos") {
    "open"
} else if cfg!(windows) {
    "explorer"
} else {
    "xdg-open"
};

type FailCallback = Box<dyn FnOnce(String) + Send>;

static TEST_INTERCEPT_ENABLED: AtomicBool = AtomicBool::new(false);

#[cfg(any(test, feature = "ui-tour"))]
#[cfg_attr(windows, allow(dead_code))]
pub fn enable_test_action_intercept() {
    TEST_INTERCEPT_ENABLED.store(true, Ordering::Release);
}

pub fn is_test_action_intercept_enabled() -> bool {
    cfg!(test) || TEST_INTERCEPT_ENABLED.load(Ordering::Acquire)
}

fn maybe_record_test_action(kind: &str, detail: &str) -> bool {
    if !is_test_action_intercept_enabled() {
        return false;
    }
    if let Ok(log_path) = std::env::var("ZENFIND_UI_ACTION_LOG")
        && !log_path.is_empty()
        && let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path)
    {
        let _ = writeln!(f, "{kind}\t{detail}");
    }
    true
}

pub fn record_test_drag(paths: &[String]) -> bool {
    !paths.is_empty() && maybe_record_test_action("drag", &format!("{}\t{}", paths.len(), paths[0]))
}

pub fn record_test_clipboard_files(paths: &[String]) -> bool {
    !paths.is_empty()
        && maybe_record_test_action("clip_files", &format!("{}\t{}", paths.len(), paths[0]))
}

pub fn record_test_clipboard_png(byte_len: usize) -> bool {
    maybe_record_test_action("clip_png", &byte_len.to_string())
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn percent_encode_uri_bytes(bytes: &[u8], out: &mut String) {
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn percent_encode_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 16);
    percent_encode_uri_bytes(bytes, &mut out);
    out
}

fn require_abs_path<'a>(path: &'a str, msg: &'static str) -> Result<&'a Path, String> {
    let p = Path::new(path);
    p.is_absolute().then_some(p).ok_or_else(|| msg.into())
}

/// Spawns `cmd` detached from stdio, reaping the child on a background thread and invoking `on_early_fail`
/// if the helper exits non-zero within `1.5s`.
fn spawn_monitored(mut cmd: Command, on_early_fail: Option<FailCallback>) -> Result<(), String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let _ = thread::Builder::new()
        .name("zf-reaper".into())
        .stack_size(512 * 1024)
        .spawn(move || {
            let deadline = Instant::now() + Duration::from_millis(1500);
            let mut early_cb = on_early_fail;
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        if !status.success()
                            && let Some(cb) = early_cb.take()
                        {
                            cb(format!("Launcher exited with status {status}"));
                        }
                        return;
                    }
                    Ok(None) if Instant::now() >= deadline => {
                        drop(early_cb.take());
                        let _ = child.wait();
                        return;
                    }
                    Ok(None) => thread::sleep(Duration::from_millis(60)),
                    Err(_) => return,
                }
            }
        });
    Ok(())
}

fn try_spawn_bin(bin: &str, args: &[&str], cwd: Option<&str>) -> bool {
    if !binary_on_path(bin) {
        return false;
    }
    let mut cmd = Command::new(bin);
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    spawn_monitored(cmd, None).is_ok()
}

pub fn open_in_desktop_checked(
    path: &str,
    on_early_fail: Option<FailCallback>,
) -> Result<(), String> {
    let p = require_abs_path(path, "Refusing to open non-absolute path")?;
    if maybe_record_test_action("open", path) {
        return Ok(());
    }
    let mut cmd = Command::new(SYSTEM_OPENER);
    cmd.arg(p.as_os_str());
    // Windows Explorer exits with an error code even when it worked.
    let on_early_fail = on_early_fail.filter(|_| !cfg!(windows));
    spawn_monitored(cmd, on_early_fail)
        .map_err(|e| format!("Could not launch {SYSTEM_OPENER}: {e}"))
}

fn append_editor_line_args(cmd: &mut Command, base: &str, path: &str, line: usize) {
    match base {
        "code" | "cursor" | "codium" | "windsurf" => {
            cmd.args(["--goto", &format!("{path}:{line}")]);
        }
        "zed" | "subl" | "fleet" => {
            cmd.arg(format!("{path}:{line}"));
        }
        "kate" => {
            cmd.args(["-l", &line.to_string(), path]);
        }
        "gnome-text-editor" => {
            cmd.arg(path);
        }
        _ => {
            cmd.args([&format!("+{line}"), path]);
        }
    }
}

/// Opens `path` at `line` (1-based) in the user's configured or installed code editor.
pub fn open_at_line(path: &str, line: usize) -> Result<String, String> {
    require_abs_path(path, "Refusing to open non-absolute path")?;
    let line = line.max(1);
    if maybe_record_test_action("open_line", &format!("{path}:{line}")) {
        return Ok(format!("Opened at line {line}"));
    }

    for var in ["ZENFIND_EDITOR", "VISUAL", "EDITOR"] {
        if let Ok(ed) = std::env::var(var) {
            let ed = ed.trim();
            if !ed.is_empty()
                && let Some(msg) = try_spawn_editor_spec(ed, path, line)
            {
                return Ok(msg);
            }
        }
    }

    for bin in [
        "cursor",
        "code",
        "codium",
        "zed",
        "subl",
        "kate",
        "gedit",
        "gnome-text-editor",
    ] {
        if binary_on_path(bin) {
            let mut cmd = Command::new(bin);
            append_editor_line_args(&mut cmd, bin, path, line);
            if spawn_monitored(cmd, None).is_ok() {
                return Ok(if bin == "gnome-text-editor" {
                    format!("Opened in {bin} (line jump not supported by editor)")
                } else {
                    format!("Opened at line {line} in {bin}")
                });
            }
        }
    }

    open_in_desktop_checked(path, None)?;
    Ok("Opened file (set $VISUAL for direct line jump)".into())
}

fn try_spawn_editor_spec(spec: &str, path: &str, line: usize) -> Option<String> {
    let parts: Vec<&str> = spec.split_whitespace().collect();
    let bin = *parts.first()?;
    let base = Path::new(bin)
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or(bin);

    let is_tui = matches!(
        base,
        "vim" | "nvim" | "vi" | "nano" | "hx" | "helix" | "kak"
    );
    if is_tui && !parts.contains(&"--gui") {
        let loc = format!("{path}:{line}");
        let plus = format!("+{line}");
        let tui_args: &[&str] = if matches!(base, "hx" | "helix") {
            &[&loc]
        } else {
            &[&plus, path]
        };
        return spawn_in_terminal_with_args(bin, tui_args)
            .ok()
            .map(|()| format!("Opened at line {line} in {base}"));
    }

    let mut cmd = Command::new(bin);
    cmd.args(&parts[1..]);
    append_editor_line_args(&mut cmd, base, path, line);
    spawn_monitored(cmd, None)
        .ok()
        .map(|()| format!("Opened at line {line} in {base}"))
}

pub fn binary_on_path(bin: &str) -> bool {
    if bin.contains('/') || (cfg!(windows) && bin.contains('\\')) || Path::new(bin).is_absolute() {
        return Path::new(bin).is_file();
    }
    #[cfg(windows)]
    {
        let has_ext = Path::new(bin).extension().is_some();
        let exts: Vec<String> = if has_ext {
            vec![String::new()]
        } else {
            std::env::var("PATHEXT")
                .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string())
                .split(';')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        };
        std::env::var_os("PATH").is_some_and(|paths| {
            std::env::split_paths(&paths).any(|dir| {
                exts.iter()
                    .any(|ext| dir.join(format!("{bin}{ext}")).is_file())
            })
        })
    }
    #[cfg(not(windows))]
    {
        let file = format!("{bin}{}", std::env::consts::EXE_SUFFIX);
        std::env::var_os("PATH")
            .is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(&file).is_file()))
    }
}

/// Selects `path` in Finder or Windows Explorer.
#[cfg(any(target_os = "macos", windows))]
pub fn reveal_in_file_manager_checked(
    path: &str,
    on_fail: Option<FailCallback>,
) -> Result<(), String> {
    require_abs_path(path, "Refusing non-absolute path")?;
    if maybe_record_test_action("reveal", path) {
        return Ok(());
    }
    let mut cmd = Command::new(SYSTEM_OPENER);
    #[cfg(target_os = "macos")]
    cmd.args(["-R", path]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // Explorer wants the quotes after the comma. Windows file names cannot contain quotes.
        cmd.raw_arg(format!("/select,\"{}\"", path.replace('/', "\\")));
    }
    spawn_monitored(cmd, on_fail.filter(|_| !cfg!(windows)))
        .map_err(|e| format!("Could not launch {SYSTEM_OPENER}: {e}"))
}

/// Reveals `path` in the desktop file manager (`--print-reply` D-Bus + parent folder fallback, `H20`).
#[cfg(not(any(target_os = "macos", windows)))]
pub fn reveal_in_file_manager_checked(
    path: &str,
    on_fail: Option<FailCallback>,
) -> Result<(), String> {
    require_abs_path(path, "Refusing non-absolute path")?;
    if maybe_record_test_action("reveal", path) {
        return Ok(());
    }
    let owned = path.to_string();
    thread::Builder::new()
        .name("zf-reveal".into())
        .stack_size(512 * 1024)
        .spawn(move || {
            let uri = format!("file://{}", percent_encode_bytes(owned.as_bytes()));
            let dbus_ok = Command::new("dbus-send")
                .args([
                    "--session",
                    "--print-reply",
                    "--reply-timeout=1500",
                    "--dest=org.freedesktop.FileManager1",
                    "/org/freedesktop/FileManager1",
                    "org.freedesktop.FileManager1.ShowItems",
                    &format!("array:string:{uri}"),
                    "string:",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if dbus_ok {
                return;
            }
            use std::sync::{Arc, Mutex};
            // Shared, because the launcher can fail either right away or a moment later.
            let on_fail = Arc::new(Mutex::new(on_fail));
            let report = |slot: &Mutex<Option<FailCallback>>, msg: String| {
                let cb = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
                if let Some(cb) = cb {
                    cb(msg);
                }
            };
            let late = Arc::clone(&on_fail);
            let opened = match Path::new(&owned).parent() {
                Some(parent) => open_in_desktop_checked(
                    &parent.to_string_lossy(),
                    Some(Box::new(move |msg| report(&late, msg))),
                ),
                None => Err("Could not reveal item in file manager".into()),
            };
            if let Err(e) = opened {
                report(&on_fail, e);
            }
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
}

pub fn open_terminal_at(dir: &str) -> Result<(), String> {
    require_abs_path(dir, "Refusing non-absolute folder")?;
    if maybe_record_test_action("terminal", dir) {
        return Ok(());
    }
    if let Ok(term) = std::env::var("TERMINAL") {
        let term = term.trim();
        if !term.is_empty() && try_spawn_bin(term, &[], Some(dir)) {
            return Ok(());
        }
    }
    #[cfg(target_os = "macos")]
    if try_spawn_bin("open", &["-a", "Terminal", dir], None) {
        return Ok(());
    }
    #[cfg(windows)]
    if try_spawn_bin("wt", &["-d", dir], None)
        || try_spawn_bin("cmd", &["/C", "start", "cmd"], Some(dir))
    {
        return Ok(());
    }
    if try_spawn_bin("xdg-terminal-exec", &[], Some(dir)) {
        return Ok(());
    }
    for (bin, args) in [
        ("ptyxis", &["--working-directory", dir][..]),
        ("konsole", &["--workdir", dir]),
        ("kitty", &["--directory", dir]),
        ("alacritty", &["--working-directory", dir]),
        ("gnome-terminal", &["--working-directory", dir]),
        ("wezterm", &["start", "--cwd", dir]),
        ("foot", &["--working-directory", dir]),
    ] {
        if try_spawn_bin(bin, args, None) {
            return Ok(());
        }
    }
    Err("No supported terminal emulator found on PATH".into())
}

fn spawn_in_terminal_with_args(prog: &str, prog_args: &[&str]) -> Result<(), String> {
    for (term, exec_flag) in [
        ("xdg-terminal-exec", None),
        ("ptyxis", Some("--")),
        ("kitty", Some("--")),
        ("alacritty", Some("-e")),
        ("konsole", Some("-e")),
        ("foot", Some("--")),
    ] {
        let mut args: Vec<&str> = Vec::with_capacity(prog_args.len() + 2);
        if let Some(flag) = exec_flag {
            args.push(flag);
        }
        args.push(prog);
        args.extend_from_slice(prog_args);
        if try_spawn_bin(term, &args, None) {
            return Ok(());
        }
    }
    Err("No terminal found for console editor".into())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileSnapshot {
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
    pub dev: u64,
    pub ino: u64,
}

impl FileSnapshot {
    /// Whether both are links to one file. Always false where file identity is unknown.
    fn is_same_inode(&self, other: &Self) -> bool {
        cfg!(unix) && (self.dev, self.ino) == (other.dev, other.ino)
    }
}

/// What a path was when it was selected for Trash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpectedSelf {
    Regular(FileSnapshot),
    Dir { dev: u64, ino: u64 },
    Symlink { dev: u64, ino: u64 },
    Other { dev: u64, ino: u64 },
    Missing,
}

impl ExpectedSelf {
    fn noun(self) -> &'static str {
        match self {
            Self::Regular(_) => "file",
            Self::Dir { .. } => "folder",
            Self::Symlink { .. } => "symlink",
            Self::Other { .. } => "special file",
            Self::Missing => "item",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrashGuard {
    pub expected_self: ExpectedSelf,
    pub keeper: Option<(String, FileSnapshot)>,
}

impl TrashGuard {
    pub fn self_only(expected_self: ExpectedSelf) -> Self {
        Self {
            expected_self,
            keeper: None,
        }
    }
}

fn file_snapshot(m: &fs::Metadata) -> FileSnapshot {
    let (mtime_sec, mtime_nsec) = plat::mtime(m);
    let (ctime_sec, ctime_nsec) = plat::ctime(m);
    let (dev, ino) = plat::file_id(m).unwrap_or_default();
    FileSnapshot {
        size: m.len(),
        mtime_sec,
        mtime_nsec,
        ctime_sec,
        ctime_nsec,
        dev,
        ino,
    }
}

/// Records the entry at `path` itself, without following a symlink.
pub fn snapshot_entry(path: &Path) -> std::io::Result<ExpectedSelf> {
    let m = fs::symlink_metadata(path)?;
    let kind = m.file_type();
    let (dev, ino) = plat::file_id(&m).unwrap_or_default();
    Ok(if kind.is_file() {
        ExpectedSelf::Regular(file_snapshot(&m))
    } else if kind.is_dir() {
        ExpectedSelf::Dir { dev, ino }
    } else if kind.is_symlink() {
        ExpectedSelf::Symlink { dev, ino }
    } else {
        ExpectedSelf::Other { dev, ino }
    })
}

pub fn snapshot_regular_file(path: &Path) -> Option<FileSnapshot> {
    match snapshot_entry(path) {
        Ok(ExpectedSelf::Regular(snap)) => Some(snap),
        _ => None,
    }
}

#[derive(Clone, Debug, Default)]
pub struct TrashOutcome {
    pub moved: Vec<String>,
    pub failed: Vec<(String, String)>,
}

fn cached_canonical_home() -> Option<(PathBuf, PathBuf)> {
    static CANON_HOME: OnceLock<Option<PathBuf>> = OnceLock::new();
    static INIT_RAW_HOME: OnceLock<Option<OsString>> = OnceLock::new();

    let cur_os = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    let raw_home = PathBuf::from(&cur_os);
    let init_raw = INIT_RAW_HOME.get_or_init(|| Some(cur_os.clone()));
    if init_raw.as_ref() == Some(&cur_os) {
        let canon = CANON_HOME
            .get_or_init(|| Some(fs::canonicalize(&raw_home).unwrap_or_else(|_| raw_home.clone())))
            .clone()?;
        Some((raw_home, canon))
    } else {
        let canon = fs::canonicalize(&raw_home).unwrap_or_else(|_| raw_home.clone());
        Some((raw_home, canon))
    }
}

/// Asks the kernel whether `path` is where a filesystem is mounted. `None` when it cannot say: the
/// answer needs Linux 5.8, and older container sandboxes refuse the call. Uses the raw system call
/// because the C library wrapper needs glibc 2.28.
#[cfg(target_os = "linux")]
fn statx_mount_root(path: &Path) -> Option<bool> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let bit = libc::STATX_ATTR_MOUNT_ROOT as u64;
    // SAFETY: `c_path` is NUL-terminated and `stx` is a writable `statx` buffer that outlives the call.
    let (rc, stx) = unsafe {
        let mut stx: libc::statx = std::mem::zeroed();
        let rc = libc::syscall(
            libc::SYS_statx,
            libc::AT_FDCWD,
            c_path.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW | libc::AT_STATX_DONT_SYNC,
            libc::STATX_TYPE,
            &mut stx as *mut libc::statx,
        );
        (rc, stx)
    };
    (rc == 0 && (stx.stx_attributes_mask & bit) != 0).then_some((stx.stx_attributes & bit) != 0)
}

#[cfg(not(target_os = "linux"))]
fn statx_mount_root(_: &Path) -> Option<bool> {
    None
}

/// Whether the folder `path` is on another device than its parent, as a mounted drive is. Only
/// folders count: on overlay filesystems ordinary files report a different device than their folder.
#[cfg(unix)]
fn is_mount_root_by_device(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return true;
    };
    match (fs::symlink_metadata(path), fs::metadata(parent)) {
        (Ok(m), Ok(p)) => m.is_dir() && m.dev() != p.dev(),
        _ => false,
    }
}

#[cfg(not(unix))]
fn is_mount_root_by_device(path: &Path) -> bool {
    path.parent().is_none()
}

fn is_real_mount_root(resolved: &Path) -> bool {
    resolved.parent().is_none()
        || statx_mount_root(resolved).unwrap_or_else(|| is_mount_root_by_device(resolved))
}

/// Zero-syscall lexical check safe to call on every UI frame (context menus, palette, inspector
/// while async `PreviewMeta` is still loading): catches `/`, `$HOME`, and any ancestor of `$HOME`
/// (`/home`, `/var/home`, etc.) without blocking on `fs::canonicalize` or `statx` over slow/FUSE mounts!
pub(crate) fn is_protected_trash_lexical(raw: &str) -> bool {
    let trimmed = raw.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return true;
    }
    let raw_p = Path::new(raw);
    if !raw_p.is_absolute() || raw_p.parent().is_none() {
        return true;
    }
    let p = Path::new(trimmed);
    if p.parent().is_none() {
        return true;
    }
    if let Some((raw_home, canon_home)) = cached_canonical_home()
        && (canon_home.starts_with(p) || raw_home.starts_with(p))
    {
        return true;
    }
    false
}

fn resolved_entry_path(p: &Path) -> Option<PathBuf> {
    if !p.is_absolute() {
        return None;
    }
    if p.parent().is_none() {
        return Some(p.to_path_buf());
    }
    let (parent, leaf) = (p.parent()?, p.file_name()?);
    // Canonicalize ONLY `parent()` and join `file_name()` so leaf symlinks (e.g. a symlink
    // pointing to `$HOME` or `/`) are identified as the link itself without following the leaf!
    let canon_parent = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    Some(canon_parent.join(leaf))
}

pub(crate) fn is_protected_trash_target(p: &Path) -> bool {
    if !p.is_absolute() || p.parent().is_none() {
        return true;
    }
    let Some(resolved) = resolved_entry_path(p) else {
        return true;
    };
    if resolved.parent().is_none() {
        return true;
    }
    if let Some((raw_home, canon_home)) = cached_canonical_home() {
        // Refuse trashing `$HOME` itself or any ancestor of `$HOME` (`/home`, `/var/home`, etc.)!
        if canon_home.starts_with(&resolved)
            || raw_home.starts_with(&resolved)
            || raw_home.starts_with(p)
        {
            return true;
        }
    }
    is_real_mount_root(&resolved)
}

const GIO_TRASH_BATCH_SIZE: usize = 64;

fn trash_single_path(raw: &str, has_gio: bool) -> Result<(), String> {
    if has_gio {
        match Command::new("gio")
            .args(["trash", "--", raw])
            .stdin(Stdio::null())
            .output()
        {
            Ok(r) if r.status.success() => return Ok(()),
            Ok(r) => {
                if fs::symlink_metadata(raw).is_ok()
                    && move_single_xdg_trash(Path::new(raw)).is_ok()
                {
                    return Ok(());
                }
                let err_txt = String::from_utf8_lossy(&r.stderr).trim().to_string();
                return Err(if err_txt.is_empty() {
                    format!("gio trash exited with {}", r.status)
                } else {
                    err_txt
                });
            }
            Err(e) => {
                if fs::symlink_metadata(raw).is_ok()
                    && move_single_xdg_trash(Path::new(raw)).is_ok()
                {
                    return Ok(());
                }
                return Err(format!("gio trash failed: {e}"));
            }
        }
    }
    move_single_xdg_trash(Path::new(raw))
}

fn normalize_batch_path(s: &str) -> &Path {
    let trimmed = s.trim_end_matches('/');
    Path::new(if trimmed.is_empty() { "/" } else { trimmed })
}

/// `(dev, ino)` of every entry this Trash request has already moved.
type MovedInodes = HashSet<(u64, u64)>;

/// Whether `cur` is still the file recorded as `expected`. Moving one hardlink updates the change
/// time of all of them, so that field is ignored for inodes this request moved itself.
fn is_same_file(expected: FileSnapshot, mut cur: FileSnapshot, moved: &MovedInodes) -> bool {
    if moved.contains(&(cur.dev, cur.ino)) {
        (cur.ctime_sec, cur.ctime_nsec) = (expected.ctime_sec, expected.ctime_nsec);
    }
    cur == expected
}

struct GuardChecker<'a> {
    guards: &'a HashMap<String, TrashGuard>,
    batch_lexical: HashSet<&'a Path>,
    batch_resolved: HashSet<PathBuf>,
}

impl<'a> GuardChecker<'a> {
    fn new(paths: &'a [String], guards: &'a HashMap<String, TrashGuard>) -> Self {
        Self {
            guards,
            batch_lexical: paths.iter().map(|s| normalize_batch_path(s)).collect(),
            batch_resolved: paths
                .iter()
                .filter_map(|s| resolved_entry_path(normalize_batch_path(s)))
                .collect(),
        }
    }

    /// Compares `raw` and its kept primary copy with what is on disk right now. A redundant copy
    /// must be unchanged, since being identical to the kept copy is what makes it safe to remove.
    /// A file picked by hand only has to be the same file, so a log that keeps growing can go.
    fn check(&self, raw: &str, moved: &MovedInodes) -> Result<(), String> {
        let Some(guard) = self.guards.get(raw) else {
            return Err("Skipped: not checked before moving to Trash".into());
        };
        let since = if guard.keeper.is_some() {
            "duplicate scan"
        } else {
            "Trash selection"
        };
        let expected = guard.expected_self;
        let cur = match snapshot_entry(Path::new(raw)) {
            Ok(cur) => cur,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(format!("Skipped: {} already gone", expected.noun()));
            }
            Err(e) => return Err(format!("Skipped: could not check {}: {e}", expected.noun())),
        };
        match (expected, cur) {
            (ExpectedSelf::Regular(a), ExpectedSelf::Regular(b)) if guard.keeper.is_some() => {
                if !is_same_file(a, b, moved) {
                    return Err(format!("Skipped: file modified since {since}"));
                }
            }
            (ExpectedSelf::Regular(a), ExpectedSelf::Regular(b))
                if (a.dev != 0 || a.ino != 0) && (a.dev, a.ino) == (b.dev, b.ino) => {}
            (ExpectedSelf::Missing, _) => {
                return Err(format!("Skipped: {} appeared since {since}", cur.noun()));
            }
            _ if expected == cur => {}
            _ if expected.noun() == cur.noun() => {
                return Err(format!(
                    "Skipped: a different {} is there since {since}",
                    cur.noun()
                ));
            }
            _ => {
                return Err(format!(
                    "Skipped: {} became a {} since {since}",
                    expected.noun(),
                    cur.noun()
                ));
            }
        }

        let Some((ref keeper_path, expected_keeper)) = guard.keeper else {
            return Ok(());
        };
        let kp = normalize_batch_path(keeper_path);
        let keeper_in_batch = kp.ancestors().any(|anc| self.batch_lexical.contains(anc))
            || resolved_entry_path(kp)
                .is_some_and(|rk| rk.ancestors().any(|anc| self.batch_resolved.contains(anc)));
        if keeper_in_batch {
            return Err("Skipped: kept primary copy is also in this Trash batch".into());
        }
        match snapshot_regular_file(kp) {
            None => Err("Skipped: kept primary copy is missing or no longer a regular file".into()),
            Some(cur) if !is_same_file(expected_keeper, cur, moved) => {
                Err("Skipped: kept primary copy was modified since duplicate scan".into())
            }
            Some(_) => Ok(()),
        }
    }
}

/// Moves `paths` to the desktop Trash in bounded batches (`<=64` paths per `gio trash` call,
/// falling back to per-file `gio trash` / XDG `RENAME_NOREPLACE` Trash only if a batch fails).
/// NEVER deletes files permanently and NEVER overwrites an existing trashed file.
pub fn move_paths_to_trash_guarded(
    paths: &[String],
    guards: &HashMap<String, TrashGuard>,
) -> TrashOutcome {
    let mut out = TrashOutcome::default();
    let mut allowed = Vec::with_capacity(paths.len());
    let checker = GuardChecker::new(paths, guards);
    for raw in paths {
        let verdict = if is_protected_trash_target(Path::new(raw)) {
            Err("Refusing unsafe trash target".into())
        } else {
            checker.check(raw, &MovedInodes::new())
        };
        match verdict {
            Ok(()) => allowed.push(raw.clone()),
            Err(e) => out.failed.push((raw.clone(), e)),
        }
    }
    if allowed.is_empty() {
        return out;
    }
    if maybe_record_test_action("trash", &allowed.join("|")) {
        out.moved = allowed;
        return out;
    }

    let has_gio = !cfg!(any(target_os = "macos", windows)) && binary_on_path("gio");
    trash_in_batches(
        &allowed,
        if has_gio { GIO_TRASH_BATCH_SIZE } else { 1 },
        &checker,
        &mut out,
        |batch| {
            Command::new("gio")
                .arg("trash")
                .arg("--")
                .args(batch)
                .stdin(Stdio::null())
                .output()
                .is_ok_and(|r| r.status.success())
        },
        |raw| trash_single_path(raw, has_gio),
    );
    out
}

fn is_gone(path: &Path) -> bool {
    matches!(fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// Runs the moves, checking each path's guard again right before the call that moves it: an earlier
/// batch can take long enough for later files to change.
fn trash_in_batches(
    allowed: &[String],
    batch_size: usize,
    checker: &GuardChecker,
    out: &mut TrashOutcome,
    mut move_batch: impl FnMut(&[String]) -> bool,
    mut move_one: impl FnMut(&str) -> Result<(), String>,
) {
    let mut moved_inodes = MovedInodes::new();
    let mut moved_paths: HashSet<PathBuf> = HashSet::new();
    // An item inside a selected folder is already in the Trash once that folder has moved.
    let went_with_folder = |raw: &str, moved: &HashSet<PathBuf>| {
        let path = normalize_batch_path(raw);
        path.ancestors().skip(1).any(|dir| moved.contains(dir)) && is_gone(path)
    };
    for chunk in allowed.chunks(batch_size) {
        let mut batch = Vec::with_capacity(chunk.len());
        let mut inodes = Vec::with_capacity(chunk.len());
        for raw in chunk {
            match checker.check(raw, &moved_inodes) {
                Ok(()) => {
                    let meta = fs::symlink_metadata(raw).ok();
                    inodes.push(meta.as_ref().and_then(plat::file_id));
                    batch.push(raw.clone());
                }
                Err(_) if went_with_folder(raw, &moved_paths) => out.moved.push(raw.clone()),
                Err(e) => out.failed.push((raw.clone(), e)),
            }
        }
        let attempted = batch.len() > 1;
        if attempted && move_batch(&batch) {
            moved_inodes.extend(inodes.into_iter().flatten());
            moved_paths.extend(
                batch
                    .iter()
                    .map(|raw| normalize_batch_path(raw).to_path_buf()),
            );
            out.moved.append(&mut batch);
            continue;
        }

        // A failed batch may still have moved some paths. Note all of those first, so the checks
        // below know which hardlinks were touched.
        let mut retry = Vec::with_capacity(batch.len());
        for (raw, inode) in batch.into_iter().zip(inodes) {
            if attempted && inode.is_some() && is_gone(Path::new(&raw)) {
                moved_inodes.extend(inode);
                moved_paths.insert(normalize_batch_path(&raw).to_path_buf());
                out.moved.push(raw);
            } else {
                retry.push((raw, inode));
            }
        }
        for (raw, inode) in retry {
            match checker
                .check(&raw, &moved_inodes)
                .and_then(|()| move_one(&raw))
            {
                Ok(()) => {
                    moved_inodes.extend(inode);
                    moved_paths.insert(normalize_batch_path(&raw).to_path_buf());
                    out.moved.push(raw);
                }
                Err(_) if went_with_folder(&raw, &moved_paths) => out.moved.push(raw),
                Err(e) => out.failed.push((raw, e)),
            }
        }
    }
}

#[cfg(not(unix))]
pub fn move_single_xdg_trash(_: &Path) -> Result<(), String> {
    Err("Moving to the Recycle Bin is not supported yet; nothing was deleted.".into())
}

/// Name number `attempt` to try in the Trash for an item called `stem`.
#[cfg(unix)]
fn trash_candidate(stem: &str, attempt: u32) -> String {
    if attempt == 0 {
        stem.to_string()
    } else {
        format!("{stem}.{attempt}")
    }
}

/// Moves `src` into the Finder's Trash folder. macOS keeps no `.trashinfo` files.
#[cfg(target_os = "macos")]
pub fn move_single_xdg_trash(src: &Path) -> Result<(), String> {
    let trash = home_dir()
        .ok_or_else(|| "Could not determine Trash folder".to_string())?
        .join(".Trash");
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&trash)
        .map_err(|e| format!("Cannot create Trash folder: {e}"))?;
    // Listing `~/.Trash` needs a privacy permission, but reading its device and renaming into it do not.
    let trash_dev = fs::metadata(&trash)
        .map_err(|e| format!("Cannot stat Trash folder: {e}"))?
        .dev();
    if fs::symlink_metadata(src).map_err(|e| e.to_string())?.dev() != trash_dev {
        return Err(
            "Items on other drives cannot be moved to Trash yet; nothing was deleted.".into(),
        );
    }
    let stem = safe_trash_stem(src);
    for attempt in 0..10_000 {
        match rename_noreplace(src, &trash.join(trash_candidate(&stem, attempt))) {
            Ok(()) => return Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
            Err(e) => return Err(format!("Could not move to Trash: {e}")),
        }
    }
    Err("Could not find a free name in Trash".into())
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn move_single_xdg_trash(src: &Path) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let trash_root =
        xdg_trash_dir().ok_or_else(|| "Could not determine XDG Trash directory".to_string())?;
    let files_dir = trash_root.join("files");
    let info_dir = trash_root.join("info");

    // XDG Trash spec requires mode `0700` on newly created Trash directories.
    let mut builder = DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder
        .create(&files_dir)
        .map_err(|e| format!("Cannot create Trash/files: {e}"))?;
    builder
        .create(&info_dir)
        .map_err(|e| format!("Cannot create Trash/info: {e}"))?;

    let trash_dev = fs::metadata(&files_dir)
        .map_err(|e| format!("Cannot stat Trash folder: {e}"))?
        .dev();
    let src_meta = fs::symlink_metadata(src).map_err(|e| e.to_string())?;
    if src_meta.dev() != trash_dev {
        return Err(
            "Cross-drive Trash requires `gio` (gvfs); nothing was deleted permanently.".into(),
        );
    }

    let base_stem = safe_trash_stem(src);
    let encoded_orig = percent_encode_bytes(src.as_os_str().as_bytes());
    let now_str = format_iso8601_local_approx();

    let mut attempt = 0u32;
    loop {
        let candidate = trash_candidate(&base_stem, attempt);
        let info_path = info_dir.join(format!("{candidate}.trashinfo"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&info_path)
        {
            Ok(mut f) => {
                let body = format!("[Trash Info]\nPath={encoded_orig}\nDeletionDate={now_str}\n");
                if let Err(e) = f.write_all(body.as_bytes()) {
                    let _ = fs::remove_file(&info_path);
                    return Err(format!("Failed writing trashinfo: {e}"));
                }
                // Atomic `RENAME_NOREPLACE`: NEVER overwrite an orphaned `Trash/files/<name>`!
                match rename_noreplace(src, &files_dir.join(&candidate)) {
                    Ok(()) => return Ok(()),
                    Err(e) if e.raw_os_error() == Some(libc::EEXIST) && attempt < 10_000 => {
                        let _ = fs::remove_file(&info_path);
                        attempt += 1;
                    }
                    Err(e) => {
                        let _ = fs::remove_file(&info_path);
                        return Err(format!("Could not move to Trash: {e}"));
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 10_000 => {
                attempt += 1;
            }
            Err(e) => return Err(format!("Trash info lock failed: {e}")),
        }
    }
}

/// Moves `src` to `dst` and fails with `EEXIST` rather than replace anything at `dst`.
#[cfg(unix)]
fn rename_noreplace(src: &Path, dst: &Path) -> std::io::Result<()> {
    match rename_noreplace_atomic(src, dst) {
        // An old kernel, a container sandbox, or a filesystem such as NFS cannot do it in one step.
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::ENOSYS | libc::EINVAL | libc::EPERM | libc::EOPNOTSUPP)
            ) || e.raw_os_error() == Some(libc::ENOTSUP) =>
        {
            rename_noreplace_fallback(src, dst)
        }
        res => res,
    }
}

#[cfg(unix)]
fn c_path(path: &Path) -> std::io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))
}

#[cfg(unix)]
fn os_result(rc: libc::c_long) -> std::io::Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn rename_noreplace_atomic(src: &Path, dst: &Path) -> std::io::Result<()> {
    let (src_c, dst_c) = (c_path(src)?, c_path(dst)?);
    // SAFETY: both paths are NUL-terminated and outlive the call.
    os_result(unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            src_c.as_ptr(),
            libc::AT_FDCWD,
            dst_c.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    })
}

#[cfg(target_os = "macos")]
fn rename_noreplace_atomic(src: &Path, dst: &Path) -> std::io::Result<()> {
    let (src_c, dst_c) = (c_path(src)?, c_path(dst)?);
    // SAFETY: both paths are NUL-terminated and outlive the call.
    let rc = unsafe { libc::renamex_np(src_c.as_ptr(), dst_c.as_ptr(), libc::RENAME_EXCL) };
    os_result(rc.into())
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn rename_noreplace_atomic(_: &Path, _: &Path) -> std::io::Result<()> {
    Err(std::io::Error::from_raw_os_error(libc::ENOSYS))
}

/// [`rename_noreplace`] without kernel support. A hard link cannot replace an existing name, so files
/// are linked to `dst` and then removed from `src`. Folders cannot be linked: those rely on the
/// `.trashinfo` file that already reserves the name, plus a check that nothing is at `dst`.
#[cfg(unix)]
fn rename_noreplace_fallback(src: &Path, dst: &Path) -> std::io::Result<()> {
    if !fs::symlink_metadata(src)?.is_dir() {
        let (src_c, dst_c) = (c_path(src)?, c_path(dst)?);
        // SAFETY: both paths are NUL-terminated and outlive the call. Flags of 0 link a symlink itself.
        let linked = os_result(
            unsafe {
                libc::linkat(
                    libc::AT_FDCWD,
                    src_c.as_ptr(),
                    libc::AT_FDCWD,
                    dst_c.as_ptr(),
                    0,
                )
            }
            .into(),
        );
        match linked {
            Ok(()) => {
                // A program may have saved a new file over `src` just now; that one must stay.
                let id = |p: &Path| fs::symlink_metadata(p).map(|m| (m.dev(), m.ino()));
                let removed = match (id(src), id(dst)) {
                    (Ok(a), Ok(b)) if a == b => fs::remove_file(src),
                    (Err(e), _) | (_, Err(e)) => Err(e),
                    _ => Err(std::io::Error::other(
                        "the file was replaced while moving it",
                    )),
                };
                if removed.is_err() && !is_gone(src) {
                    // `dst` is only the extra link made above, so the file itself is kept.
                    let _ = fs::remove_file(dst);
                    return removed;
                }
                return Ok(());
            }
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => return Err(e),
            // This filesystem has no hard links.
            Err(_) => {}
        }
    }
    match fs::symlink_metadata(dst) {
        Ok(_) => Err(std::io::Error::from_raw_os_error(libc::EEXIST)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::rename(src, dst),
        Err(e) => Err(e),
    }
}

/// Caps stem length so `<candidate>.9999.trashinfo` never hits `ENAMETOOLONG`,
/// and gives non-UTF8 filenames a distinct hex suffix.
#[cfg(unix)]
fn safe_trash_stem(src: &Path) -> String {
    let raw_bytes = src.file_name().map(OsStr::as_bytes).unwrap_or(b"item");
    let mut stem = match std::str::from_utf8(raw_bytes) {
        Ok(valid) if !valid.is_empty() => valid.to_string(),
        _ => {
            let clean: String = String::from_utf8_lossy(raw_bytes)
                .chars()
                .filter(|c| *c != '\u{FFFD}' && *c != '/')
                .take(64)
                .collect();
            let h = raw_bytes.iter().fold(0xcbf29ce484222325u64, |acc, &b| {
                (acc ^ u64::from(b)).wrapping_mul(0x100000001b3)
            });
            if clean.is_empty() {
                format!("item_{h:08x}")
            } else {
                format!("{clean}_{h:08x}")
            }
        }
    };
    if stem.len() > 190 {
        stem.truncate(stem.floor_char_boundary(190));
    }
    stem
}

#[cfg(all(unix, not(target_os = "macos")))]
fn xdg_trash_dir() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        let p = Path::new(xdg.trim());
        if p.is_absolute() {
            return Some(p.join("Trash"));
        }
    }
    home_dir().map(|h| h.join(".local/share/Trash"))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn format_iso8601_local_approx() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        #[allow(deprecated)]
        let t = secs as libc::time_t;
        libc::tzset();
        if !libc::localtime_r(&t, &mut tm).is_null() {
            return format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
                tm.tm_year + 1900,
                tm.tm_mon + 1,
                tm.tm_mday,
                tm.tm_hour,
                tm.tm_min,
                tm.tm_sec.clamp(0, 60),
            );
        }
    }
    format!(
        "{}:{:02}",
        zenfind_core::format_timestamp(secs).replacen(' ', "T", 1),
        secs.rem_euclid(60)
    )
}

/// Resolves localized XDG Downloads / Desktop directory from `~/.config/user-dirs.dirs`.
pub fn resolve_export_dir() -> PathBuf {
    let home = home_dir().unwrap_or_else(|| PathBuf::from("."));
    let cfg = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|s| Path::new(s).is_absolute())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".config"))
        .join("user-dirs.dirs");
    if let Ok(raw) = fs::read_to_string(cfg) {
        let (mut dl, mut dk) = (None, None);
        for (k, v) in raw
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with('#'))
            .filter_map(|l| l.split_once('='))
        {
            let val = v.trim().trim_matches('"');
            let resolved = val
                .strip_prefix("$HOME/")
                .map_or_else(|| PathBuf::from(val), |rest| home.join(rest));
            if resolved.is_absolute() && resolved.is_dir() {
                match k.trim() {
                    "XDG_DOWNLOAD_DIR" => dl = Some(resolved),
                    "XDG_DESKTOP_DIR" => dk = Some(resolved),
                    _ => {}
                }
            }
        }
        if let Some(d) = dl.or(dk) {
            return d;
        }
    }
    [home.join("Downloads"), home.join("Desktop")]
        .into_iter()
        .find(|c| c.is_dir())
        .unwrap_or(home)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompareOutcome {
    pub summary: String,
    pub identical: bool,
    pub bytes_read: u64,
}

fn read_chunk_full(f: &mut fs::File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match f.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn open_regular_for_compare(path: &str) -> Result<fs::File, String> {
    let f =
        plat::open_nonblocking(Path::new(path)).map_err(|e| format!("Cannot open {path}: {e}"))?;
    if !f
        .metadata()
        .map_err(|e| format!("Cannot stat {path}: {e}"))?
        .is_file()
    {
        return Err(format!("Not a regular file: {path}"));
    }
    Ok(f)
}

/// Fast-exit multi-file byte comparison:
/// 1. Checks `fs::metadata` file sizes first (`0 B` disk read if sizes differ).
/// 2. Checks `(dev, ino)` second (`0 B` disk read if all paths resolve to the same inode/hardlink).
/// 3. Streams 64 KiB buffers in lockstep, halting immediately on the first differing chunk.
pub fn compare_files_cancellable(
    paths: &[String],
    cancel: &AtomicBool,
) -> Result<CompareOutcome, String> {
    if paths.len() < 2 {
        return Err("Select at least 2 files to compare".into());
    }

    let mut metas = Vec::with_capacity(paths.len());
    for p in paths {
        if cancel.load(Ordering::Relaxed) {
            return Err("Cancelled".into());
        }
        let m = fs::metadata(p).map_err(|e| format!("Cannot stat {p}: {e}"))?;
        if !m.file_type().is_file() {
            return Err(format!("Not a regular file: {p}"));
        }
        metas.push((m.len(), plat::file_id(&m)));
    }

    let first_sz = metas[0].0;
    if let Some(&(other_sz, _)) = metas[1..].iter().find(|&&(sz, _)| sz != first_sz) {
        return Ok(CompareOutcome {
            summary: format!(
                "Different (sizes differ: {} vs {})",
                zenfind_core::format_bytes(first_sz),
                zenfind_core::format_bytes(other_sz)
            ),
            identical: false,
            bytes_read: 0,
        });
    }

    let mut seen_inodes = std::collections::HashSet::with_capacity(paths.len());
    let mut unique_paths: Vec<&str> = Vec::with_capacity(paths.len());
    for (p, &(_, id)) in paths.iter().zip(&metas) {
        if id.is_none_or(|id| seen_inodes.insert(id)) {
            unique_paths.push(p.as_str());
        }
    }
    if unique_paths.len() == 1 {
        return Ok(CompareOutcome {
            summary: "Identical (same file/hardlink)".into(),
            identical: true,
            bytes_read: 0,
        });
    }
    if first_sz == 0 {
        return Ok(CompareOutcome {
            summary: "Identical (empty 0 B files)".into(),
            identical: true,
            bytes_read: 0,
        });
    }

    let max_chunk = first_sz.clamp(64 * 1024, 1024 * 1024) as usize;
    let mut base_buf = vec![0u8; max_chunk];
    let mut peer_buf = vec![0u8; max_chunk];
    let mut bytes_read = 0u64;
    let mut verified_len = 0u64;

    for peer_group in unique_paths[1..].chunks(31) {
        let mut base_file = open_regular_for_compare(unique_paths[0])?;
        let mut peer_files: Vec<fs::File> = peer_group
            .iter()
            .map(|&p| open_regular_for_compare(p))
            .collect::<Result<_, _>>()?;
        let mut file_offset = 0u64;

        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err("Cancelled".into());
            }
            let step_len = if file_offset == 0 {
                max_chunk.min(64 * 1024)
            } else if file_offset < 512 * 1024 {
                max_chunk.min(256 * 1024)
            } else {
                max_chunk
            };
            let n0 = read_chunk_full(&mut base_file, &mut base_buf[..step_len])
                .map_err(|e| format!("Read error: {e}"))?;
            bytes_read += n0 as u64;

            for pf in &mut peer_files {
                let np = read_chunk_full(pf, &mut peer_buf[..step_len])
                    .map_err(|e| format!("Read error: {e}"))?;
                bytes_read += np as u64;
                if np != n0 || peer_buf[..np] != base_buf[..n0] {
                    let common = n0.min(np);
                    let rel = base_buf[..common]
                        .iter()
                        .zip(&peer_buf[..common])
                        .position(|(a, b)| a != b)
                        .unwrap_or(common) as u64;
                    let diff_at = file_offset + rel;
                    return Ok(CompareOutcome {
                        summary: format!(
                            "Different (first byte mismatch at offset {})",
                            zenfind_core::format_bytes(diff_at)
                        ),
                        identical: false,
                        bytes_read,
                    });
                }
            }
            if n0 == 0 {
                break;
            }
            file_offset += n0 as u64;
        }
        verified_len = file_offset;
    }

    Ok(CompareOutcome {
        summary: format!(
            "Identical contents verified ({} byte-for-byte)",
            zenfind_core::format_bytes(verified_len)
        ),
        identical: true,
        bytes_read,
    })
}

/// Partitions an ordered slice of candidate duplicate file paths into byte-for-byte
/// identical sub-groups (`len >= 2`), preserving the caller's input index ordering
/// (so `subgroup[0]` remains the highest-priority primary copy to keep).
///
/// Never trusts filename or size alone:
/// - Stats each path (`is_file`, live `len`, `dev`, `ino`), skipping missing/non-regular entries.
/// - Buckets by exact live byte length (`len == 0` regular files are immediately identical).
/// - Collapses hardlinks sharing `(dev, ino)` without extra reads.
/// - Refines multi-inode buckets chunk-by-chunk (`256 KiB` reads, at most 16 open fds at once),
///   halting immediately on the first differing chunk; huge groups (`> 16` distinct inodes
///   sharing an identical `64 KiB` prefix) partition by streaming SHA-256 and then verify
///   every candidate subgroup byte-for-byte via `compare_files_cancellable`.
pub fn partition_identical_subgroups(
    paths: &[String],
    cancel: &AtomicBool,
) -> Result<Vec<Vec<usize>>, String> {
    if paths.len() < 2 {
        return Ok(Vec::new());
    }

    #[derive(Clone, Copy)]
    struct FileRec {
        orig_idx: usize,
        id: Option<(u64, u64)>,
        nlink: u64,
    }

    let mut inode_by_orig: Vec<Option<(u64, u64)>> = vec![None; paths.len()];
    let mut by_size: std::collections::BTreeMap<u64, Vec<FileRec>> =
        std::collections::BTreeMap::new();
    for (idx, p) in paths.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return Err("Cancelled".into());
        }
        // Never follow symlinks: deleting a symlink target or treating a symlink as a redundant
        // copy of its own target is unsafe, and empty 0-byte files (`__init__.py`, `.gitkeep`)
        // are structural markers rather than reclaimable duplicate data.
        let Ok(meta) = fs::symlink_metadata(p) else {
            continue;
        };
        if !meta.file_type().is_file() || meta.len() == 0 {
            continue;
        }
        inode_by_orig[idx] = plat::file_id(&meta);
        by_size.entry(meta.len()).or_default().push(FileRec {
            orig_idx: idx,
            id: inode_by_orig[idx],
            nlink: plat::link_count(&meta),
        });
    }

    let mut verified_groups: Vec<Vec<usize>> = Vec::new();
    let mut push_verified = |mut merged: Vec<usize>| {
        if merged.len() < 2 {
            return;
        }
        merged.sort_unstable();
        let primary = merged[0];
        let primary_id = inode_by_orig[primary];
        // Skip any candidate sharing `(dev, ino)` with the kept primary file: deleting a hardlink
        // to the kept primary frees 0 bytes!
        merged.retain(|&idx| {
            idx == primary || primary_id.is_none() || inode_by_orig[idx] != primary_id
        });
        if merged.len() >= 2 {
            verified_groups.push(merged);
        }
    };

    for (file_len, recs) in by_size {
        if recs.len() < 2 {
            continue;
        }

        // Group true hardlinks sharing `(dev, ino)` ONLY when `nlink > 1`. If `nlink <= 1` and
        // `(dev, ino)` repeats across a bind-mount or subvolume alias, skip the alias so we NEVER
        // mark the sole link to an inode as redundant!
        let mut inode_groups: Vec<Vec<usize>> = Vec::new();
        let mut inode_map: HashMap<(u64, u64), usize> = HashMap::with_capacity(recs.len());
        for r in &recs {
            if let Some(&g_idx) = r.id.and_then(|id| inode_map.get(&id)) {
                if r.nlink > 1 {
                    inode_groups[g_idx].push(r.orig_idx);
                }
            } else {
                let g_idx = inode_groups.len();
                if let Some(id) = r.id {
                    inode_map.insert(id, g_idx);
                }
                inode_groups.push(vec![r.orig_idx]);
            }
        }

        if inode_groups.len() < 2 {
            continue;
        }

        // Partition distinct inodes by SHA-256 of the first `64 KiB` (`HashMap<[u8; 32], Vec<usize>>`)
        // when `> 16` distinct files share size, bounding memory to a single 64 KiB scratch buffer.
        let mut candidate_inode_sets: Vec<Vec<Vec<usize>>> = if inode_groups.len() <= 16 {
            vec![inode_groups]
        } else {
            let mut prefix_buckets: HashMap<[u8; 32], Vec<usize>> =
                HashMap::with_capacity(inode_groups.len());
            let prefix_len = file_len.min(64 * 1024) as usize;
            let mut pbuf = vec![0u8; prefix_len];
            for (ig_idx, ig) in inode_groups.iter().enumerate() {
                if cancel.load(Ordering::Relaxed) {
                    return Err("Cancelled".into());
                }
                let Ok(mut f) = open_regular_for_compare(&paths[ig[0]]) else {
                    continue;
                };
                let Ok(n) = read_chunk_full(&mut f, &mut pbuf) else {
                    continue;
                };
                let mut hasher = Sha256::new();
                hasher.update(&pbuf[..n]);
                prefix_buckets
                    .entry(hasher.finish_bytes())
                    .or_default()
                    .push(ig_idx);
            }
            let mut refined = Vec::new();
            for (_, ig_indices) in prefix_buckets {
                if ig_indices.len() < 2 {
                    continue;
                }
                let bucket: Vec<Vec<usize>> = ig_indices
                    .into_iter()
                    .map(|i| std::mem::take(&mut inode_groups[i]))
                    .collect();
                if bucket.len() <= 16 {
                    refined.push(bucket);
                } else {
                    // >16 distinct inodes with identical size AND identical 64 KiB prefix:
                    // partition by full SHA-256, then byte-verify each colliding set.
                    let mut hash_buckets: HashMap<String, Vec<Vec<usize>>> = HashMap::new();
                    for ig in bucket {
                        if cancel.load(Ordering::Relaxed) {
                            return Err("Cancelled".into());
                        }
                        let Ok((sz, hex)) = compute_file_sha256_cancellable(&paths[ig[0]], cancel)
                        else {
                            continue;
                        };
                        if sz != file_len {
                            continue;
                        }
                        hash_buckets.entry(hex).or_default().push(ig);
                    }
                    for (_, hb) in hash_buckets {
                        if hb.len() < 2 {
                            continue;
                        }
                        let rep_paths: Vec<String> =
                            hb.iter().map(|ig| paths[ig[0]].clone()).collect();
                        if matches!(
                            compare_files_cancellable(&rep_paths, cancel),
                            Ok(CompareOutcome {
                                identical: true,
                                ..
                            })
                        ) {
                            push_verified(hb.into_iter().flatten().collect());
                        } else {
                            for sub_chunk in hb.chunks(16) {
                                if sub_chunk.len() >= 2 {
                                    refined.push(sub_chunk.to_vec());
                                }
                            }
                        }
                    }
                }
            }
            refined
        };

        // Lockstep chunk-by-chunk byte refinement for `<= 16` distinct-inode buckets.
        let chunk_sz = file_len.clamp(64 * 1024, 256 * 1024) as usize;
        for bucket in candidate_inode_sets.drain(..) {
            let mut open_slots: Vec<(fs::File, Vec<usize>)> = Vec::with_capacity(bucket.len());
            for ig in bucket {
                if let Ok(f) = open_regular_for_compare(&paths[ig[0]]) {
                    open_slots.push((f, ig));
                }
            }
            if open_slots.len() < 2 {
                continue;
            }

            let mut active_parts: Vec<Vec<usize>> = vec![(0..open_slots.len()).collect()];
            let mut scratch = vec![0u8; chunk_sz];

            while !active_parts.is_empty() {
                if cancel.load(Ordering::Relaxed) {
                    return Err("Cancelled".into());
                }
                let mut next_parts: Vec<Vec<usize>> = Vec::new();
                for part in active_parts {
                    let mut sub_chunks: Vec<(Vec<u8>, Vec<usize>)> = Vec::new();
                    let mut all_eof = true;
                    for slot_i in part {
                        let (f, ig) = &mut open_slots[slot_i];
                        match read_chunk_full(f, &mut scratch) {
                            Ok(n) => {
                                if n > 0 {
                                    all_eof = false;
                                }
                                let slice = &scratch[..n];
                                if let Some((_, members)) =
                                    sub_chunks.iter_mut().find(|(b, _)| b.as_slice() == slice)
                                {
                                    members.push(slot_i);
                                } else {
                                    sub_chunks.push((slice.to_vec(), vec![slot_i]));
                                }
                            }
                            Err(_) => {
                                ig.clear();
                            }
                        }
                    }
                    for (bytes, members) in sub_chunks {
                        if members.len() == 1 {
                            open_slots[members[0]].1.clear();
                        } else if bytes.is_empty() || all_eof {
                            let merged: Vec<usize> = members
                                .into_iter()
                                .flat_map(|si| std::mem::take(&mut open_slots[si].1))
                                .collect();
                            push_verified(merged);
                        } else {
                            next_parts.push(members);
                        }
                    }
                }
                active_parts = next_parts;
            }
        }
    }

    verified_groups.sort_by_key(|g| g[0]);
    Ok(verified_groups)
}

#[derive(Clone, Debug, Default)]
pub struct RedundantVerifyOutcome {
    pub redundant_paths: Vec<String>,
    pub verified_guards: HashMap<String, TrashGuard>,
    pub group_count: usize,
}

/// Verifies candidate duplicate groups with pre- and post-compare `FileSnapshot` stability checks
/// and attaches the kept primary copy's `(path, snapshot)` to every redundant `TrashGuard`.
pub fn verify_redundant_candidate_groups(
    candidate_groups: &[Vec<String>],
    cancel: &AtomicBool,
) -> Result<RedundantVerifyOutcome, String> {
    let mut redundant_paths = Vec::new();
    let mut verified_guards = HashMap::new();
    let mut group_count = 0usize;

    for group in candidate_groups {
        if cancel.load(Ordering::Relaxed) {
            return Err("Cancelled".into());
        }
        let pre_snaps: Vec<Option<FileSnapshot>> = group
            .iter()
            .map(|p| snapshot_regular_file(Path::new(p)))
            .collect();
        let subgroups = partition_identical_subgroups(group, cancel)?;
        for sub in subgroups {
            if sub.len() < 2 {
                continue;
            }
            let orig_primary = sub[0];
            let mut stable: Vec<(usize, FileSnapshot)> = sub
                .into_iter()
                .filter_map(|idx| {
                    let pre = pre_snaps.get(idx).copied().flatten()?;
                    let post = snapshot_regular_file(Path::new(&group[idx]))?;
                    (pre == post && post.size > 0).then_some((idx, post))
                })
                .collect();
            if stable.len() < 2 {
                continue;
            }
            if stable[0].0 != orig_primary {
                let check_paths: Vec<String> =
                    stable.iter().map(|&(i, _)| group[i].clone()).collect();
                if !matches!(
                    compare_files_cancellable(&check_paths, cancel),
                    Ok(CompareOutcome {
                        identical: true,
                        ..
                    })
                ) {
                    continue;
                }
                stable.retain(|&(idx, snap)| {
                    snapshot_regular_file(Path::new(&group[idx])) == Some(snap)
                });
                if stable.len() < 2 {
                    continue;
                }
            }
            let (keeper_idx, keeper_snap) = stable[0];
            let keeper_path = group[keeper_idx].clone();
            let mut any_in_sub = false;
            for &(idx, snap) in &stable[1..] {
                if snap.is_same_inode(&keeper_snap) {
                    continue;
                }
                let p = group[idx].clone();
                verified_guards.insert(
                    p.clone(),
                    TrashGuard {
                        expected_self: ExpectedSelf::Regular(snap),
                        keeper: Some((keeper_path.clone(), keeper_snap)),
                    },
                );
                redundant_paths.push(p);
                any_in_sub = true;
            }
            if any_in_sub {
                group_count += 1;
            }
        }
    }

    Ok(RedundantVerifyOutcome {
        redundant_paths,
        verified_guards,
        group_count,
    })
}

/// Streaming SHA-256 digest with optional cancellation. Fails if the file changes while it is read,
/// since the digest would then belong to no version of it.
pub fn compute_file_sha256_cancellable(
    path: &str,
    cancel: &AtomicBool,
) -> Result<(u64, String), String> {
    let mut f =
        plat::open_nonblocking(Path::new(path)).map_err(|e| format!("Cannot open file: {e}"))?;
    let stat = |f: &fs::File| f.metadata().map_err(|e| format!("Cannot stat file: {e}"));
    let before = stat(&f)?;
    if !before.is_file() {
        return Err("Not a regular file".into());
    }
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err("Cancelled".into());
        }
        let n = match f.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("Read error: {e}")),
        };
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    let after = stat(&f)?;
    if (after.len(), plat::mtime(&after)) != (before.len(), plat::mtime(&before)) {
        return Err("File changed while computing SHA-256; try again".into());
    }
    Ok((total, hasher.finish_hex()))
}

use crate::sha256::Sha256;

#[cfg(all(test, unix))]
mod sha256_and_dup_tests {
    use super::*;

    #[test]
    fn partition_identical_subgroups_rejects_same_size_different_bytes() {
        let base = zenfind_core::TestScratchDir::new("zf-ui-desk", "dup-part");

        let p_a1 = base.join("a1.bin");
        let p_a2 = base.join("a2.bin");
        let p_diff = base.join("diff_same_size.bin");
        fs::write(&p_a1, b"identical-content-0123456789").unwrap();
        fs::write(&p_a2, b"identical-content-0123456789").unwrap();
        fs::write(&p_diff, b"different-content-0123456789").unwrap();

        let paths = vec![
            p_a1.to_string_lossy().into_owned(),
            p_diff.to_string_lossy().into_owned(),
            p_a2.to_string_lossy().into_owned(),
        ];
        let cancel = AtomicBool::new(false);
        let groups = partition_identical_subgroups(&paths, &cancel).unwrap();
        assert_eq!(groups, vec![vec![0, 2]]);

        #[cfg(not(target_os = "macos"))]
        {
            let ts = format_iso8601_local_approx();
            assert_eq!(ts.len(), 19, "{ts}");
            assert_eq!(&ts[10..11], "T", "{ts}");
            assert_eq!(&ts[13..14], ":", "{ts}");
            assert_eq!(&ts[16..17], ":", "{ts}");
        }
    }

    #[test]
    fn partition_identical_subgroups_skips_zero_byte_and_symlinks() {
        let base = zenfind_core::TestScratchDir::new("zf-ui-desk", "dup-safe");

        let z1 = base.join("__init__.py");
        let z2 = base.join("pkg_init.py");
        fs::write(&z1, b"").unwrap();
        fs::write(&z2, b"").unwrap();

        let real = base.join("real.txt");
        let sym = base.join("link_to_real.txt");
        fs::write(&real, b"non-empty-payload").unwrap();
        std::os::unix::fs::symlink(&real, &sym).unwrap();

        let paths = vec![
            z1.to_string_lossy().into_owned(),
            z2.to_string_lossy().into_owned(),
            real.to_string_lossy().into_owned(),
            sym.to_string_lossy().into_owned(),
        ];
        let cancel = AtomicBool::new(false);
        let groups = partition_identical_subgroups(&paths, &cancel).unwrap();
        assert!(
            groups.is_empty(),
            "0-byte files and symlinks must never be marked redundant, got {groups:?}"
        );
    }

    #[test]
    fn compare_early_mismatch_reads_at_most_single_64k_chunk_pair() {
        let base = zenfind_core::TestScratchDir::new("zf-ui-desk", "cmp-64k");

        let p1 = base.join("f1.bin");
        let p2 = base.join("f2.bin");
        let mut buf1 = vec![0xAAu8; 512 * 1024];
        let mut buf2 = vec![0xAAu8; 512 * 1024];
        buf1[0] = 0x01;
        buf2[0] = 0x02;
        fs::write(&p1, &buf1).unwrap();
        fs::write(&p2, &buf2).unwrap();

        let paths = vec![
            p1.to_string_lossy().into_owned(),
            p2.to_string_lossy().into_owned(),
        ];
        let cancel = AtomicBool::new(false);
        let res = compare_files_cancellable(&paths, &cancel).unwrap();
        assert!(!res.identical);
        assert!(
            res.bytes_read <= 128 * 1024,
            "bytes_read={}",
            res.bytes_read
        );
    }

    #[test]
    fn partition_identical_subgroups_excludes_hardlinks_to_kept_primary_and_handles_large_prefix_buckets()
     {
        let base = zenfind_core::TestScratchDir::new("zf-ui-desk", "dup-hardlink");

        // 1. Pure hardlink pair: trashing either link frees 0 bytes -> must NOT be marked redundant.
        let p_only = base.join("only_primary.bin");
        let p_only_link = base.join("only_hardlink.bin");
        fs::write(&p_only, b"shared-inode-only-payload-0123456789").unwrap();
        fs::hard_link(&p_only, &p_only_link).unwrap();

        let cancel = AtomicBool::new(false);
        let pure_links = vec![
            p_only.to_string_lossy().into_owned(),
            p_only_link.to_string_lossy().into_owned(),
        ];
        assert!(
            partition_identical_subgroups(&pure_links, &cancel)
                .unwrap()
                .is_empty(),
            "hardlinks to the sole kept inode must never be marked redundant"
        );

        // 2. Primary + hardlink-to-primary + separate byte-identical copy:
        //    hardlink (idx 1) must be excluded while independent copy (idx 2) IS selected.
        let p_keep = base.join("keep.bin");
        let p_keep_hl = base.join("keep_hardlink.bin");
        let p_real_dup = base.join("independent_copy.bin");
        fs::write(&p_keep, b"reclaimable-duplicate-payload-abcdef").unwrap();
        fs::hard_link(&p_keep, &p_keep_hl).unwrap();
        fs::write(&p_real_dup, b"reclaimable-duplicate-payload-abcdef").unwrap();

        let mixed = vec![
            p_keep.to_string_lossy().into_owned(),
            p_keep_hl.to_string_lossy().into_owned(),
            p_real_dup.to_string_lossy().into_owned(),
        ];
        assert_eq!(
            partition_identical_subgroups(&mixed, &cancel).unwrap(),
            vec![vec![0, 2]]
        );

        // 3. >16 same-size files exercising `HashMap<[u8; 32], Vec<usize>>` 64 KiB prefix bucketing.
        let mut many_paths = Vec::with_capacity(20);
        for i in 0..19u8 {
            let p = base.join(format!("distinct_{i:02}.bin"));
            let mut payload = vec![i; 4096];
            payload[0] = i.wrapping_add(1);
            fs::write(&p, &payload).unwrap();
            many_paths.push(p.to_string_lossy().into_owned());
        }
        let dup_of_3 = base.join("dup_of_03.bin");
        let mut payload3 = vec![3u8; 4096];
        payload3[0] = 4;
        fs::write(&dup_of_3, &payload3).unwrap();
        many_paths.push(dup_of_3.to_string_lossy().into_owned());

        assert_eq!(
            partition_identical_subgroups(&many_paths, &cancel).unwrap(),
            vec![vec![3, 19]]
        );
    }

    #[test]
    fn trash_guard_fails_closed_on_dir_symlink_vanished_and_keeper_mutations() {
        let base = zenfind_core::TestScratchDir::new("zf-ui-desk", "trash-fail-closed");

        // (a) Guarded regular file replaced by directory, symlink, deleted, or inode-swapped with same size/mtime.
        let p_dir_swap = base.join("became_dir.bin");
        let p_sym_swap = base.join("became_sym.bin");
        let p_vanished = base.join("vanished.bin");
        let p_ino_swap = base.join("inode_swapped.bin");
        let sym_target = base.join("real_target.bin");
        fs::write(&sym_target, b"important-target-bytes").unwrap();
        for p in [&p_dir_swap, &p_sym_swap, &p_vanished, &p_ino_swap] {
            fs::write(p, b"guarded-payload-1234").unwrap();
        }

        let mut guards = HashMap::new();
        for p in [&p_dir_swap, &p_sym_swap, &p_vanished, &p_ino_swap] {
            let s = snapshot_entry(p).unwrap();
            guards.insert(p.to_string_lossy().into_owned(), TrashGuard::self_only(s));
        }
        let orig_ino_snap = snapshot_regular_file(&p_ino_swap).unwrap();

        // Mutate all 4 guarded targets before `move_paths_to_trash_guarded`:
        fs::remove_file(&p_dir_swap).unwrap();
        fs::create_dir_all(p_dir_swap.join("nested")).unwrap();

        fs::remove_file(&p_sym_swap).unwrap();
        std::os::unix::fs::symlink(&sym_target, &p_sym_swap).unwrap();

        fs::remove_file(&p_vanished).unwrap();

        // Replace `p_ino_swap` with a brand-new inode (unlink + create) and restore exact size + mtime!
        let alt = base.join("alt_inode.bin");
        fs::write(&alt, b"DIFFERENT-BYTES-1234").unwrap();
        unsafe {
            let c_alt = CString::new(alt.as_os_str().as_bytes()).unwrap();
            let ts = [
                libc::timespec {
                    tv_sec: orig_ino_snap.mtime_sec as libc::time_t,
                    tv_nsec: orig_ino_snap.mtime_nsec as libc::c_long,
                },
                libc::timespec {
                    tv_sec: orig_ino_snap.mtime_sec as libc::time_t,
                    tv_nsec: orig_ino_snap.mtime_nsec as libc::c_long,
                },
            ];
            libc::utimensat(libc::AT_FDCWD, c_alt.as_ptr(), ts.as_ptr(), 0);
        }
        fs::remove_file(&p_ino_swap).unwrap();
        fs::rename(&alt, &p_ino_swap).unwrap();

        let batch: Vec<String> = [&p_dir_swap, &p_sym_swap, &p_vanished, &p_ino_swap]
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let out = move_paths_to_trash_guarded(&batch, &guards);
        assert!(
            out.moved.is_empty() && out.failed.len() == 4,
            "all 4 mutated targets must fail closed: {out:?}"
        );
        assert!(out.failed[0].1.contains("folder"), "{:?}", out.failed[0]);
        assert!(out.failed[1].1.contains("symlink"), "{:?}", out.failed[1]);
        assert!(
            out.failed[2].1.contains("already gone"),
            "{:?}",
            out.failed[2]
        );
        assert!(
            out.failed[3].1.contains("a different file is there"),
            "{:?}",
            out.failed[3]
        );

        // (b) Duplicate keeper verification: deleting, modifying, or batching keeper blocks trashing redundant copy.
        let keeper = base.join("keeper.pdf");
        let redundant = base.join("redundant.pdf");
        fs::write(&keeper, b"identical-duplicate-body-0123456789").unwrap();
        fs::write(&redundant, b"identical-duplicate-body-0123456789").unwrap();

        let keeper_s = keeper.to_string_lossy().into_owned();
        let redundant_s = redundant.to_string_lossy().into_owned();
        let cancel = AtomicBool::new(false);
        let verified = verify_redundant_candidate_groups(
            &[vec![keeper_s.clone(), redundant_s.clone()]],
            &cancel,
        )
        .unwrap();
        let mut dup_guards = verified.verified_guards;
        assert_eq!(
            (verified.redundant_paths, verified.group_count),
            (vec![redundant_s.clone()], 1)
        );

        // 0. A path that was never checked stays where it is.
        let unchecked = move_paths_to_trash_guarded(std::slice::from_ref(&keeper_s), &dup_guards);
        assert!(unchecked.moved.is_empty() && unchecked.failed.len() == 1);
        assert!(
            unchecked.failed[0].1.contains("not checked"),
            "{unchecked:?}"
        );
        let keeper_entry = snapshot_entry(&keeper).unwrap();
        dup_guards.insert(keeper_s.clone(), TrashGuard::self_only(keeper_entry));

        // 1. Both keeper and redundant in the same batch -> redundant blocked so keeper isn't lost alongside it.
        let both_out =
            move_paths_to_trash_guarded(&[keeper_s.clone(), redundant_s.clone()], &dup_guards);
        assert_eq!(both_out.moved, vec![keeper_s.clone()]);
        assert_eq!(both_out.failed.len(), 1);
        assert!(both_out.failed[0].1.contains("Trash batch"), "{both_out:?}");

        // 2. Keeper modified -> redundant blocked.
        fs::write(&keeper, b"edited-keeper-content-do-not-lose!!").unwrap();
        let mod_out = move_paths_to_trash_guarded(std::slice::from_ref(&redundant_s), &dup_guards);
        assert!(mod_out.moved.is_empty() && mod_out.failed.len() == 1);
        assert!(
            mod_out.failed[0]
                .1
                .contains("kept primary copy was modified"),
            "{mod_out:?}"
        );

        // 3. Keeper deleted -> redundant blocked.
        fs::remove_file(&keeper).unwrap();
        let del_out = move_paths_to_trash_guarded(std::slice::from_ref(&redundant_s), &dup_guards);
        assert!(del_out.moved.is_empty() && del_out.failed.len() == 1);
        assert!(
            del_out.failed[0].1.contains("kept primary copy is missing"),
            "{del_out:?}"
        );

        // 4. Redundant copy edited in place (same inode) -> blocked, unlike a file picked by hand.
        fs::write(&keeper, b"identical-duplicate-body-0123456789").unwrap();
        let dup_guards =
            verify_redundant_candidate_groups(&[vec![keeper_s, redundant_s.clone()]], &cancel)
                .unwrap()
                .verified_guards;
        fs::write(
            &redundant,
            b"identical-duplicate-body-0123456789 plus new work",
        )
        .unwrap();
        let edit_out = move_paths_to_trash_guarded(std::slice::from_ref(&redundant_s), &dup_guards);
        assert!(edit_out.moved.is_empty() && edit_out.failed.len() == 1);
        assert_eq!(
            edit_out.failed[0].1,
            "Skipped: file modified since duplicate scan"
        );
    }

    #[test]
    fn entries_picked_by_hand_move_only_while_they_are_the_same_entry() {
        let base = zenfind_core::TestScratchDir::new("zf-ui-desk", "trash-kinds");
        let name = |leaf: &str| base.join(leaf).to_string_lossy().into_owned();
        let link = |leaf: &str| std::os::unix::fs::symlink("target", base.join(leaf)).unwrap();

        for file in ["growing.log", "replaced.log"] {
            fs::write(base.join(file), b"line 1\n").unwrap();
        }
        for dir in ["same_dir", "swapped_dir", "dir_to_file"] {
            fs::create_dir(base.join(dir)).unwrap();
        }
        link("same_link");
        link("link_to_dir");
        let paths: Vec<String> = [
            "same_dir",
            "same_link",
            "growing.log",
            "replaced.log",
            "swapped_dir",
            "dir_to_file",
            "link_to_dir",
            "missing_to_dir",
        ]
        .map(name)
        .to_vec();
        let guards: HashMap<String, TrashGuard> = paths
            .iter()
            .map(|p| {
                let entry = snapshot_entry(Path::new(p)).unwrap_or(ExpectedSelf::Missing);
                (p.clone(), TrashGuard::self_only(entry))
            })
            .collect();

        // Adding a file to a selected folder does not make it a different folder.
        fs::write(base.join("same_dir/new.txt"), b"x").unwrap();
        // Nor does writing to a selected log, unlike moving another file over it.
        fs::write(base.join("growing.log"), b"line 1\nline 2\n").unwrap();
        fs::write(base.join("new.log"), b"line 1\n").unwrap();
        fs::rename(base.join("new.log"), base.join("replaced.log")).unwrap();
        // Rename first so the replacement cannot reuse the old inode number.
        fs::rename(base.join("swapped_dir"), base.join("old_dir")).unwrap();
        fs::create_dir(base.join("swapped_dir")).unwrap();
        fs::remove_dir(base.join("dir_to_file")).unwrap();
        fs::write(base.join("dir_to_file"), b"x").unwrap();
        fs::remove_file(base.join("link_to_dir")).unwrap();
        fs::create_dir(base.join("link_to_dir")).unwrap();
        fs::create_dir(base.join("missing_to_dir")).unwrap();

        let out = move_paths_to_trash_guarded(&paths, &guards);
        assert_eq!(out.moved, paths[..3]);
        let reasons: Vec<&str> = out.failed.iter().map(|(_, why)| why.as_str()).collect();
        assert_eq!(
            reasons,
            [
                "Skipped: a different file is there since Trash selection",
                "Skipped: a different folder is there since Trash selection",
                "Skipped: folder became a file since Trash selection",
                "Skipped: symlink became a folder since Trash selection",
                "Skipped: folder appeared since Trash selection",
            ]
        );
    }

    #[test]
    fn guards_are_checked_again_before_each_batch_and_each_retry() {
        let scratch = zenfind_core::TestScratchDir::new("zf-ui-desk", "trash-recheck");
        let base = scratch.join("run");
        let bin = base.join("bin");
        let keeper = base.join("keeper");
        let run = |is_duplicate: bool,
                   leaves: &[&str],
                   links: &[(&str, &str)],
                   batch_size,
                   batch_moves: &[&str],
                   edit: &str| {
            let _ = fs::remove_dir_all(&base);
            fs::create_dir_all(&bin).unwrap();
            for leaf in leaves {
                fs::write(base.join(leaf), b"original").unwrap();
            }
            for (from, to) in links {
                fs::hard_link(base.join(from), base.join(to)).unwrap();
            }
            fs::write(&keeper, b"original").unwrap();
            let kept = is_duplicate.then(|| {
                let snap = snapshot_regular_file(&keeper).unwrap();
                (keeper.to_string_lossy().into_owned(), snap)
            });
            let paths: Vec<String> = leaves
                .iter()
                .chain(links.iter().map(|(_, to)| to))
                .map(|leaf| base.join(leaf).to_string_lossy().into_owned())
                .collect();
            let guards: HashMap<String, TrashGuard> = paths
                .iter()
                .map(|p| {
                    let guard = TrashGuard {
                        expected_self: snapshot_entry(Path::new(p)).unwrap(),
                        keeper: kept.clone(),
                    };
                    (p.clone(), guard)
                })
                .collect();
            // Let the clock move on, so a changed change time is visible.
            thread::sleep(Duration::from_millis(20));
            let trash = |raw: &str| {
                let src = Path::new(raw);
                fs::rename(src, bin.join(src.file_name().unwrap())).unwrap();
            };
            let mut out = TrashOutcome::default();
            trash_in_batches(
                &paths,
                batch_size,
                &GuardChecker::new(&paths, &guards),
                &mut out,
                |batch| {
                    let picked = |p: &&String| batch_moves.iter().any(|m| p.ends_with(m));
                    batch.iter().filter(picked).for_each(|p| trash(p));
                    if !edit.is_empty() {
                        fs::write(base.join(edit), b"edited meanwhile").unwrap();
                    }
                    batch.iter().all(|p| picked(&p))
                },
                |raw| {
                    trash(raw);
                    Ok(())
                },
            );
            let leaf = |p: &String| p.rsplit('/').next().unwrap().to_string();
            (
                out.moved.iter().map(leaf).collect::<Vec<_>>(),
                out.failed.iter().map(|(p, _)| leaf(p)).collect::<Vec<_>>(),
            )
        };

        // A copy edited while the first batch ran is left out of the second. A file picked by hand
        // still moves.
        for (is_duplicate, want_moved, want_failed) in [
            (true, &["a", "b", "d"][..], &["c"][..]),
            (false, &["a", "b", "c", "d"], &[]),
        ] {
            let (moved, failed) = run(
                is_duplicate,
                &["a", "b", "c", "d"],
                &[],
                2,
                &["/a", "/b", "/c", "/d"],
                "c",
            );
            assert_eq!(moved, want_moved);
            assert_eq!(failed, want_failed);
        }

        // The batch call moves only `a` and fails; `b` was edited meanwhile and is not retried.
        let (moved, failed) = run(true, &["a", "b", "c"], &[], 64, &["/a"], "b");
        assert_eq!(
            (moved, failed),
            (vec!["a".into(), "c".into()], vec!["b".to_string()])
        );

        // Moving one hardlink changes the other's change time, which must not read as an edit.
        for (batch_size, batch_moves) in [(1, &[][..]), (64, &["/a2"][..])] {
            let (mut moved, failed) =
                run(true, &["a"], &[("a", "a2")], batch_size, batch_moves, "");
            moved.sort();
            assert_eq!(moved, ["a", "a2"], "failed: {failed:?}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mounted_drives_are_found_by_device_when_the_kernel_cannot_say() {
        let base = zenfind_core::TestScratchDir::new("zf-ui-desk", "mount-root");
        let file = base.join("file");
        fs::write(&file, b"x").unwrap();
        for (path, want) in [
            (Path::new("/"), true),
            (Path::new("/proc"), true),
            (Path::new("/proc/self"), false),
            (base.path(), false),
            (file.as_path(), false),
            (base.join("missing").as_path(), false),
        ] {
            assert_eq!(is_mount_root_by_device(path), want, "{path:?}");
            assert_eq!(is_real_mount_root(path), want, "{path:?}");
            // Where the kernel can answer, both ways agree.
            assert_eq!(statx_mount_root(path).unwrap_or(want), want, "{path:?}");
        }
        assert!(is_protected_trash_target(Path::new("/proc")));
        assert!(!is_protected_trash_target(&file));
    }

    #[cfg(unix)]
    #[test]
    fn moving_without_kernel_support_never_replaces_or_follows() {
        let base = zenfind_core::TestScratchDir::new("zf-ui-desk", "rename-fallback");
        fs::create_dir_all(base.join("dir/nested")).unwrap();
        fs::write(base.join("file"), b"file").unwrap();
        fs::write(base.join("target"), b"target").unwrap();
        std::os::unix::fs::symlink("target", base.join("link")).unwrap();
        fs::write(base.join("taken"), b"keep me").unwrap();
        fs::create_dir(base.join("taken_dir")).unwrap();

        for leaf in ["file", "link", "dir"] {
            let src = base.join(leaf);
            let before = snapshot_entry(&src).unwrap();
            for taken in ["taken", "taken_dir"] {
                let err = rename_noreplace_fallback(&src, &base.join(taken)).unwrap_err();
                assert_eq!(err.raw_os_error(), Some(libc::EEXIST), "{leaf} -> {taken}");
                assert_eq!(fs::symlink_metadata(&src).unwrap().ino(), ino_of(before));
            }
            let dst = base.join(format!("{leaf}.moved"));
            rename_noreplace_fallback(&src, &dst).unwrap();
            assert!(is_gone(&src), "{leaf}");
            assert_eq!(ino_of(snapshot_entry(&dst).unwrap()), ino_of(before));
        }
        assert_eq!(fs::read(base.join("taken")).unwrap(), b"keep me");
        assert_eq!(fs::read(base.join("target")).unwrap(), b"target");
        assert!(base.join("dir.moved/nested").is_dir());
        let link = fs::read_link(base.join("link.moved")).unwrap();
        assert_eq!(link, Path::new("target"));
        let missing = rename_noreplace_fallback(&base.join("gone"), &base.join("new"));
        assert_eq!(missing.unwrap_err().kind(), std::io::ErrorKind::NotFound);
    }

    #[cfg(unix)]
    fn ino_of(entry: ExpectedSelf) -> u64 {
        match entry {
            ExpectedSelf::Regular(FileSnapshot { ino, .. })
            | ExpectedSelf::Dir { ino, .. }
            | ExpectedSelf::Symlink { ino, .. }
            | ExpectedSelf::Other { ino, .. } => ino,
            ExpectedSelf::Missing => 0,
        }
    }

    #[test]
    fn items_inside_a_trashed_folder_count_as_moved_with_it() {
        let base = zenfind_core::TestScratchDir::new("zf-ui-desk", "trash-nested");
        fs::create_dir_all(base.join("dir")).unwrap();
        fs::create_dir_all(base.join("bin")).unwrap();
        fs::write(base.join("dir/inside.txt"), b"x").unwrap();
        fs::write(base.join("vanished.txt"), b"x").unwrap();
        let paths: Vec<String> = ["dir", "dir/inside.txt", "vanished.txt"]
            .map(|leaf| base.join(leaf).to_string_lossy().into_owned())
            .to_vec();
        let guards: HashMap<String, TrashGuard> = paths
            .iter()
            .map(|p| {
                let entry = snapshot_entry(Path::new(p)).unwrap();
                (p.clone(), TrashGuard::self_only(entry))
            })
            .collect();
        fs::remove_file(&paths[2]).unwrap();
        let mut out = TrashOutcome::default();
        trash_in_batches(
            &paths,
            1,
            &GuardChecker::new(&paths, &guards),
            &mut out,
            |_| false,
            |raw| {
                let dst = base.join("bin").join(Path::new(raw).file_name().unwrap());
                fs::rename(raw, dst).map_err(|e| e.to_string())
            },
        );
        assert_eq!(out.moved, paths[..2]);
        assert_eq!(out.failed.len(), 1);
        assert_eq!(out.failed[0].0, paths[2]);
    }
}
