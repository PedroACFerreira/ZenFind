//! Desktop actions (Open, Open at Line, Reveal, Terminal, Trash, CSV Export, SHA-256 verify):
//! - `RENAME_NOREPLACE` atomic Trash moves (`0o700` dirs, 200-byte stem cap, non-UTF8 hex suffix)
//! - Per-item Trash outcomes so partial failures accurately report moved vs failed files
//! - Test interception gated strictly behind explicit `--self-test` / `--headless-tour` mode.

use std::ffi::{CString, OsStr};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zenfind_core::paths::home_dir;

static TEST_INTERCEPT_ENABLED: AtomicBool = AtomicBool::new(false);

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

fn percent_encode_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 16);
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Spawns `cmd` detached from stdio, reaping the child on a background thread and invoking `on_early_fail`
/// if the helper exits non-zero within `1.5s`.
fn spawn_monitored(
    mut cmd: Command,
    on_early_fail: Option<Box<dyn FnOnce(String) + Send>>,
) -> Result<(), String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    match cmd.spawn() {
        Ok(mut child) => {
            let _ = thread::Builder::new()
                .name("zf-reaper".into())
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
                            Ok(None) => {
                                if Instant::now() >= deadline {
                                    drop(early_cb.take());
                                    let _ = child.wait();
                                    return;
                                }
                                thread::sleep(Duration::from_millis(60));
                            }
                            Err(_) => return,
                        }
                    }
                });
            Ok(())
        }
        Err(e) => Err(e.to_string()),
    }
}

pub fn open_in_desktop_checked(
    path: &str,
    on_early_fail: Option<Box<dyn FnOnce(String) + Send>>,
) -> Result<(), String> {
    let p = Path::new(path);
    if !p.is_absolute() {
        return Err("Refusing to open non-absolute path".into());
    }
    if maybe_record_test_action("open", path) {
        return Ok(());
    }
    let mut cmd = Command::new("xdg-open");
    cmd.arg(p.as_os_str());
    spawn_monitored(cmd, on_early_fail).map_err(|e| format!("Could not launch xdg-open: {e}"))
}

/// Opens `path` at `line` (1-based) in the user's configured or installed code editor.
pub fn open_at_line(path: &str, line: usize) -> Result<String, String> {
    let p = Path::new(path);
    if !p.is_absolute() {
        return Err("Refusing to open non-absolute path".into());
    }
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

    let loc = format!("{path}:{line}");
    let plus = format!("+{line}");
    let line_str = line.to_string();
    let gui_candidates: &[(&str, &[&str])] = &[
        ("cursor", &["--goto", &loc]),
        ("code", &["--goto", &loc]),
        ("codium", &["--goto", &loc]),
        ("zed", &[&loc]),
        ("subl", &[&loc]),
        ("kate", &["-l", &line_str, path]),
        ("gedit", &[&plus, path]),
        ("gnome-text-editor", &[path]),
    ];
    for &(bin, args) in gui_candidates {
        if binary_on_path(bin) {
            let mut cmd = Command::new(bin);
            cmd.args(args);
            if spawn_monitored(cmd, None).is_ok() {
                if bin == "gnome-text-editor" {
                    return Ok(format!(
                        "Opened in {bin} (line jump not supported by editor)"
                    ));
                }
                return Ok(format!("Opened at line {line} in {bin}"));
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

    // Console-only editors.
    let is_tui = matches!(
        base,
        "vim" | "nvim" | "vi" | "nano" | "hx" | "helix" | "kak"
    );
    if is_tui && !parts.contains(&"--gui") {
        if matches!(base, "vim" | "nvim" | "vi" | "nano") {
            return spawn_in_terminal_with_args(bin, &[&format!("+{line}"), path])
                .ok()
                .map(|()| format!("Opened at line {line} in {base}"));
        }
        if matches!(base, "hx" | "helix") {
            return spawn_in_terminal_with_args(bin, &[&format!("{path}:{line}")])
                .ok()
                .map(|()| format!("Opened at line {line} in {base}"));
        }
    }

    let mut cmd = Command::new(bin);
    for &arg in &parts[1..] {
        cmd.arg(arg);
    }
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
        _ => {
            cmd.args([&format!("+{line}"), path]);
        }
    }
    spawn_monitored(cmd, None)
        .ok()
        .map(|()| format!("Opened at line {line} in {base}"))
}

pub fn binary_on_path(bin: &str) -> bool {
    if bin.contains('/') {
        return Path::new(bin).is_file();
    }
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|dir| dir.join(bin).is_file()))
        .unwrap_or(false)
}

/// Reveals `path` in the desktop file manager (`--print-reply` D-Bus + parent folder fallback, `H20`).
pub fn reveal_in_file_manager_checked(
    path: &str,
    on_fail: Option<Box<dyn FnOnce(String) + Send>>,
) -> Result<(), String> {
    let p = Path::new(path);
    if !p.is_absolute() {
        return Err("Refusing non-absolute path".into());
    }
    if maybe_record_test_action("reveal", path) {
        return Ok(());
    }
    let owned = path.to_string();
    thread::Builder::new()
        .name("zf-reveal".into())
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
                .map(|s| s.success())
                .unwrap_or(false);
            if !dbus_ok {
                if let Some(parent) = Path::new(&owned).parent() {
                    if let Err(e) = open_in_desktop_checked(&parent.to_string_lossy(), on_fail) {
                        let _ = e;
                    }
                } else if let Some(cb) = on_fail {
                    cb("Could not reveal item in file manager".into());
                }
            }
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
}

pub fn open_terminal_at(dir: &str) -> Result<(), String> {
    if !Path::new(dir).is_absolute() {
        return Err("Refusing non-absolute folder".into());
    }
    if maybe_record_test_action("terminal", dir) {
        return Ok(());
    }
    if let Ok(term) = std::env::var("TERMINAL") {
        let term = term.trim();
        if !term.is_empty() && binary_on_path(term) {
            let mut cmd = Command::new(term);
            cmd.current_dir(dir);
            if spawn_monitored(cmd, None).is_ok() {
                return Ok(());
            }
        }
    }
    if binary_on_path("xdg-terminal-exec") {
        let mut xdg = Command::new("xdg-terminal-exec");
        xdg.current_dir(dir);
        if spawn_monitored(xdg, None).is_ok() {
            return Ok(());
        }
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
        if binary_on_path(bin) {
            let mut cmd = Command::new(bin);
            cmd.args(args);
            if spawn_monitored(cmd, None).is_ok() {
                return Ok(());
            }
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
        if binary_on_path(term) {
            let mut cmd = Command::new(term);
            if let Some(flag) = exec_flag {
                cmd.arg(flag);
            }
            cmd.arg(prog);
            cmd.args(prog_args);
            if spawn_monitored(cmd, None).is_ok() {
                return Ok(());
            }
        }
    }
    Err("No terminal found for console editor".into())
}

#[derive(Clone, Debug, Default)]
pub struct TrashOutcome {
    pub moved: Vec<String>,
    pub failed: Vec<(String, String)>,
}

fn is_protected_trash_target(p: &Path) -> bool {
    if !p.is_absolute() || p == Path::new("/") {
        return true;
    }
    let canon = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    if canon == Path::new("/") {
        return true;
    }
    if let Some(home_os) = std::env::var_os("HOME") {
        let home = PathBuf::from(home_os);
        let canon_home = fs::canonicalize(&home).unwrap_or(home);
        // Refuse trashing `$HOME` itself or any ancestor of `$HOME` (`/home`, `/var/home`, etc.)!
        if canon_home.starts_with(&canon) {
            return true;
        }
    }
    false
}

/// Moves `paths` to the desktop Trash per item.
/// NEVER deletes files permanently and NEVER overwrites an existing trashed file (`RENAME_NOREPLACE`).
pub fn move_paths_to_trash(paths: &[String]) -> TrashOutcome {
    let mut out = TrashOutcome::default();
    if paths.is_empty() {
        return out;
    }
    for raw in paths {
        let p = Path::new(raw);
        if is_protected_trash_target(p) {
            out.failed
                .push((raw.clone(), "Refusing unsafe trash target".into()));
        }
    }
    if !out.failed.is_empty() && out.failed.len() == paths.len() {
        return out;
    }
    let allowed: Vec<String> = paths
        .iter()
        .filter(|raw| !is_protected_trash_target(Path::new(raw)))
        .cloned()
        .collect();
    if maybe_record_test_action("trash", &allowed.join("|")) {
        out.moved = allowed;
        return out;
    }

    let has_gio = binary_on_path("gio");
    for raw in &allowed {
        let p = Path::new(raw);
        if has_gio {
            match Command::new("gio")
                .arg("trash")
                .arg("--")
                .arg(raw)
                .stdin(Stdio::null())
                .output()
            {
                Ok(res) if res.status.success() => {
                    out.moved.push(raw.clone());
                }
                Ok(res) => {
                    let err_txt = String::from_utf8_lossy(&res.stderr).trim().to_string();
                    out.failed.push((
                        raw.clone(),
                        if err_txt.is_empty() {
                            format!("gio trash exited with {}", res.status)
                        } else {
                            err_txt
                        },
                    ));
                }
                Err(e) => {
                    out.failed
                        .push((raw.clone(), format!("gio trash failed: {e}")));
                }
            }
        } else {
            match move_single_xdg_trash(p) {
                Ok(()) => out.moved.push(raw.clone()),
                Err(e) => out.failed.push((raw.clone(), e)),
            }
        }
    }
    out
}

pub fn move_single_xdg_trash(src: &Path) -> Result<(), String> {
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
    let src_meta = fs::symlink_metadata(src).map_err(|e| format!("{e}"))?;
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
        let candidate = if attempt == 0 {
            base_stem.clone()
        } else {
            format!("{base_stem}.{attempt}")
        };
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
                let dest_file = files_dir.join(&candidate);
                // Atomic `RENAME_NOREPLACE`: NEVER overwrite an orphaned `Trash/files/<name>`!
                match rename_noreplace(src, &dest_file) {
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

fn rename_noreplace(src: &Path, dst: &Path) -> std::io::Result<()> {
    let src_c = CString::new(src.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    let dst_c = CString::new(dst.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            src_c.as_ptr(),
            libc::AT_FDCWD,
            dst_c.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Caps stem length so `<candidate>.9999.trashinfo` never hits `ENAMETOOLONG`,
/// and gives non-UTF8 filenames a distinct hex suffix.
fn safe_trash_stem(src: &Path) -> String {
    let raw_bytes = src.file_name().map(OsStr::as_bytes).unwrap_or(b"item");
    let mut stem = match std::str::from_utf8(raw_bytes) {
        Ok(valid) if !valid.is_empty() => valid.to_string(),
        _ => {
            let lossy = String::from_utf8_lossy(raw_bytes);
            let clean: String = lossy
                .chars()
                .filter(|c| *c != '\u{FFFD}' && *c != '/')
                .take(64)
                .collect();
            let mut h = 0xcbf29ce484222325u64;
            for &b in raw_bytes {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x100000001b3);
            }
            if clean.is_empty() {
                format!("item_{h:08x}")
            } else {
                format!("{clean}_{h:08x}")
            }
        }
    };
    if stem.len() > 190 {
        let mut cut = 190;
        while cut > 0 && !stem.is_char_boundary(cut) {
            cut -= 1;
        }
        stem.truncate(cut);
    }
    stem
}

fn xdg_trash_dir() -> Option<PathBuf> {
    // Freedesktop Base Directory spec: relative `XDG_DATA_HOME` MUST be ignored.
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        let p = Path::new(xdg.trim());
        if p.is_absolute() {
            return Some(p.join("Trash"));
        }
    }
    home_dir().map(|h| h.join(".local/share/Trash"))
}

fn format_iso8601_local_approx() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let ts = zenfind_core::format_timestamp(secs);
    format!("{}:00", ts.replacen(' ', "T", 1))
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
        let mut dl = None;
        let mut dk = None;
        for line in raw.lines() {
            let line = line.trim();
            if line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let val = v.trim().trim_matches('"');
                let resolved = if let Some(rest) = val.strip_prefix("$HOME/") {
                    home.join(rest)
                } else {
                    PathBuf::from(val)
                };
                if k.trim() == "XDG_DOWNLOAD_DIR" && resolved.is_dir() {
                    dl = Some(resolved);
                } else if k.trim() == "XDG_DESKTOP_DIR" && resolved.is_dir() {
                    dk = Some(resolved);
                }
            }
        }
        if let Some(d) = dl.or(dk) {
            return d;
        }
    }
    for cand in [home.join("Downloads"), home.join("Desktop")] {
        if cand.is_dir() {
            return cand;
        }
    }
    home
}

/// Escapes CSV cells AND neutralizes spreadsheet formula-injection prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`).
pub fn safe_csv_cell(s: &str) -> String {
    let guarded = if s
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r'))
    {
        format!("'{s}")
    } else {
        s.to_string()
    };
    zenfind_core::csv_escape(&guarded)
}

/// Streaming SHA-256 digest with optional cancellation.
pub fn compute_file_sha256_cancellable(
    path: &str,
    cancel: &AtomicBool,
) -> Result<(u64, String), String> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("Cannot open file: {e}"))?;
    let meta = f.metadata().map_err(|e| format!("Cannot stat file: {e}"))?;
    if !meta.is_file() {
        return Err("Not a regular file".into());
    }
    let mut reader = std::io::BufReader::with_capacity(64 * 1024, f);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err("Cancelled".into());
        }
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("Read error: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hasher.finish_hex()))
}

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
            data = &data[need..];
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finish_hex(mut self) -> String {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut hex = String::with_capacity(64);
        for word in self.state {
            use std::fmt::Write as _;
            let _ = write!(hex, "{word:08x}");
        }
        hex
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (&wi, &ki) in w.iter().zip(&Self::K) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(ki)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (st, add) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *st = st.wrapping_add(add);
        }
    }
}
