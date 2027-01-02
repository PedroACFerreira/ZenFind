//! Built-in coding-agent wiring audit and atomic shim installer (`zf --audit-agents [--fix]`).

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::IsTerminal;
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;

use memchr::memmem;
use zenfind_cli::common::{query_daemon_status, write_line_safe};
use zenfind_core::format_count;
use zenfind_core::paths::{
    ensure_dir_mode, find_sibling_binary, home_dir, is_same_path, preferred_socket_path,
    user_config_dir, write_private_file,
};

#[cfg(unix)]
const SHIM_COMMANDS: &[&str] = &["find", "fd", "fdfind", "plocate", "locate"];
/// Never wire `find.exe` on Windows: `C:\Windows\System32\find.exe` is Microsoft's legacy text filter
/// (`FIND "string"`) expected by `.bat`/`.cmd` scripts, whereas `zfd.exe` is drop-in `fd`.
#[cfg(windows)]
const SHIM_COMMANDS: &[&str] = &["fd.exe", "fdfind.exe"];

#[cfg(unix)]
const EXTRA_PATH_TOOLS: &[&str] = &["rg", "grep"];
#[cfg(windows)]
const EXTRA_PATH_TOOLS: &[&str] = &["rg.exe", "grep.exe"];

const SKILL_ROOTS: &[&str] = &[".claude", ".grok", ".codex", ".cursor", ".agents"];
const EMBEDDED_SKILL_MD: &str = include_str!("../../../skills/zenfind/SKILL.md");

const PATH_SEP: char = if cfg!(windows) { ';' } else { ':' };

#[cfg(unix)]
const MANAGED_START: &str = "# >>> zenfind-path >>>";
#[cfg(unix)]
const MANAGED_END: &str = "# <<< zenfind-path <<<";

fn skill_file(home: &Path, agent_root: &str) -> PathBuf {
    home.join(agent_root)
        .join("skills")
        .join("zenfind")
        .join("SKILL.md")
}

fn primary_shim_dir(home: &Path, shim_bin: &Path) -> PathBuf {
    shim_bin
        .parent()
        .filter(|p| !p.as_os_str().is_empty() && !is_protected_system_dir(p))
        .map(Path::to_path_buf)
        .unwrap_or_else(|| home.join(".local").join("bin"))
}

fn find_shim_bin() -> Option<PathBuf> {
    let preferred = if cfg!(windows) { "zfd.exe" } else { "zf-shim" };
    find_sibling_binary(preferred).or_else(|| env::current_exe().ok().filter(|p| p.is_file()))
}

#[cfg(unix)]
fn points_to_zf_shim_in(cand: &Path, shim_bin: &Path, _manifest: &Path) -> bool {
    let id = |p: &Path| fs::metadata(p).ok().map(|m| (m.dev(), m.ino()));
    id(cand).is_some_and(|c| id(shim_bin) == Some(c))
        || fs::read_link(cand)
            .is_ok_and(|t| t.file_name().is_some_and(|n| n == "zf-shim" || n == "zf"))
}

#[cfg(windows)]
fn win_file_id(p: &Path) -> Option<(u32, u64)> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;

    #[repr(C)]
    struct ByHandleFileInfo {
        attrs: u32,
        times: [u32; 6],
        vol: u32,
        size: [u32; 2],
        links: u32,
        idx_hi: u32,
        idx_lo: u32,
    }
    const _: () = assert!(std::mem::size_of::<ByHandleFileInfo>() == 52);

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandle(f: *mut std::ffi::c_void, info: *mut ByHandleFileInfo)
        -> i32;
    }

    let f = fs::OpenOptions::new()
        .access_mode(0)
        .share_mode(7)
        .open(p)
        .ok()?;
    let mut info = unsafe { std::mem::zeroed::<ByHandleFileInfo>() };
    (unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut info) } != 0).then(|| {
        (
            info.vol,
            (u64::from(info.idx_hi) << 32) | u64::from(info.idx_lo),
        )
    })
}

#[cfg(windows)]
fn has_zenfind_binary_sig(p: &Path) -> bool {
    fs::read(p).is_ok_and(|b| {
        memmem::find(&b, b"zfd (ZenFind ").is_some()
            || memmem::find(&b, b"ZENFIND_SHIM_BINARY_MARKER_V01").is_some()
    })
}

#[cfg(windows)]
fn manifest_lists_dest(manifest: &Path, cand: &Path) -> bool {
    fs::read_to_string(manifest).is_ok_and(|raw| {
        raw.lines()
            .filter_map(|l| l.split_once('\t'))
            .any(|(dest, _)| is_same_path(Path::new(dest), cand))
    })
}

#[cfg(windows)]
fn points_to_zf_shim_in(cand: &Path, shim_bin: &Path, manifest: &Path) -> bool {
    if let (Some(ca), Some(sb)) = (win_file_id(cand), win_file_id(shim_bin))
        && ca == sb
    {
        return true;
    }
    if fs::read_link(cand).is_ok_and(|t| {
        t.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
            matches!(
                n.to_ascii_lowercase().as_str(),
                "zfd.exe" | "zf.exe" | "zfd" | "zf"
            )
        })
    }) {
        return true;
    }
    manifest_lists_dest(manifest, cand)
        && fs::metadata(cand).ok().map(|m| m.len()) == fs::metadata(shim_bin).ok().map(|m| m.len())
        && fs::read(cand).ok() == fs::read(shim_bin).ok()
}

#[cfg(unix)]
fn can_unlink_shim(cand: &Path, shim_bin: &Path, manifest: &Path) -> bool {
    points_to_zf_shim_in(cand, shim_bin, manifest)
}

#[cfg(windows)]
fn can_unlink_shim(cand: &Path, shim_bin: &Path, manifest: &Path) -> bool {
    points_to_zf_shim_in(cand, shim_bin, manifest)
        || (manifest_lists_dest(manifest, cand)
            && (!shim_bin.exists() || has_zenfind_binary_sig(cand)))
}

fn path_starts_with_dir(path: &Path, base: &Path) -> bool {
    if path.starts_with(base) {
        return true;
    }
    if cfg!(windows) {
        let norm = |p: &Path| p.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
        let (p, b) = (norm(path), norm(base).trim_end_matches('/').to_string());
        return !b.is_empty() && (p == b || p.strip_prefix(&b).is_some_and(|r| r.starts_with('/')));
    }
    false
}

#[cfg(unix)]
fn is_user_owned(p: &Path) -> bool {
    let euid = unsafe { libc::geteuid() };
    euid == 0 || fs::metadata(p).is_ok_and(|m| m.uid() == euid)
}

#[cfg(not(unix))]
fn is_user_owned(p: &Path) -> bool {
    p.exists()
}

fn target_shim_dirs(home: &Path, shim_bin: &Path) -> Vec<PathBuf> {
    let primary = primary_shim_dir(home, shim_bin);
    let mut dirs: Vec<PathBuf> = Vec::new();
    for p in env::var_os("PATH")
        .as_deref()
        .into_iter()
        .flat_map(env::split_paths)
    {
        if is_same_path(&p, &primary) {
            break;
        }
        let has_tool = EXTRA_PATH_TOOLS
            .iter()
            .chain(SHIM_COMMANDS)
            .any(|c| p.join(c).exists());
        if path_starts_with_dir(&p, home)
            && !is_protected_system_dir(&p)
            && p.is_dir()
            && is_user_owned(&p)
            && (p.to_string_lossy().to_ascii_lowercase().contains("shim") || has_tool)
            && !dirs.iter().any(|d| is_same_path(d, &p))
        {
            dirs.push(p);
        }
    }
    if !dirs.iter().any(|d| is_same_path(d, &primary)) {
        dirs.push(primary);
    }
    dirs
}

fn with_suffix(p: &Path, suffix: &str) -> PathBuf {
    let mut os = p.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn record_wiring_to(manifest: &Path, dest: &Path, stock: Option<&Path>) -> std::io::Result<()> {
    let stock = stock.map_or_else(String::new, |p| p.display().to_string());
    let line = format!("{}\t{stock}", dest.display());
    let mut existing = fs::read_to_string(manifest).unwrap_or_default();
    if existing.lines().any(|l| l == line) {
        return Ok(());
    }
    if !existing.is_empty() && !existing.ends_with('\n') {
        existing.push('\n');
    }
    let _ = writeln!(existing, "{line}");
    write_private_file(manifest, existing.as_bytes())
}

fn is_protected_path_str(raw: &str) -> bool {
    let norm = raw.replace('\\', "/");
    let trimmed = norm
        .strip_prefix("//?/")
        .unwrap_or(&norm)
        .trim_end_matches('/');
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    let under =
        |s: &str, pfx: &str| s == pfx || s.strip_prefix(pfx).is_some_and(|r| r.starts_with('/'));
    if "/bin|/sbin|/lib|/lib64|/usr|/system|/library|/applications|/opt/homebrew/bin|/opt/homebrew/sbin"
        .split('|')
        .any(|p| under(&lower, p))
    {
        return true;
    }
    if lower.as_bytes().get(1) == Some(&b':') && lower.as_bytes()[0].is_ascii_alphabetic() {
        let rest = &lower[2..];
        return rest.is_empty()
            || "/windows|/program files|/program files (x86)|/program files (arm)|/programdata"
                .split('|')
                .any(|p| under(rest, p));
    }
    false
}

fn is_protected_system_dir(dir: &Path) -> bool {
    let check = |p: &Path| is_protected_path_str(&p.to_string_lossy());
    if check(dir) || fs::canonicalize(dir).is_ok_and(|c| check(&c)) {
        return true;
    }
    #[cfg(windows)]
    if "SystemRoot|ProgramFiles|ProgramFiles(x86)|ProgramW6432"
        .split('|')
        .filter_map(|v| env::var_os(v).filter(|s| !s.is_empty()))
        .any(|val| path_starts_with_dir(dir, Path::new(&val)))
    {
        return true;
    }
    #[cfg(unix)]
    if fs::metadata(dir).is_ok() && !is_user_owned(dir) {
        return true;
    }
    false
}

#[cfg(unix)]
fn place_shim_target(shim_bin: &Path, tmp: &Path) -> std::io::Result<()> {
    symlink(shim_bin, tmp)
}

#[cfg(windows)]
fn place_shim_target(shim_bin: &Path, tmp: &Path) -> std::io::Result<()> {
    fs::hard_link(shim_bin, tmp).or_else(|_| fs::copy(shim_bin, tmp).map(|_| ()))
}

fn wire_shim_link_to(
    dir: &Path,
    cmd: &str,
    shim_bin: &Path,
    manifest: &Path,
) -> std::io::Result<bool> {
    if is_protected_system_dir(dir) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing to wire shim into protected system directory {}",
                dir.display()
            ),
        ));
    }
    ensure_dir_mode(dir, 0o755)?;
    let dest = dir.join(cmd);
    if points_to_zf_shim_in(&dest, shim_bin, manifest) {
        return Ok(false);
    }
    let exists = |p: &Path| fs::symlink_metadata(p).is_ok();
    let tmp = with_suffix(&dest, &format!(".zf-tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    place_shim_target(shim_bin, &tmp)?;

    #[cfg(windows)]
    let already_our_shim = manifest_lists_dest(manifest, &dest) && has_zenfind_binary_sig(&dest);
    #[cfg(not(windows))]
    let already_our_shim = false;

    let stock = (exists(&dest) && !already_our_shim).then(|| with_suffix(&dest, ".stock"));
    let placed = (if already_our_shim {
        Ok(())
    } else {
        record_wiring_to(manifest, &dest, stock.as_deref())
    })
    .and_then(|()| {
        if let Some(stock) = &stock {
            if exists(stock) {
                let spare = (1..)
                    .map(|n| with_suffix(stock, &format!(".{n}")))
                    .find(|p| !exists(p))
                    .unwrap();
                fs::rename(stock, spare)?;
            }
            fs::rename(&dest, stock)?;
        }
        fs::rename(&tmp, &dest).inspect_err(|_| {
            if let Some(stock) = &stock {
                let _ = fs::rename(stock, &dest);
            }
        })
    });
    if placed.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    placed.map(|()| true)
}

fn resolve_on_current_path(cmd: &str) -> Option<PathBuf> {
    env::split_paths(&env::var_os("PATH")?)
        .map(|d| d.join(cmd))
        .find(|p| p.is_file())
}

fn is_sys_tool_dir(seg: &Path) -> bool {
    if cfg!(windows) {
        let s = seg
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        s.ends_with("/windows/system32") || s.ends_with("/windows")
    } else {
        matches!(
            seg.to_string_lossy().trim_end_matches('/'),
            "/usr/local/bin" | "/usr/bin" | "/bin"
        )
    }
}

fn path_has_bin_ahead_of_sys(raw_path: &str, bin_dir: &Path) -> bool {
    let mut bin_idx = None;
    let mut sys_idx = None;
    for (i, seg) in env::split_paths(raw_path).enumerate() {
        if bin_idx.is_none() && is_same_path(&seg, bin_dir) {
            bin_idx = Some(i);
        }
        if sys_idx.is_none() && is_sys_tool_dir(&seg) {
            sys_idx = Some(i);
        }
    }
    bin_idx.is_some_and(|bi| sys_idx.is_none_or(|si| bi < si))
}

fn env_path_has_bin_ahead(dir: &Path) -> bool {
    env::var("PATH").is_ok_and(|raw| path_has_bin_ahead_of_sys(&raw, dir))
}

/// Resolve a user config file safely: preserves dotfiles symlinks that stay inside `home` and
/// belong to the current user, while refusing dangling or out-of-`home` / system symlinks.
fn resolve_safe_user_file(home: &Path, raw: &Path) -> Option<PathBuf> {
    let canon_home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let in_home = |p: &Path| {
        (path_starts_with_dir(p, home) || path_starts_with_dir(p, &canon_home))
            && !is_protected_path_str(&p.to_string_lossy())
    };
    let parent = raw.parent()?;
    let mut resolved_parent: Option<PathBuf> = None;
    if let Ok(pm) = fs::symlink_metadata(parent) {
        let cp = if pm.file_type().is_symlink() {
            fs::canonicalize(parent).ok()?
        } else {
            parent.to_path_buf()
        };
        if !cp.is_dir() || !in_home(&cp) || !is_user_owned(&cp) {
            return None;
        }
        resolved_parent = Some(cp);
    }
    let effective = match &resolved_parent {
        Some(cp) => cp.join(raw.file_name()?),
        None => raw.to_path_buf(),
    };
    match fs::symlink_metadata(&effective) {
        Ok(m) if m.file_type().is_symlink() => {
            let target = fs::canonicalize(&effective).ok()?;
            (target.is_file() && in_home(&target) && is_user_owned(&target)).then_some(target)
        }
        Ok(m) => {
            (m.is_file() && in_home(&effective) && is_user_owned(&effective)).then_some(effective)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            in_home(&effective).then_some(effective)
        }
        Err(_) => None,
    }
}

fn read_claude_settings(home: &Path) -> Option<(PathBuf, serde_json::Value)> {
    let path = resolve_safe_user_file(home, &home.join(".claude").join("settings.json"))?;
    let root = match fs::read_to_string(&path) {
        Ok(raw) => serde_json::from_str(&raw).ok()?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => serde_json::json!({}),
        Err(_) => return None,
    };
    root.is_object().then_some((path, root))
}

fn write_json_private(path: &Path, value: &serde_json::Value) -> std::io::Result<()> {
    write_private_file(path, format!("{value:#}\n").as_bytes())
}

fn write_json_preserving_mode(
    path: &Path,
    value: &serde_json::Value,
    default_mode: u32,
) -> std::io::Result<()> {
    write_preserving_mode(path, format!("{value:#}\n").as_bytes(), default_mode)
}

/// Returns `(claude installed, PATH has our bin dir ahead of /usr/bin, changed now)`.
fn check_claude_settings_path(
    home: &Path,
    bin_dir: &Path,
    cfg_dir: &Path,
    fix: bool,
) -> (bool, bool, bool) {
    if !home.join(".claude").is_dir() {
        return (false, false, false);
    }
    let Some((path, mut root)) = read_claude_settings(home) else {
        return (true, false, false);
    };
    let before = root["env"]["PATH"].as_str().map(str::to_string);
    if before
        .as_deref()
        .is_some_and(|p| path_has_bin_ahead_of_sys(p, bin_dir))
    {
        return (true, true, false);
    }
    if !fix {
        return (true, false, false);
    }
    let had_env = root.get("env").is_some();
    let Some(env_map) = root
        .as_object_mut()
        .map(|o| o.entry("env").or_insert_with(|| serde_json::json!({})))
        .and_then(serde_json::Value::as_object_mut)
    else {
        return (true, false, false);
    };
    let default_sys_path = if cfg!(windows) {
        r"C:\Windows\System32;C:\Windows"
    } else {
        "/usr/local/bin:/usr/bin:/bin"
    };
    let cur = before
        .clone()
        .or_else(|| env::var("PATH").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| default_sys_path.into());
    let after = if path_has_bin_ahead_of_sys(&cur, bin_dir) {
        cur
    } else {
        format!("{}{PATH_SEP}{cur}", bin_dir.display())
    };
    env_map.insert("PATH".into(), after.clone().into());
    let rec_path = cfg_dir.join("claude_path.json");
    let prev_rec = fs::read_to_string(&rec_path)
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok());
    let orig_before = prev_rec
        .as_ref()
        .and_then(|r| r.get("before").cloned())
        .unwrap_or_else(|| serde_json::json!(before));
    let orig_had_env = prev_rec
        .as_ref()
        .and_then(|r| r["had_env"].as_bool())
        .unwrap_or(had_env);
    let record =
        serde_json::json!({ "before": orig_before, "after": after, "had_env": orig_had_env });
    let done = write_json_private(&rec_path, &record)
        .and_then(|()| write_json_preserving_mode(&path, &root, 0o644))
        .is_ok();
    (true, done, done)
}

fn restore_claude_settings_path(home: &Path, cfg_dir: &Path) -> std::io::Result<()> {
    let rec_path = cfg_dir.join("claude_path.json");
    let Ok(raw) = fs::read_to_string(&rec_path) else {
        return Ok(());
    };
    let record: serde_json::Value = serde_json::from_str(&raw)?;
    let zrg_shares_bin = record
        .get("after")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| env::split_paths(s).next())
        .is_some_and(|first| first.join("zrg").is_file() || first.join("zrg.exe").is_file());
    if !zrg_shares_bin
        && let Some((path, mut root)) = read_claude_settings(home)
        && let Some(env_map) = root
            .get_mut("env")
            .and_then(serde_json::Value::as_object_mut)
        && env_map.get("PATH") == record.get("after")
    {
        match &record["before"] {
            serde_json::Value::Null => env_map.remove("PATH"),
            before => env_map.insert("PATH".into(), before.clone()),
        };
        if env_map.is_empty()
            && !record["had_env"].as_bool().unwrap_or(false)
            && let Some(o) = root.as_object_mut()
        {
            o.remove("env");
        }
        write_json_preserving_mode(&path, &root, 0o644)?;
    }
    fs::remove_file(rec_path)
}

#[cfg(unix)]
fn shell_dir_expr(home: &Path, bin_dir: &Path) -> Option<String> {
    if is_same_path(bin_dir, &home.join(".local/bin")) {
        return Some("$HOME/.local/bin".into());
    }
    let s = bin_dir.to_str()?;
    (!s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._+@:-".contains(&b)))
    .then(|| s.to_string())
}

#[cfg(unix)]
fn managed_shell_block(dir_expr: &str) -> String {
    format!(
        "{MANAGED_START}\ncase \"${{PATH:-}}\" in \"{dir_expr}\"|\"{dir_expr}:\"*) ;; *) export PATH=\"{dir_expr}${{PATH:+:$PATH}}\" ;; esac\n{MANAGED_END}\n"
    )
}

#[cfg(unix)]
fn strip_managed_block_bytes(raw: &[u8]) -> (Vec<u8>, bool) {
    let start_marker = MANAGED_START.as_bytes();
    let end_marker = MANAGED_END.as_bytes();
    let mut out = Vec::with_capacity(raw.len());
    let mut rest = raw;
    let mut changed = false;
    while let Some(start) = memmem::find(rest, start_marker) {
        out.extend_from_slice(&rest[..start]);
        let after_start = &rest[start..];
        let Some(end_rel) = memmem::find(after_start, end_marker) else {
            out.extend_from_slice(after_start);
            return (out, changed);
        };
        changed = true;
        let tail = &after_start[end_rel + end_marker.len()..];
        rest = tail
            .strip_prefix(b"\r\n")
            .or_else(|| tail.strip_prefix(b"\n"))
            .unwrap_or(tail);
    }
    out.extend_from_slice(rest);
    (out, changed)
}

#[cfg(unix)]
fn contains_ascii_case_insensitive(haystack: &[u8], needle_lower: &[u8]) -> bool {
    needle_lower.is_empty()
        || haystack
            .windows(needle_lower.len())
            .any(|w| w.eq_ignore_ascii_case(needle_lower))
}

/// Strip `# >>> ZenGrep ... # <<< ZenGrep` blocks solely when checking whether ZenFind's `<bin_dir>`
/// is independently covered, so uninstalling ZenGrep later never leaves ZenFind unwired.
#[cfg(unix)]
fn without_zengrep_blocks(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut in_zengrep = false;
    let mut pending_block = Vec::new();
    for line in raw.split_inclusive(|&b| b == b'\n') {
        let trimmed = line.trim_ascii();
        if !in_zengrep {
            if trimmed.starts_with(b"# >>>") && contains_ascii_case_insensitive(trimmed, b"zengrep")
            {
                in_zengrep = true;
                pending_block.clear();
                pending_block.extend_from_slice(line);
            } else {
                out.extend_from_slice(line);
            }
        } else {
            pending_block.extend_from_slice(line);
            if trimmed.starts_with(b"# <<<") && contains_ascii_case_insensitive(trimmed, b"zengrep")
            {
                in_zengrep = false;
                pending_block.clear();
            }
        }
    }
    if in_zengrep {
        out.extend_from_slice(&pending_block);
    }
    out
}

#[cfg(unix)]
fn bin_spellings(home: &Path, bin_dir: &Path) -> Vec<String> {
    let mut out = vec![bin_dir.to_string_lossy().trim_end_matches('/').to_string()];
    if let Ok(rel) = bin_dir.strip_prefix(home)
        && let Some(r) = rel.to_str().map(|s| s.trim_matches('/'))
        && !r.is_empty()
    {
        for pfx in ["$HOME/", "${HOME}/", "~/"] {
            out.push(format!("{pfx}{r}"));
        }
    }
    out
}

#[cfg(unix)]
fn lines_prepend_bin(text: &str, spellings: &[String]) -> bool {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .any(|line| {
            let Some(sp) = spellings.iter().find(|sp| line.contains(sp.as_str())) else {
                return false;
            };
            if !(line.contains("PATH")
                || line.contains("path_prepend")
                || line.contains("add_path"))
            {
                return false;
            }
            if line.starts_with("case ") {
                return line.starts_with("case \"${PATH:-}\"") || line.contains("/usr/local/bin");
            }
            match (line.find("PATH="), line.find(sp.as_str())) {
                (Some(peq), Some(spos)) if spos > peq => {
                    let prefix = &line[peq..spos];
                    !prefix.contains("/usr/bin")
                        && !prefix.contains("/usr/local/bin")
                        && !prefix.contains("$PATH")
                        && !prefix.contains("${PATH")
                }
                _ => true,
            }
        })
}

#[cfg(unix)]
fn extract_sourced_paths(pre_guard: &str, home: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if pre_guard.contains("shell/env.sh") {
        out.push(home.join(".config/shell/env.sh"));
    }
    let h_str = home.to_string_lossy();
    let cfg_str = home.join(".config").to_string_lossy().into_owned();
    for line in pre_guard
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
    {
        for kw in [". ", "source "] {
            for (idx, _) in line.match_indices(kw) {
                let tok = line[idx + kw.len()..]
                    .trim_start()
                    .trim_matches(['"', '\''])
                    .split(|c: char| c.is_whitespace() || ";|&\"'".contains(c))
                    .next()
                    .unwrap_or("");
                if tok.is_empty() {
                    continue;
                }
                let exp = tok
                    .replace("${XDG_CONFIG_HOME:-$HOME/.config}", &cfg_str)
                    .replace("${XDG_CONFIG_HOME:-${HOME}/.config}", &cfg_str)
                    .replace("${HOME}", &h_str)
                    .replace("$HOME", &h_str);
                let pb = exp
                    .strip_prefix("~/")
                    .map_or_else(|| PathBuf::from(&exp), |r| home.join(r));
                if path_starts_with_dir(&pb, home) && !out.contains(&pb) {
                    out.push(pb);
                }
            }
        }
    }
    out
}

#[cfg(unix)]
fn pre_guard_slice_bytes(bashrc: &[u8]) -> &[u8] {
    let mut end = bashrc.len();
    let mut off = 0usize;
    for line in bashrc.split_inclusive(|&b| b == b'\n') {
        let t = line.trim_ascii();
        if !t.starts_with(b"#")
            && (memmem::find(t, b"$-").is_some()
                || memmem::find(t, b"$PS1").is_some()
                || memmem::find(t, b"${PS1").is_some())
        {
            end = off;
            break;
        }
        off += line.len();
    }
    &bashrc[..end]
}

#[cfg(unix)]
fn rc_is_wired_bytes(home: &Path, raw: &[u8], spellings: &[String], stop_at_guard: bool) -> bool {
    let filtered = without_zengrep_blocks(raw);
    let check_bytes = if stop_at_guard {
        pre_guard_slice_bytes(&filtered)
    } else {
        filtered.as_slice()
    };
    let check_lossy = String::from_utf8_lossy(check_bytes);
    if lines_prepend_bin(&check_lossy, spellings) {
        return true;
    }
    extract_sourced_paths(&check_lossy, home)
        .into_iter()
        .any(|p| {
            resolve_safe_user_file(home, &p)
                .and_then(|sp| fs::read(sp).ok())
                .is_some_and(|sub| {
                    let sub_filtered = without_zengrep_blocks(&sub);
                    lines_prepend_bin(&String::from_utf8_lossy(&sub_filtered), spellings)
                })
        })
}

fn write_preserving_mode(path: &Path, content: &[u8], default_mode: u32) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        ensure_dir_mode(parent, 0o755)?;
    }
    let existing_perms = fs::metadata(path).ok().map(|m| m.permissions());
    let tmp = with_suffix(path, &format!(".zf-tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mode = existing_perms
            .as_ref()
            .map_or(default_mode, |p| p.mode() & 0o777);
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
        f.write_all(content)?;
    }
    #[cfg(not(unix))]
    {
        let _ = default_mode;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(content)?;
        if let Some(perms) = existing_perms {
            let _ = fs::set_permissions(&tmp, perms);
        }
    }
    fs::rename(&tmp, path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

#[cfg(target_os = "linux")]
fn env_d_dir(home: &Path) -> PathBuf {
    if home_dir().is_some_and(|h| is_same_path(&h, home))
        && let Some(xdg) = env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty())
    {
        let p = PathBuf::from(xdg);
        if path_starts_with_dir(&p, home) {
            return p.join("environment.d");
        }
    }
    home.join(".config").join("environment.d")
}

#[cfg(unix)]
fn ensure_shell_path(home: &Path, bin_dir: &Path, cfg_dir: &Path, fix: bool) -> (bool, usize) {
    let Some(dir_expr) = shell_dir_expr(home, bin_dir) else {
        return (env_path_has_bin_ahead(bin_dir), 0);
    };
    let spellings = bin_spellings(home, bin_dir);
    let block = managed_shell_block(&dir_expr);
    let rec_path = cfg_dir.join("shell_path.json");
    let mut created: Vec<String> = fs::read_to_string(&rec_path)
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
        .unwrap_or_default();
    let mut repairs = 0usize;
    let mut all_ok = true;

    let want_bash = home.join(".bashrc").exists()
        || Path::new("/bin/bash").exists()
        || Path::new("/usr/bin/bash").exists()
        || resolve_on_current_path("bash").is_some();
    let want_zsh = home.join(".zshenv").exists()
        || Path::new("/bin/zsh").exists()
        || Path::new("/usr/bin/zsh").exists()
        || resolve_on_current_path("zsh").is_some();

    let mut targets = Vec::with_capacity(2);
    if want_bash {
        targets.push((".bashrc", true));
    }
    if want_zsh {
        targets.push((".zshenv", false));
    }

    for (rel_name, stop_at_guard) in targets {
        let raw_rc = home.join(rel_name);
        let Some(safe_rc) = resolve_safe_user_file(home, &raw_rc) else {
            all_ok = false;
            continue;
        };
        match fs::read(&safe_rc) {
            Ok(cur_bytes) => {
                if rc_is_wired_bytes(home, &cur_bytes, &spellings, stop_at_guard) {
                    continue;
                }
                if !fix {
                    all_ok = false;
                    continue;
                }
                let (clean, _) = strip_managed_block_bytes(&cur_bytes);
                let mut updated = Vec::with_capacity(block.len() + clean.len());
                updated.extend_from_slice(block.as_bytes());
                updated.extend_from_slice(&clean);
                if write_preserving_mode(&safe_rc, &updated, 0o644).is_ok() {
                    repairs += 1;
                } else {
                    all_ok = false;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !fix {
                    all_ok = false;
                    continue;
                }
                if write_preserving_mode(&safe_rc, block.as_bytes(), 0o644).is_ok() {
                    if !created.iter().any(|c| c == rel_name) {
                        created.push(rel_name.into());
                    }
                    repairs += 1;
                } else {
                    all_ok = false;
                }
            }
            Err(e) => {
                eprintln!(
                    "  [warn] could not read {}: {e}; leaving file untouched",
                    safe_rc.display()
                );
                all_ok = false;
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        let ed_dir = env_d_dir(home);
        let already = fs::read_dir(&ed_dir).ok().is_some_and(|rd| {
            rd.flatten()
                .filter(|e| e.path().extension().is_some_and(|x| x == "conf"))
                .any(|e| {
                    fs::read(e.path()).is_ok_and(|raw| {
                        let filtered = without_zengrep_blocks(&raw);
                        lines_prepend_bin(&String::from_utf8_lossy(&filtered), &spellings)
                    })
                })
        });
        if !already {
            if fix {
                let ed_dir_was_missing = !ed_dir.exists();
                let conf = ed_dir.join("10-zenfind-path.conf");
                let body = format!(
                    "{MANAGED_START}\nPATH={dir_expr}:${{PATH:-/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}}\n{MANAGED_END}\n"
                );
                if let Some(safe_conf) = resolve_safe_user_file(home, &conf)
                    && write_preserving_mode(&safe_conf, body.as_bytes(), 0o644).is_ok()
                {
                    if ed_dir_was_missing && !created.iter().any(|c| c == "environment.d") {
                        created.push("environment.d".into());
                    }
                    repairs += 1;
                } else {
                    all_ok = false;
                }
            } else {
                all_ok = false;
            }
        }
    }

    if !created.is_empty() {
        let _ = write_json_private(&rec_path, &serde_json::json!(created));
    }
    (all_ok, repairs)
}

#[cfg(unix)]
fn restore_shell_path(home: &Path, cfg_dir: &Path) -> std::io::Result<()> {
    let rec_path = cfg_dir.join("shell_path.json");
    let created: Vec<String> = fs::read_to_string(&rec_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    for rel_name in [".bashrc", ".zshenv"] {
        let raw_rc = home.join(rel_name);
        let Some(safe_rc) = resolve_safe_user_file(home, &raw_rc) else {
            continue;
        };
        let cur_bytes = match fs::read(&safe_rc) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let (stripped, changed) = strip_managed_block_bytes(&cur_bytes);
        if !changed {
            continue;
        }
        if stripped.is_empty() && created.iter().any(|c| c == rel_name) {
            let _ = fs::remove_file(&safe_rc);
        } else {
            write_preserving_mode(&safe_rc, &stripped, 0o644)?;
        }
    }
    #[cfg(target_os = "linux")]
    {
        let conf = env_d_dir(home).join("10-zenfind-path.conf");
        if let Some(safe_conf) = resolve_safe_user_file(home, &conf)
            && fs::read(&safe_conf)
                .is_ok_and(|b| memmem::find(&b, MANAGED_START.as_bytes()).is_some())
        {
            let _ = fs::remove_file(&safe_conf);
            if created.iter().any(|c| c == "environment.d")
                && let Some(p) = safe_conf.parent()
            {
                let _ = fs::remove_dir(p);
            }
        }
    }
    let _ = fs::remove_file(rec_path);
    Ok(())
}

fn backup_existing_skill(sf: &Path, cur: &[u8]) -> std::io::Result<()> {
    let bak = with_suffix(sf, ".bak");
    if fs::symlink_metadata(&bak).is_err() {
        return fs::copy(sf, &bak).map(|_| ());
    }
    if fs::read(&bak).ok().as_deref() == Some(cur) {
        return Ok(());
    }
    let sec = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let ts_bak = with_suffix(sf, &format!(".bak.{sec}"));
    let dest = if fs::symlink_metadata(&ts_bak).is_err()
        || fs::read(&ts_bak).ok().as_deref() == Some(cur)
    {
        ts_bak
    } else {
        (1..)
            .map(|n| with_suffix(&ts_bak, &format!(".{n}")))
            .find(|p| fs::symlink_metadata(p).is_err())
            .unwrap()
    };
    fs::copy(sf, dest).map(|_| ())
}

fn is_zenfind_skill(b: &[u8]) -> bool {
    b == EMBEDDED_SKILL_MD.as_bytes()
        || b.starts_with(b"---\nname: zenfind\n")
        || b.starts_with(b"---\r\nname: zenfind\r\n")
}

fn ensure_agent_skills(home: &Path, fix: bool) -> (usize, usize, usize, usize) {
    let (mut present_roots, mut installed, mut fixed, mut errors) =
        (0usize, 0usize, 0usize, 0usize);
    for &agent_root in SKILL_ROOTS {
        // `.agents/skills/` is the universal cross-agent skill standard (Grok Build, Codex, etc.):
        // always provision it during `--fix` even if `~/.agents` was not created beforehand.
        let is_universal = agent_root == ".agents";
        if !home.join(agent_root).is_dir() && !(fix && is_universal) {
            continue;
        }
        present_roots += 1;
        let sf_raw = skill_file(home, agent_root);
        let Some(sf) = resolve_safe_user_file(home, &sf_raw) else {
            if fix {
                errors += 1;
            }
            continue;
        };
        if sf.is_file() {
            installed += 1;
            if fix {
                match fs::read(&sf) {
                    Ok(cur) if cur != EMBEDDED_SKILL_MD.as_bytes() => {
                        let bak_res = if is_zenfind_skill(&cur) {
                            Ok(())
                        } else {
                            backup_existing_skill(&sf, &cur)
                        };
                        if bak_res
                            .and_then(|()| {
                                write_preserving_mode(&sf, EMBEDDED_SKILL_MD.as_bytes(), 0o644)
                            })
                            .is_ok()
                        {
                            fixed += 1;
                        } else {
                            errors += 1;
                        }
                    }
                    Ok(_) => {}
                    Err(_) => errors += 1,
                }
            }
        } else if fix {
            if write_preserving_mode(&sf, EMBEDDED_SKILL_MD.as_bytes(), 0o644).is_ok() {
                installed += 1;
                fixed += 1;
            } else {
                errors += 1;
            }
        }
    }
    (present_roots, installed, fixed, errors)
}

fn badge(ok: bool, tty: bool, pass: &str, fail: &str) -> String {
    let label = if ok { pass } else { fail };
    if tty {
        format!("\x1b[{}m[{label}]\x1b[0m", if ok { 32 } else { 33 })
    } else {
        format!("[{label}]")
    }
}

fn daemon_offline_hint() -> &'static str {
    if cfg!(target_os = "macos") {
        "start via `./scripts/install.sh` (`launchctl`) or `zf --daemon`"
    } else if cfg!(windows) {
        r"start `zenfindd.exe` via `zf --daemon` or `scripts\install.ps1 -StartAtLogon`"
    } else {
        "start `zenfindd-user.service` or `zf --daemon`"
    }
}

pub fn run_audit_agents(fix: bool) -> i32 {
    let tty = std::io::stdout().is_terminal();
    let Some(home) = home_dir() else {
        let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
        eprintln!("zf --audit-agents: {var} is not set");
        return 1;
    };
    let Some(shim_bin) = find_shim_bin() else {
        let msg = if cfg!(windows) {
            r"zf --audit-agents: `zfd.exe` binary not found next to `zf.exe` or in %USERPROFILE%\.local\bin"
        } else {
            "zf --audit-agents: `zf-shim` binary not found next to `zf` or in ~/.local/bin (build/install `zf-shim` first)"
        };
        eprintln!("{msg}");
        return 1;
    };

    let cfg_dir = user_config_dir();
    let manifest = cfg_dir.join("backup_manifest.tsv");
    let mut out = String::with_capacity(2048);
    let _ = writeln!(
        out,
        "ZenFind Agent & PATH Audit ({})",
        env!("CARGO_PKG_VERSION")
    );
    let mut repairs = 0usize;

    let sock = preferred_socket_path();
    let daemon_ok = if let Some(st) = query_daemon_status(&sock, Duration::from_secs(2)) {
        let live_ready = st.watcher.active && !st.watcher.arming && !st.watcher.needs_reconcile;
        let _ = writeln!(
            out,
            "  Daemon:       {} PID {} · {} entries · {}",
            badge(live_ready, tty, "LIVE", "WARMING"),
            st.pid,
            format_count(st.entry_count),
            st.watcher.coverage(st.dir_count)
        );
        true
    } else {
        let _ = writeln!(
            out,
            "  Daemon:       {} ({} — {})",
            badge(false, tty, "LIVE", "OFFLINE"),
            sock.display(),
            daemon_offline_hint()
        );
        false
    };

    let shim_dirs = target_shim_dirs(&home, &shim_bin);
    let mut repair_errors = 0usize;
    if fix {
        for dir in &shim_dirs {
            for &cmd in SHIM_COMMANDS {
                match wire_shim_link_to(dir, cmd, &shim_bin, &manifest) {
                    Ok(true) => repairs += 1,
                    Ok(false) => {}
                    Err(e) => {
                        repair_errors += 1;
                        eprintln!("  [warn] failed wiring {}: {e}", dir.join(cmd).display());
                    }
                }
            }
        }
    }

    let primary_bin = primary_shim_dir(&home, &shim_bin);
    #[cfg(unix)]
    let (shell_ok, shell_repairs) = ensure_shell_path(&home, &primary_bin, &cfg_dir, fix);
    #[cfg(unix)]
    {
        repairs += shell_repairs;
    }
    #[cfg(not(unix))]
    let shell_ok = env_path_has_bin_ahead(&primary_bin);

    let _ = writeln!(out, "\n  Command Shims (target: {}):", shim_bin.display());
    let mut all_shims_ok = true;
    for &cmd in SHIM_COMMANDS {
        let resolved = resolve_on_current_path(cmd);
        let path_resolves = resolved
            .as_deref()
            .is_some_and(|p| points_to_zf_shim_in(p, &shim_bin, &manifest));
        let cmd_ok = shim_dirs
            .iter()
            .all(|d| points_to_zf_shim_in(&d.join(cmd), &shim_bin, &manifest))
            && (path_resolves || shell_ok);
        all_shims_ok &= cmd_ok;
        let disp = if path_resolves {
            resolved.unwrap().display().to_string()
        } else if cmd_ok {
            format!("{} (active in new shells)", primary_bin.join(cmd).display())
        } else {
            resolved.map_or_else(|| "not found on PATH".into(), |p| p.display().to_string())
        };
        let _ = writeln!(
            out,
            "    {cmd:<10} {} -> {disp}",
            badge(cmd_ok, tty, "SHIMMED", "UNWIRED")
        );
    }

    if !env_path_has_bin_ahead(&primary_bin) {
        let hint = if cfg!(windows) {
            format!(
                r"  PATH hint:    add {} to your User PATH (or run `scripts\install.ps1`)",
                primary_bin.display()
            )
        } else {
            format!(
                "  PATH hint:    open a new shell (or `export PATH=\"{}:$PATH\"`)",
                primary_bin.display()
            )
        };
        let _ = writeln!(out, "{hint}");
    }

    let (claude_present, claude_ok, claude_fixed) =
        check_claude_settings_path(&home, &primary_bin, &cfg_dir, fix);
    repairs += usize::from(claude_fixed);

    let _ = writeln!(out, "\n  Coding Agents & Remote Shells:");
    #[cfg(unix)]
    {
        let _ = writeln!(
            out,
            "    Shell & SSH   {} (~/.bashrc pre-guard + non-interactive PATH)",
            badge(shell_ok && all_shims_ok, tty, "WIRED", "UNWIRED")
        );
    }
    if claude_present {
        let claude_note = if cfg!(windows) {
            r"%USERPROFILE%\.claude\settings.json env.PATH + fd.exe links"
        } else {
            "~/.claude/settings.json env.PATH + PATH shims"
        };
        let _ = writeln!(
            out,
            "    Claude Code   {} ({claude_note})",
            badge(claude_ok && all_shims_ok, tty, "WIRED", "UNWIRED")
        );
    }
    let route_note = if cfg!(windows) {
        "PATH resolves fd.exe/fdfind.exe -> zfd.exe"
    } else {
        "PATH resolves find/fd/plocate -> zf-shim"
    };
    for (label, marker_rel, shadow_dir) in [
        ("Cursor", ".cursor", None),
        ("Codex CLI", ".codex", Some(".codex/bin")),
        ("Grok CLI", ".grok", Some(".grok/vendor")),
        (
            "OpenCode",
            ".local/share/opencode",
            Some(".local/share/opencode/bin"),
        ),
    ] {
        if !home.join(marker_rel).exists() {
            continue;
        }
        let shadowed = shadow_dir.is_some_and(|rel| {
            let d = home.join(rel);
            SHIM_COMMANDS.iter().any(|c| {
                d.join(c).exists() && !points_to_zf_shim_in(&d.join(c), &shim_bin, &manifest)
            })
        });
        let st = badge(all_shims_ok && !shadowed, tty, "PATH->ZF", "BYPASSED");
        let _ = writeln!(out, "    {label:<13} {st} ({route_note})");
    }

    let (skill_roots, skill_installed, skill_fixed, skill_errs) = ensure_agent_skills(&home, fix);
    repairs += skill_fixed;
    repair_errors += skill_errs;
    if skill_roots > 0 {
        let _ = writeln!(
            out,
            "    Agent Skills  {} ({skill_installed}/{skill_roots} skill dirs have zenfind/SKILL.md)",
            badge(skill_installed == skill_roots, tty, "INSTALLED", "PARTIAL")
        );
    }

    let skills_ok = skill_roots == 0 || skill_installed == skill_roots;
    let wiring_ok = all_shims_ok
        && shell_ok
        && (!claude_present || claude_ok)
        && skills_ok
        && repair_errors == 0;
    if fix && repairs > 0 {
        let _ = writeln!(out, "\nApplied {repairs} atomic wiring repair(s).");
    } else if !all_shims_ok || !shell_ok || (claude_present && !claude_ok) || !skills_ok {
        out.push_str(
            "\nRun `zf --audit-agents --fix` to wire shims and agent environments automatically.\n",
        );
    }
    if fix && wiring_ok && !daemon_ok {
        let _ = writeln!(
            out,
            "\nNote: zenfindd is currently stopped — {}.",
            daemon_offline_hint()
        );
    }
    let _ = write_line_safe(out.trim_end());

    if fix && wiring_ok {
        0
    } else {
        i32::from(!(daemon_ok && wiring_ok))
    }
}

fn unwire_in(home: &Path, cfg_dir: &Path, shim_bin: &Path) -> Result<(), (PathBuf, Vec<String>)> {
    let manifest = cfg_dir.join("backup_manifest.tsv");
    let mut failures: Vec<String> = Vec::new();
    let mut unlink = |p: &Path| {
        if can_unlink_shim(p, shim_bin, &manifest)
            && let Err(e) = fs::remove_file(p)
        {
            failures.push(format!("could not remove {}: {e}", p.display()));
        }
    };
    for dir in target_shim_dirs(home, shim_bin) {
        for &cmd in SHIM_COMMANDS {
            unlink(&dir.join(cmd));
        }
    }
    let text = fs::read_to_string(&manifest).unwrap_or_default();
    let entries: Vec<(&Path, &Path)> = text
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .map(|(dest, stock)| (Path::new(dest), Path::new(stock)))
        .collect();
    for &(dest, _) in &entries {
        unlink(dest);
    }
    for (dest, stock) in entries {
        if !stock.as_os_str().is_empty() && fs::symlink_metadata(stock).is_ok() {
            let res = if fs::symlink_metadata(dest).is_ok() {
                Err(std::io::Error::other("something else is there now"))
            } else {
                fs::rename(stock, dest)
            };
            if let Err(e) = res {
                failures.push(format!(
                    "could not move {} back to {}: {e}",
                    stock.display(),
                    dest.display()
                ));
            }
        }
    }
    if let Err(e) = restore_claude_settings_path(home, cfg_dir) {
        failures.push(format!("could not restore Claude Code settings: {e}"));
    }
    #[cfg(unix)]
    if let Err(e) = restore_shell_path(home, cfg_dir) {
        failures.push(format!("could not restore shell PATH block: {e}"));
    }
    for &agent_root in SKILL_ROOTS {
        let file = skill_file(home, agent_root);
        let bak = with_suffix(&file, ".bak");
        match fs::read(&file) {
            Ok(cur) if is_zenfind_skill(&cur) => {
                let has_user_bak = if fs::symlink_metadata(&bak).is_ok() {
                    if fs::read(&bak).is_ok_and(|b| is_zenfind_skill(&b)) {
                        let _ = fs::remove_file(&bak);
                        false
                    } else {
                        true
                    }
                } else {
                    false
                };
                if has_user_bak {
                    if let Err(e) = fs::rename(&bak, &file) {
                        failures.push(format!(
                            "could not restore {} to {}: {e}",
                            bak.display(),
                            file.display()
                        ));
                    }
                } else {
                    let _ = fs::remove_file(&file);
                    if let Some(dir) = file.parent() {
                        let _ = fs::remove_dir(dir);
                    }
                }
            }
            Ok(_) => {
                let _ = write_line_safe(&format!(
                    "Kept {} (edited since it was installed)",
                    file.display()
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if fs::symlink_metadata(&bak).is_ok()
                    && let Err(re) = fs::rename(&bak, &file)
                {
                    failures.push(format!(
                        "could not restore {} to {}: {re}",
                        bak.display(),
                        file.display()
                    ));
                }
            }
            Err(e) => {
                failures.push(format!("could not read {}: {e}", file.display()));
            }
        }
    }
    if failures.is_empty() {
        let _ = fs::remove_file(&manifest);
        Ok(())
    } else {
        Err((manifest, failures))
    }
}

pub fn run_unwire_agents() -> i32 {
    let Some(home) = home_dir() else {
        return 1;
    };
    let default_shim = if cfg!(windows) {
        home.join(".local").join("bin").join("zfd.exe")
    } else {
        home.join(".local/bin/zf-shim")
    };
    let shim_bin = find_shim_bin().unwrap_or(default_shim);
    match unwire_in(&home, &user_config_dir(), &shim_bin) {
        Ok(()) => {
            let _ =
                write_line_safe("Unwired ZenFind shims and restored any backed-up user binaries.");
            0
        }
        Err((manifest, failures)) => {
            for f in &failures {
                eprintln!("zf --unwire-agents: {f}");
            }
            eprintln!("Backups are listed in {}", manifest.display());
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_system_dirs_rejected_across_linux_macos_and_windows() {
        let shim = Path::new("/nonexistent/zf-shim");
        let manifest = Path::new("/nonexistent/backup_manifest.tsv");
        for sys in [
            "/",
            "/usr/bin",
            "/usr/bin/",
            "/bin",
            "/sbin",
            "/usr/sbin",
            "/usr/local/bin",
            "/usr/local/libexec",
            "/lib",
            "/lib64",
            "/System",
            "/System/Library/CoreServices",
            "/Library/Apple/usr/bin",
            "/Applications/Xcode.app/Contents/Developer/usr/bin",
            "/opt/homebrew/bin",
            r"C:\",
            r"C:\Windows\System32",
            r"c:\windows\system32",
            r"C:\Program Files\Git\usr\bin",
            r"C:\Program Files (x86)\GnuWin32\bin",
            r"C:\ProgramData\chocolatey\bin",
        ] {
            assert!(is_protected_path_str(sys), "expected protected: {sys}");
            let err = wire_shim_link_to(Path::new(sys), "fd", shim, manifest).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{sys}");
        }

        for user in [
            "/home/ann/.local/bin",
            "/Users/ann/.local/bin",
            "/Users/ann/Library/Application Support/bin",
            "/Users/ann/Applications/bin",
            r"C:\Users\ann\.local\bin",
            r"D:\tools\zenfind",
        ] {
            assert!(!is_protected_path_str(user), "expected allowed: {user}");
        }

        #[cfg(windows)]
        assert_eq!(SHIM_COMMANDS, &["fd.exe", "fdfind.exe"]);
    }

    #[test]
    fn manifest_backup_restore_claude_path_and_skills_roundtrip() {
        let scratch = zenfind_core::TestScratchDir::new("zf-audit", "unit");
        let home = scratch.join("home");
        let cfg = scratch.join("cfg");
        let bin = home.join(".local").join("bin");
        fs::create_dir_all(&bin).unwrap();
        for root in SKILL_ROOTS {
            fs::create_dir_all(home.join(root)).unwrap();
        }
        // Existing PATH has bin AFTER /usr/bin: must prepend bin ahead of /usr/bin while keeping keys.
        let tail_path = if cfg!(windows) {
            format!(r"C:\Windows\System32;{}", bin.display())
        } else {
            format!("/usr/local/bin:/usr/bin:{}", bin.display())
        };
        let initial_claude = serde_json::json!({
            "model": "opus",
            "env": { "FOO": "bar", "PATH": tail_path }
        });
        fs::write(
            home.join(".claude").join("settings.json"),
            serde_json::to_string_pretty(&initial_claude).unwrap(),
        )
        .unwrap();

        #[cfg(unix)]
        {
            // `.bashrc` with interactive early-exit guard and PATH set only AFTER the guard!
            fs::write(
                home.join(".bashrc"),
                "# user bashrc\ncase $- in\n  *i*) ;;\n    *) return;;\nesac\nexport PATH=\"$HOME/.local/bin:$PATH\"\n",
            )
            .unwrap();
        }

        let shim_name = if cfg!(windows) { "zfd.exe" } else { "zf-shim" };
        let shim_bin = bin.join(shim_name);
        fs::write(&shim_bin, b"stub-zfd (ZenFind fd-compatible CLI)").unwrap();
        let first_cmd = SHIM_COMMANDS[0];
        fs::write(bin.join(first_cmd), b"user-stock-fd").unwrap();

        let manifest = cfg.join("backup_manifest.tsv");
        for &cmd in SHIM_COMMANDS {
            assert!(wire_shim_link_to(&bin, cmd, &shim_bin, &manifest).unwrap());
            assert!(!wire_shim_link_to(&bin, cmd, &shim_bin, &manifest).unwrap());
            assert!(points_to_zf_shim_in(&bin.join(cmd), &shim_bin, &manifest));
        }
        assert_eq!(
            fs::read(bin.join(format!("{first_cmd}.stock"))).unwrap(),
            b"user-stock-fd"
        );
        assert!(!bin.join("find.exe").exists());

        // Refuses external symlink escaping `home`.
        #[cfg(unix)]
        {
            let ext_home = scratch.join("ext-home");
            fs::create_dir_all(ext_home.join(".claude")).unwrap();
            let outside = scratch.join("outside.json");
            fs::write(&outside, "{}").unwrap();
            symlink(&outside, ext_home.join(".claude/settings.json")).unwrap();
            assert_eq!(
                check_claude_settings_path(&ext_home, &bin, &cfg, true),
                (true, false, false)
            );
        }

        let (present, ok, changed) = check_claude_settings_path(&home, &bin, &cfg, true);
        assert_eq!((present, ok, changed), (true, true, true));
        let updated: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(home.join(".claude/settings.json")).unwrap())
                .unwrap();
        assert_eq!(updated["env"]["FOO"], "bar");
        assert!(path_has_bin_ahead_of_sys(
            updated["env"]["PATH"].as_str().unwrap(),
            &bin
        ));

        #[cfg(unix)]
        {
            assert!(!ensure_shell_path(&home, &bin, &cfg, false).0);
            let (sh_ok, sh_rep) = ensure_shell_path(&home, &bin, &cfg, true);
            assert!(sh_ok && sh_rep >= 1);
            let rc = fs::read_to_string(home.join(".bashrc")).unwrap();
            assert!(rc.starts_with(MANAGED_START));
            assert!(rc.find(MANAGED_END).unwrap() < rc.find("case $- in").unwrap());
            assert_eq!(ensure_shell_path(&home, &bin, &cfg, true), (true, 0));

            // If `.bashrc` already sources `~/.config/shell/env.sh` before the guard, do not touch `.bashrc`!
            let env_home = scratch.join("envsh-home");
            fs::create_dir_all(env_home.join(".config/shell")).unwrap();
            fs::write(
                env_home.join(".config/shell/env.sh"),
                "export PATH=\"$HOME/.local/bin:$PATH\"\n",
            )
            .unwrap();
            let orig_rc = "[ -f \"$HOME/.config/shell/env.sh\" ] && . \"$HOME/.config/shell/env.sh\"\n[[ $- == *i* ]] || return\n";
            fs::write(env_home.join(".bashrc"), orig_rc).unwrap();
            fs::write(
                env_home.join(".zshenv"),
                "export PATH=\"$HOME/.local/bin:$PATH\"\n",
            )
            .unwrap();
            #[cfg(target_os = "linux")]
            {
                fs::create_dir_all(env_home.join(".config/environment.d")).unwrap();
                fs::write(
                    env_home.join(".config/environment.d/00-user.conf"),
                    "PATH=$HOME/.local/bin:$PATH\n",
                )
                .unwrap();
            }
            let env_bin = env_home.join(".local/bin");
            assert_eq!(
                ensure_shell_path(&env_home, &env_bin, &cfg, true),
                (true, 0)
            );
            assert_eq!(
                fs::read_to_string(env_home.join(".bashrc")).unwrap(),
                orig_rc
            );
        }

        let (roots, installed, fixed, skill_errs) = ensure_agent_skills(&home, true);
        assert_eq!((roots, installed, fixed, skill_errs), (5, 5, 5, 0));

        unwire_in(&home, &cfg, &shim_bin).unwrap();
        assert_eq!(fs::read(bin.join(first_cmd)).unwrap(), b"user-stock-fd");
        assert!(!manifest.exists());
        for root in SKILL_ROOTS {
            assert!(!skill_file(&home, root).exists());
        }
        let restored: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(home.join(".claude/settings.json")).unwrap())
                .unwrap();
        assert_eq!(restored, initial_claude);

        #[cfg(unix)]
        {
            let restored_rc = fs::read_to_string(home.join(".bashrc")).unwrap();
            assert!(!restored_rc.contains(MANAGED_START));
            assert!(restored_rc.starts_with("# user bashrc\ncase $- in"));
            #[cfg(target_os = "linux")]
            assert!(!env_d_dir(&home).join("10-zenfind-path.conf").exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn latin1_bashrc_zengrep_independence_usr_local_precedence_and_bak_restore() {
        let scratch = zenfind_core::TestScratchDir::new("zf-audit", "c1");
        let home = scratch.join("home");
        let cfg = scratch.join("cfg");
        let bin = home.join(".local/bin");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(home.join(".claude/skills/zenfind")).unwrap();

        // 1. C1 + Neon #2: Latin-1 (non-UTF-8 `0xE9`) bytes in `.bashrc` PLUS a `# >>> ZenGrep`
        // block covering `$HOME/.local/bin` before the guard. ZenFind must NOT treat ZenGrep's
        // block as covering ZenFind, and MUST preserve every non-UTF-8 byte across wire + unwire!
        let mut orig_bashrc = Vec::new();
        orig_bashrc.extend_from_slice(
            b"# >>> ZenGrep PATH >>>\nexport PATH=\"$HOME/.local/bin:$PATH\"\n# <<< ZenGrep PATH <<<\n",
        );
        orig_bashrc.extend_from_slice(
            b"# Caf\xe9 Latin-1 comment \xff\xfe\ncase $- in *i*) ;; *) return ;; esac\n",
        );
        let rc_path = home.join(".bashrc");
        fs::write(&rc_path, &orig_bashrc).unwrap();
        fs::set_permissions(&rc_path, fs::Permissions::from_mode(0o640)).unwrap();

        // Pre-existing `~/.config/environment.d/00-other.conf` must NOT have its directory deleted on unwire.
        #[cfg(target_os = "linux")]
        {
            let ed = env_d_dir(&home);
            fs::create_dir_all(&ed).unwrap();
            fs::write(
                ed.join("00-zengrep.conf"),
                "# >>> ZenGrep >>>\nPATH=$HOME/.local/bin:$PATH\n# <<< ZenGrep <<<\n",
            )
            .unwrap();
        }

        // `settings.json` with 0644 permissions must stay 0644 (not 0600) and put bin ahead of /usr/local/bin.
        let settings_path = home.join(".claude/settings.json");
        fs::write(
            &settings_path,
            format!(
                "{{\"env\":{{\"PATH\":\"/usr/local/bin:{}\"}}}}\n",
                bin.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&settings_path, fs::Permissions::from_mode(0o644)).unwrap();

        // Custom user `SKILL.md` must back up to `SKILL.md.bak` and restore on `unwire_in`.
        let skill_path = skill_file(&home, ".claude");
        fs::write(&skill_path, b"custom user skill notes").unwrap();

        assert!(!ensure_shell_path(&home, &bin, &cfg, false).0);
        let (sh_ok, sh_rep) = ensure_shell_path(&home, &bin, &cfg, true);
        assert!(sh_ok && sh_rep >= 1);

        let wired_rc = fs::read(&rc_path).unwrap();
        assert!(wired_rc.starts_with(MANAGED_START.as_bytes()));
        assert!(wired_rc.ends_with(&orig_bashrc));
        assert_eq!(
            fs::metadata(&rc_path).unwrap().permissions().mode() & 0o777,
            0o640
        );

        // Neon #3: managed snippet places `$HOME/.local/bin` at index 0 ahead of `/usr/local/bin`.
        let block = managed_shell_block("$HOME/.local/bin");
        assert!(
            block.contains("case \"${PATH:-}\" in \"$HOME/.local/bin\"|\"$HOME/.local/bin:\"*")
        );
        assert!(!path_has_bin_ahead_of_sys(
            &format!("/usr/local/bin:{}:/usr/bin", bin.display()),
            &bin
        ));
        assert!(path_has_bin_ahead_of_sys(
            &format!("{}:/usr/local/bin:/usr/bin", bin.display()),
            &bin
        ));

        let (_, claude_ok, claude_changed) = check_claude_settings_path(&home, &bin, &cfg, true);
        assert!(claude_ok && claude_changed);
        assert_eq!(
            fs::metadata(&settings_path).unwrap().permissions().mode() & 0o777,
            0o644
        );

        let (_, _, skill_fixed, skill_errs) = ensure_agent_skills(&home, true);
        assert_eq!((skill_fixed, skill_errs), (2, 0));
        assert!(skill_file(&home, ".agents").is_file());
        assert_eq!(fs::read(&skill_path).unwrap(), EMBEDDED_SKILL_MD.as_bytes());
        assert_eq!(
            fs::read(with_suffix(&skill_path, ".bak")).unwrap(),
            b"custom user skill notes"
        );

        // Unreadable `.zshenv` (permission denied, non-root) must NOT be erased or overwritten!
        if unsafe { libc::geteuid() } != 0 {
            let zshenv = home.join(".zshenv");
            fs::write(&zshenv, b"# secret zshenv \xe9\n").unwrap();
            fs::set_permissions(&zshenv, fs::Permissions::from_mode(0o000)).unwrap();
            let (ok_unreadable, _) = ensure_shell_path(&home, &bin, &cfg, true);
            assert!(!ok_unreadable);
            fs::set_permissions(&zshenv, fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(fs::read(&zshenv).unwrap(), b"# secret zshenv \xe9\n");
            let _ = fs::remove_file(&zshenv);
        }

        let shim_bin = bin.join("zf-shim");
        fs::write(&shim_bin, b"stub").unwrap();
        unwire_in(&home, &cfg, &shim_bin).unwrap();

        // Exact byte-for-byte Latin-1 `.bashrc` restored, `SKILL.md.bak` restored, `environment.d` kept!
        assert_eq!(fs::read(&rc_path).unwrap(), orig_bashrc);
        assert_eq!(fs::read(&skill_path).unwrap(), b"custom user skill notes");
        assert!(!with_suffix(&skill_path, ".bak").exists());
        #[cfg(target_os = "linux")]
        {
            let ed = env_d_dir(&home);
            assert!(ed.is_dir());
            assert!(ed.join("00-zengrep.conf").is_file());
            assert!(!ed.join("10-zenfind-path.conf").exists());
        }

        let _ = fs::remove_dir_all(&scratch);
    }
}
