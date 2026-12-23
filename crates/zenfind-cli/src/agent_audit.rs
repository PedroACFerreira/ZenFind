//! Built-in coding-agent wiring audit and atomic shim installer (`zf --audit-agents [--fix]`).

use std::env;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{IsTerminal, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;

use zenfind_cli::common::write_line_safe;
use zenfind_core::format_count;
use zenfind_core::paths::{
    ensure_dir_mode, ensure_private_dir, find_sibling_binary, home_dir, preferred_socket_path,
    user_config_dir,
};
use zenfind_core::protocol::{Request, Response, send_request};

const SHIM_COMMANDS: &[&str] = &["find", "fd", "fdfind", "plocate", "locate"];
const EMBEDDED_SKILL_MD: &str = include_str!("../../../skills/zenfind/SKILL.md");

fn backup_manifest_path() -> PathBuf {
    user_config_dir().join("backup_manifest.tsv")
}

fn resolve_zf_shim_bin() -> Option<PathBuf> {
    if let Some(p) = find_sibling_binary("zf-shim") {
        return Some(p);
    }
    if let Ok(exe) = env::current_exe()
        && let Ok(canon) = fs::canonicalize(&exe)
        && let Some(dir) = canon.parent()
    {
        let sib = dir.join("zf-shim");
        if sib.is_file() {
            return Some(sib);
        }
    }
    None
}

fn points_to_zf_shim(cand: &Path, shim_bin: &Path) -> bool {
    let id = |p: &Path| fs::metadata(p).ok().map(|m| (m.dev(), m.ino()));
    // By name too, so links left behind by a removed `zf-shim` are still recognized as ours.
    id(cand).is_some_and(|c| id(shim_bin) == Some(c))
        || fs::read_link(cand).is_ok_and(|t| t.file_name().is_some_and(|n| n == "zf-shim"))
}

fn target_shim_dirs(home: &Path, shim_bin: &Path) -> Vec<PathBuf> {
    let primary = shim_bin
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| home.join(".local/bin"));
    let my_uid = unsafe { libc::geteuid() };
    let mut dirs = Vec::new();

    if let Some(pv) = env::var_os("PATH") {
        for p in env::split_paths(&pv) {
            if p == primary {
                break;
            }
            if p.starts_with(home)
                && let Ok(m) = fs::metadata(&p)
                && m.is_dir()
                && m.uid() == my_uid
                && (p.to_string_lossy().contains("shim")
                    || SHIM_COMMANDS.iter().any(|c| p.join(c).exists())
                    || p.join("rg").exists()
                    || p.join("grep").exists())
                && !dirs.contains(&p)
            {
                dirs.push(p);
            }
        }
    }
    if !dirs.contains(&primary) {
        dirs.push(primary);
    }
    dirs
}

fn with_suffix(p: &Path, suffix: &str) -> PathBuf {
    let mut os = p.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Note in the manifest that `dest` is ours, and which file (if any) it displaced.
fn record_wiring(dest: &Path, stock: Option<&Path>) -> std::io::Result<()> {
    let manifest = backup_manifest_path();
    if let Some(parent) = manifest.parent() {
        ensure_private_dir(parent)?;
    }
    let stock = stock.map(|p| p.display().to_string()).unwrap_or_default();
    let line = format!("{}\t{stock}", dest.display());
    let existing = fs::read_to_string(&manifest).unwrap_or_default();
    if existing.lines().any(|l| l == line) {
        return Ok(());
    }
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(&manifest)?;
    writeln!(f, "{line}")
}

/// Put a `zf-shim` link at `dir/cmd`. A file already there moves to `<cmd>.stock` (an older `.stock`
/// moves aside in turn, so nothing is ever overwritten) and moves back if the link cannot be placed.
fn wire_shim_link(dir: &Path, cmd: &str, shim_bin: &Path) -> std::io::Result<bool> {
    ensure_dir_mode(dir, 0o755)?;
    let dest = dir.join(cmd);
    if points_to_zf_shim(&dest, shim_bin) {
        return Ok(false);
    }
    let exists = |p: &Path| fs::symlink_metadata(p).is_ok();
    let tmp = with_suffix(&dest, &format!(".zf-tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    symlink(shim_bin, &tmp)?;
    let stock = exists(&dest).then(|| with_suffix(&dest, ".stock"));
    let placed = record_wiring(&dest, stock.as_deref()).and_then(|()| {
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
    let pv = env::var_os("PATH")?;
    env::split_paths(&pv)
        .map(|d| d.join(cmd))
        .find(|p| p.is_file())
}

/// Claude Code's settings file (symlinks resolved, so a dotfiles checkout stays linked) and content.
/// `None` when it exists but cannot be read or parsed: it is then left strictly alone.
fn read_claude_settings(home: &Path) -> Option<(PathBuf, serde_json::Value)> {
    let path = home.join(".claude/settings.json");
    let path = fs::canonicalize(&path).unwrap_or(path);
    let root = match fs::read_to_string(&path) {
        Ok(raw) => serde_json::from_str(&raw).ok()?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => serde_json::json!({}),
        Err(_) => return None,
    };
    Some((path, root))
}

fn write_json_atomic(path: &Path, value: &serde_json::Value) -> std::io::Result<()> {
    let tmp = with_suffix(path, &format!(".zf-tmp.{}", std::process::id()));
    let mode = fs::metadata(path).map_or(0o600, |m| m.mode() & 0o777);
    let res = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)
        .and_then(|mut f| f.write_all(format!("{value:#}\n").as_bytes()))
        .and_then(|()| fs::rename(&tmp, path));
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

/// What `env.PATH` in Claude's settings was before and after `--fix` touched it.
fn claude_path_record() -> PathBuf {
    user_config_dir().join("claude_path.json")
}

/// Returns `(claude installed, PATH has our bin dir, changed now)`.
fn check_claude_settings_path(home: &Path, bin_dir: &Path, fix: bool) -> (bool, bool, bool) {
    if !home.join(".claude").is_dir() {
        return (false, false, false);
    }
    let Some((path, mut root)) = read_claude_settings(home) else {
        return (true, false, false);
    };
    let has_bin = |p: &str| env::split_paths(p).any(|seg| seg == bin_dir);
    let before = root["env"]["PATH"].as_str().map(str::to_string);
    if before.as_deref().is_some_and(has_bin) {
        return (true, true, false);
    }
    let env_map = root
        .as_object_mut()
        .map(|o| o.entry("env").or_insert_with(|| serde_json::json!({})));
    let Some(env_map) = env_map.and_then(|e| e.as_object_mut()).filter(|_| fix) else {
        return (true, false, false);
    };
    let cur = before
        .clone()
        .or_else(|| env::var("PATH").ok())
        .unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".into());
    let after = if has_bin(&cur) {
        cur
    } else {
        format!("{}:{cur}", bin_dir.display())
    };
    env_map.insert("PATH".into(), after.clone().into());
    let done = ensure_private_dir(&user_config_dir())
        .and_then(|()| {
            let record = serde_json::json!({ "before": before, "after": after });
            write_json_atomic(&claude_path_record(), &record)
        })
        .and_then(|()| write_json_atomic(&path, &root))
        .is_ok();
    (true, done, done)
}

/// Put Claude's `env.PATH` back, unless it was edited since.
fn restore_claude_settings_path(home: &Path) -> std::io::Result<()> {
    let Ok(raw) = fs::read_to_string(claude_path_record()) else {
        return Ok(());
    };
    let record: serde_json::Value = serde_json::from_str(&raw)?;
    if let Some((path, mut root)) = read_claude_settings(home)
        && let Some(env_map) = root.get_mut("env").and_then(|e| e.as_object_mut())
        && env_map.get("PATH") == record.get("after")
    {
        match &record["before"] {
            serde_json::Value::Null => env_map.remove("PATH"),
            before => env_map.insert("PATH".into(), before.clone()),
        };
        if env_map.is_empty() {
            root.as_object_mut().map(|o| o.remove("env"));
        }
        write_json_atomic(&path, &root)?;
    }
    fs::remove_file(claude_path_record())
}

fn ensure_agent_skills(home: &Path, fix: bool) -> (usize, usize, usize) {
    let mut present_roots = 0usize;
    let mut installed = 0usize;
    let mut fixed = 0usize;
    for agent_root in [".claude", ".grok", ".codex"] {
        let base = home.join(agent_root);
        if !base.is_dir() {
            continue;
        }
        present_roots += 1;
        let skill_file = base.join("skills/zenfind/SKILL.md");
        if skill_file.is_file() {
            installed += 1;
            // Not ours byte for byte: an older version, or the user's own edits. Preserve the
            // user's original `.bak` if one already exists instead of overwriting it.
            let bak = with_suffix(&skill_file, ".bak");
            if fix
                && fs::read_to_string(&skill_file).ok().as_deref() != Some(EMBEDDED_SKILL_MD)
                && (bak.exists() || fs::copy(&skill_file, &bak).is_ok())
                && fs::write(&skill_file, EMBEDDED_SKILL_MD).is_ok()
            {
                fixed += 1;
            }
            continue;
        }
        if fix
            && let Some(parent) = skill_file.parent()
            && fs::create_dir_all(parent).is_ok()
            && fs::write(&skill_file, EMBEDDED_SKILL_MD).is_ok()
        {
            installed += 1;
            fixed += 1;
        }
    }
    (present_roots, installed, fixed)
}

fn badge(ok: bool, tty: bool, pass: &str, fail: &str) -> String {
    if tty {
        if ok {
            format!("\x1b[32m[{pass}]\x1b[0m")
        } else {
            format!("\x1b[33m[{fail}]\x1b[0m")
        }
    } else if ok {
        format!("[{pass}]")
    } else {
        format!("[{fail}]")
    }
}

pub fn run_audit_agents(fix: bool) -> i32 {
    let tty = std::io::stdout().is_terminal();
    let Some(home) = home_dir() else {
        eprintln!("zf --audit-agents: HOME is not set");
        return 1;
    };
    let Some(shim_bin) = resolve_zf_shim_bin() else {
        eprintln!(
            "zf --audit-agents: `zf-shim` binary not found next to `zf` or in ~/.local/bin (build/install `zf-shim` first)"
        );
        return 1;
    };

    let mut out = String::with_capacity(2048);
    let _ = writeln!(
        out,
        "ZenFind Agent & PATH Audit ({})",
        env!("CARGO_PKG_VERSION")
    );
    let mut repairs = 0usize;

    let sock = preferred_socket_path();
    let daemon_ok = match send_request(&sock, &Request::Status, Duration::from_secs(2)) {
        Ok(Response::Status(st)) => {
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
        }
        _ => {
            let _ = writeln!(
                out,
                "  Daemon:       {} ({} — start `zenfindd-user.service` or `zf --daemon`)",
                badge(false, tty, "LIVE", "OFFLINE"),
                sock.display()
            );
            false
        }
    };

    let shim_dirs = target_shim_dirs(&home, &shim_bin);
    if fix {
        for dir in &shim_dirs {
            for &cmd in SHIM_COMMANDS {
                match wire_shim_link(dir, cmd, &shim_bin) {
                    Ok(true) => repairs += 1,
                    Ok(false) => {}
                    Err(e) => eprintln!("  [warn] failed wiring {}/{cmd}: {e}", dir.display()),
                }
            }
        }
    }

    let _ = writeln!(out, "\n  Command Shims (target: {}):", shim_bin.display());
    let mut all_shims_ok = true;
    for &cmd in SHIM_COMMANDS {
        let resolved = resolve_on_current_path(cmd);
        // Every shim folder counts: another agent's PATH may put any of them first.
        let dir_wired = shim_dirs
            .iter()
            .all(|d| points_to_zf_shim(&d.join(cmd), &shim_bin));
        let ok = dir_wired
            && resolved
                .as_deref()
                .is_some_and(|p| points_to_zf_shim(p, &shim_bin));
        if !ok {
            all_shims_ok = false;
        }
        let disp = resolved
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "not found on PATH".into());
        let _ = writeln!(
            out,
            "    {cmd:<9} {} -> {disp}",
            badge(ok, tty, "SHIMMED", "UNWIRED")
        );
    }

    let primary_bin = shim_bin
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| home.join(".local/bin"));
    let (claude_present, claude_ok, claude_fixed) =
        check_claude_settings_path(&home, &primary_bin, fix);
    if claude_fixed {
        repairs += 1;
    }

    let _ = writeln!(out, "\n  Coding Agents:");
    if claude_present {
        let _ = writeln!(
            out,
            "    Claude Code   {} (~/.claude/settings.json env.PATH + PATH shims)",
            badge(claude_ok && all_shims_ok, tty, "WIRED", "UNWIRED")
        );
    }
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
            SHIM_COMMANDS
                .iter()
                .any(|c| d.join(c).exists() && !points_to_zf_shim(&d.join(c), &shim_bin))
        });
        let ok = all_shims_ok && !shadowed;
        let _ = writeln!(
            out,
            "    {label:<13} {} (PATH resolves find/fd/plocate -> zf-shim)",
            badge(ok, tty, "PATH->ZF", "BYPASSED")
        );
    }

    let (skill_roots, skill_installed, skill_fixed) = ensure_agent_skills(&home, fix);
    repairs += skill_fixed;
    if skill_roots > 0 {
        let skills_ok = skill_installed == skill_roots;
        let _ = writeln!(
            out,
            "    Agent Skills  {} ({skill_installed}/{skill_roots} skill dirs have zenfind/SKILL.md)",
            badge(skills_ok, tty, "INSTALLED", "PARTIAL")
        );
    }

    if fix && repairs > 0 {
        let _ = writeln!(out, "\nApplied {repairs} atomic wiring repair(s).");
    } else if !all_shims_ok || (claude_present && !claude_ok) {
        let _ = writeln!(
            out,
            "\nRun `zf --audit-agents --fix` to wire shims and agent environments automatically."
        );
    }
    let _ = write_line_safe(out.trim_end());

    if daemon_ok && all_shims_ok && (!claude_present || claude_ok) {
        0
    } else {
        1
    }
}

pub fn run_unwire_agents() -> i32 {
    let Some(home) = home_dir() else {
        return 1;
    };
    let shim_bin = resolve_zf_shim_bin().unwrap_or_else(|| home.join(".local/bin/zf-shim"));
    let mut failures: Vec<String> = Vec::new();
    let mut unlink = |p: &Path| {
        if points_to_zf_shim(p, &shim_bin)
            && let Err(e) = fs::remove_file(p)
        {
            failures.push(format!("could not remove {}: {e}", p.display()));
        }
    };
    for dir in target_shim_dirs(&home, &shim_bin) {
        for &cmd in SHIM_COMMANDS {
            unlink(&dir.join(cmd));
        }
    }
    // The manifest also covers folders that are not on this shell's PATH.
    let manifest = backup_manifest_path();
    let text = fs::read_to_string(&manifest).unwrap_or_default();
    let entries: Vec<(&Path, &Path)> = text
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .map(|(dest, stock)| (Path::new(dest), Path::new(stock)))
        .collect();
    for (dest, _) in &entries {
        unlink(dest);
    }
    for (dest, stock) in entries {
        if fs::symlink_metadata(stock).is_err() {
            continue;
        }
        let res = match fs::symlink_metadata(dest) {
            Ok(_) => Err(std::io::Error::other("something else is there now")),
            Err(_) => fs::rename(stock, dest),
        };
        if let Err(e) = res {
            let (s, d) = (stock.display(), dest.display());
            failures.push(format!("could not move {s} back to {d}: {e}"));
        }
    }
    if let Err(e) = restore_claude_settings_path(&home) {
        failures.push(format!("could not restore Claude Code settings: {e}"));
    }
    for agent_root in [".claude", ".grok", ".codex"] {
        let skill_dir = home.join(agent_root).join("skills/zenfind");
        let file = skill_dir.join("SKILL.md");
        match fs::read_to_string(&file) {
            Ok(text) if text == EMBEDDED_SKILL_MD => {
                let _ = fs::remove_file(&file);
                // Fails, as it should, when the user keeps `.bak` or other files there.
                let _ = fs::remove_dir(&skill_dir);
            }
            Ok(_) => {
                let _ = write_line_safe(&format!(
                    "Kept {} (edited since it was installed)",
                    file.display()
                ));
            }
            Err(_) => {}
        }
    }
    if failures.is_empty() {
        let _ = fs::remove_file(&manifest);
        let _ = write_line_safe("Unwired ZenFind shims and restored any backed-up user binaries.");
        return 0;
    }
    for f in &failures {
        eprintln!("zf --unwire-agents: {f}");
    }
    eprintln!("Backups are listed in {}", manifest.display());
    1
}
