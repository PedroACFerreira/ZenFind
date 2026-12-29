//! Lightweight, opt-out 24-hour background GitHub Release auto-update trigger for ZenFind.
//!
//! Only enabled when `~/.config/zenfind/autoupdate` is `"on"` (written by `install.sh` / `install.ps1`
//! unless `--no-auto-update` / `-NoAutoUpdate` is passed, or via `zf --auto-update on`), and never runs
//! inside CI, Cargo tests, or immutable system/package-manager prefixes (`/nix/store`, Homebrew Cellar,
//! `/usr/bin`).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::paths::{find_sibling_binary, user_cache_dir, user_config_dir, write_private_file};

pub const AUTOUPDATE_INTERVAL: Duration = Duration::from_secs(24 * 3600);

pub fn autoupdate_config_file() -> PathBuf {
    user_config_dir().join("autoupdate")
}

pub fn autoupdate_stamp_file() -> PathBuf {
    user_cache_dir().join("autoupdate.stamp")
}

fn parse_bool_mode(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" | "enable" | "enabled" => Some(true),
        "0" | "false" | "off" | "no" | "disable" | "disabled" => Some(false),
        _ => None,
    }
}

/// True if immutable package-manager or OS-managed directory owns `exe`.
pub fn is_package_managed_binary(exe: &Path) -> bool {
    let resolved = fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    let s = resolved.to_string_lossy();
    s.starts_with("/nix/store/")
        || s.contains("/Cellar/")
        || s.starts_with("/opt/homebrew/")
        || s.starts_with("/usr/bin/")
        || s.starts_with("/bin/")
        || s.starts_with("/sbin/")
        || s.starts_with("/usr/sbin/")
}

pub fn is_autoupdate_enabled() -> bool {
    if let Ok(env_val) = env::var("ZENFIND_AUTO_UPDATE")
        && let Some(flag) = parse_bool_mode(&env_val)
    {
        return flag;
    }
    fs::read_to_string(autoupdate_config_file())
        .ok()
        .and_then(|s| parse_bool_mode(&s))
        .unwrap_or(false)
}

pub fn set_autoupdate_mode(mode: &str) -> Result<String, String> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "on" | "enable" | "enabled" | "1" | "true" => {
            write_private_file(&autoupdate_config_file(), b"on\n").map_err(|e| {
                format!(
                    "failed to write {}: {e}",
                    autoupdate_config_file().display()
                )
            })?;
            Ok(format!(
                "ZenFind automatic GitHub Release updates: enabled (checked at most once every 24h; config: {})",
                autoupdate_config_file().display()
            ))
        }
        "off" | "disable" | "disabled" | "0" | "false" => {
            write_private_file(&autoupdate_config_file(), b"off\n").map_err(|e| {
                format!(
                    "failed to write {}: {e}",
                    autoupdate_config_file().display()
                )
            })?;
            Ok(format!(
                "ZenFind automatic GitHub Release updates: disabled (run `zf --update` anytime to update manually; config: {})",
                autoupdate_config_file().display()
            ))
        }
        "status" => {
            let env_override = env::var("ZENFIND_AUTO_UPDATE")
                .ok()
                .filter(|s| !s.trim().is_empty());
            let state = if is_autoupdate_enabled() {
                "enabled (24h background check)"
            } else {
                "disabled"
            };
            match env_override {
                Some(v) => Ok(format!(
                    "ZenFind automatic updates: {state} (ZENFIND_AUTO_UPDATE={v})"
                )),
                None => Ok(format!(
                    "ZenFind automatic updates: {state} (config: {})",
                    autoupdate_config_file().display()
                )),
            }
        }
        other => Err(format!(
            "invalid --auto-update mode '{other}' (expected on, off, or status)"
        )),
    }
}

/// Fast (~2 µs when fresh or disabled) check that spawns a detached `zf --update --quiet-auto`
/// at most once every 24 hours when automatic updates are enabled.
pub fn maybe_spawn_background_autoupdate() {
    if cfg!(test)
        || env::var_os("CI").is_some_and(|v| v == "true" || v == "1")
        || env::var_os("RUST_TEST_THREADS").is_some()
        || env::var_os("NEXTEST").is_some()
        || !is_autoupdate_enabled()
    {
        return;
    }

    let stamp = autoupdate_stamp_file();
    if let Ok(meta) = fs::metadata(&stamp)
        && let Ok(modified) = meta.modified()
        && modified
            .elapsed()
            .is_ok_and(|age| age < AUTOUPDATE_INTERVAL)
    {
        return;
    }

    let zf_name = format!("zf{}", env::consts::EXE_SUFFIX);
    let Some(zf_bin) = find_sibling_binary(&zf_name) else {
        return;
    };
    if is_package_managed_binary(&zf_bin) {
        return;
    }

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if write_private_file(&stamp, format!("{now_secs}\n").as_bytes()).is_err() {
        return;
    }

    let mut cmd = Command::new(zf_bin);
    cmd.args(["--update", "--quiet-auto"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0200);
    let _ = cmd.spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_autoupdate_modes_and_package_paths() {
        assert_eq!(parse_bool_mode("on"), Some(true));
        assert_eq!(parse_bool_mode("OFF"), Some(false));
        assert_eq!(parse_bool_mode("maybe"), None);
        assert!(is_package_managed_binary(Path::new(
            "/nix/store/abc123-zenfind-0.9.0/bin/zf"
        )));
        assert!(is_package_managed_binary(Path::new(
            "/opt/homebrew/Cellar/zenfind/0.9.0/bin/zf"
        )));
        assert!(!is_package_managed_binary(Path::new(
            "/home/alice/.local/bin/zf"
        )));
    }
}
