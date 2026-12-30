//! Lightweight, opt-out 24-hour background GitHub Release auto-update trigger for ZenFind.
//!
//! Only enabled when `~/.config/zenfind/autoupdate` is `"on"` (written by `install.sh` / `install.ps1`
//! unless `--no-auto-update` / `-NoAutoUpdate` is passed, or via `zf --auto-update on`), and never runs
//! inside CI, Cargo tests, or immutable system/package-manager prefixes (`/nix/store`, Homebrew Cellar,
//! `/usr/bin`, Scoop, Chocolatey, Winget, Cargo).

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::paths::{
    ensure_private_dir, find_sibling_binary, user_cache_dir, user_config_dir, write_private_file,
};

pub const AUTOUPDATE_INTERVAL: Duration = Duration::from_secs(24 * 3600);
const AUTOUPDATE_LOCK_STALE: Duration = Duration::from_secs(600);

pub fn autoupdate_config_file() -> PathBuf {
    user_config_dir().join("autoupdate")
}

pub fn autoupdate_stamp_file() -> PathBuf {
    user_cache_dir().join("autoupdate.stamp")
}

pub fn autoupdate_lock_file() -> PathBuf {
    user_cache_dir().join("autoupdate.lock")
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
    let norm = resolved.to_string_lossy().replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    lower.starts_with("/nix/store/")
        || lower.contains("/cellar/")
        || lower.starts_with("/opt/homebrew/")
        || lower.starts_with("/usr/bin/")
        || lower.starts_with("/bin/")
        || lower.starts_with("/sbin/")
        || lower.starts_with("/usr/sbin/")
        || lower.contains("/.cargo/bin/")
        || lower.contains("/cargo/bin/")
        || lower.contains("/scoop/apps/")
        || lower.contains("/scoop/shims/")
        || lower.contains("/chocolatey/")
        || lower.contains("/microsoft/winget/")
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

fn is_autoupdate_stamp_fresh(stamp: &Path) -> bool {
    fs::metadata(stamp)
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|modified| modified.elapsed().ok())
        .is_some_and(|age| age < AUTOUPDATE_INTERVAL)
}

fn claim_autoupdate_slot(stamp: &Path, lock: &Path) -> bool {
    if is_autoupdate_stamp_fresh(stamp) {
        return false;
    }
    if let Some(parent) = lock.parent() {
        let _ = ensure_private_dir(parent);
    }
    if let Ok(lmeta) = fs::metadata(lock)
        && lmeta
            .modified()
            .ok()
            .and_then(|m| m.elapsed().ok())
            .is_some_and(|age| age >= AUTOUPDATE_LOCK_STALE)
    {
        let _ = fs::remove_file(lock);
    }
    let mut lock_opts = OpenOptions::new();
    lock_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        lock_opts.mode(0o600);
    }
    let mut lf = match lock_opts.open(lock) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let _ = writeln!(lf, "{}", std::process::id());
    drop(lf);

    if is_autoupdate_stamp_fresh(stamp) {
        let _ = fs::remove_file(lock);
        return false;
    }

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let ok = write_private_file(stamp, format!("{now_secs}\n").as_bytes()).is_ok();
    let _ = fs::remove_file(lock);
    ok
}

#[cfg(target_os = "linux")]
pub fn binary_has_linux_capabilities(path: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe {
        libc::getxattr(
            c_path.as_ptr(),
            c"security.capability".as_ptr(),
            std::ptr::null_mut(),
            0,
        ) > 0
    }
}

#[cfg(not(target_os = "linux"))]
pub fn binary_has_linux_capabilities(_path: &Path) -> bool {
    false
}

fn spawn_autoupdate_inner(reap_in_background: bool) {
    if cfg!(test)
        || env::var_os("CI").is_some_and(|v| v == "true" || v == "1")
        || env::var_os("RUST_TEST_THREADS").is_some()
        || env::var_os("NEXTEST").is_some()
        || env::var_os("CARGO_MANIFEST_DIR").is_some()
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
    #[cfg(unix)]
    if zf_bin
        .parent()
        .is_none_or(|dir| !crate::paths::is_access_ok(dir, libc::W_OK))
    {
        return;
    }
    if zf_bin
        .parent()
        .map(|dir| dir.join(format!("zenfindd{}", env::consts::EXE_SUFFIX)))
        .is_some_and(|d| binary_has_linux_capabilities(&d))
    {
        return;
    }
    let bin_s = zf_bin.to_string_lossy();
    if bin_s.contains("/target/debug/")
        || bin_s.contains("/target/release/")
        || bin_s.contains("\\target\\debug\\")
        || bin_s.contains("\\target\\release\\")
    {
        return;
    }

    if !claim_autoupdate_slot(&stamp, &autoupdate_lock_file()) {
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
    if let Ok(mut child) = cmd.spawn()
        && reap_in_background
    {
        let _ = std::thread::Builder::new()
            .name("zf-upd-reap".into())
            .spawn(move || {
                let _ = child.wait();
            });
    }
}

/// Fast (~2 µs when fresh or disabled) check for short-lived CLI binaries (`zf`).
pub fn maybe_spawn_background_autoupdate() {
    spawn_autoupdate_inner(false);
}

/// Background auto-update check for long-running daemons (`zenfindd`), reaping the child
/// exit status on a background thread so `zenfindd` never accumulates `<defunct>` zombies.
pub fn maybe_spawn_background_autoupdate_reaped() {
    spawn_autoupdate_inner(true);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_autoupdate_modes_package_paths_and_atomic_claim() {
        assert_eq!(parse_bool_mode("on"), Some(true));
        assert_eq!(parse_bool_mode("OFF"), Some(false));
        assert_eq!(parse_bool_mode("maybe"), None);
        assert!(is_package_managed_binary(Path::new(
            "/nix/store/abc123-zenfind-0.9.0/bin/zf"
        )));
        assert!(is_package_managed_binary(Path::new(
            "/opt/homebrew/Cellar/zenfind/0.9.0/bin/zf"
        )));
        assert!(is_package_managed_binary(Path::new(
            r"C:\Users\alice\scoop\apps\zenfind\current\zf.exe"
        )));
        assert!(is_package_managed_binary(Path::new(
            r"C:\ProgramData\chocolatey\bin\zf.exe"
        )));
        assert!(is_package_managed_binary(Path::new(
            "/home/alice/.cargo/bin/zf"
        )));
        assert!(!is_package_managed_binary(Path::new(
            "/home/alice/.local/bin/zf"
        )));

        let dir = crate::TestScratchDir::new("zf-autoupdate", "claim");
        let stamp = dir.join("autoupdate.stamp");
        let lock = dir.join("autoupdate.lock");
        assert!(claim_autoupdate_slot(&stamp, &lock));
        assert!(!claim_autoupdate_slot(&stamp, &lock));
    }
}
