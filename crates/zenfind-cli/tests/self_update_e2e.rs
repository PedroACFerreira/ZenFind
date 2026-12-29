//! End-to-end tests for SHA-256-verified self-update (`zf --update`) and 24h auto-update (`zf --auto-update`),
//! including archive symlink-escape rejection and SemVer pre-release ordering.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::process::{Command, Output};

use zenfind_core::TestScratchDir;

fn active_unix_release_triple() -> &'static str {
    if cfg!(target_os = "macos") {
        let arm64 = cfg!(target_arch = "aarch64")
            || Command::new("sysctl")
                .args(["-n", "hw.optional.arm64"])
                .output()
                .ok()
                .is_some_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "1");
        if arm64 {
            "aarch64-apple-darwin"
        } else {
            "x86_64-apple-darwin"
        }
    } else if cfg!(all(target_arch = "aarch64", target_env = "musl")) {
        "aarch64-unknown-linux-musl"
    } else if cfg!(target_arch = "aarch64") {
        "aarch64-unknown-linux-gnu"
    } else if cfg!(target_env = "musl") {
        "x86_64-unknown-linux-musl"
    } else {
        "x86_64-unknown-linux-gnu"
    }
}

fn sha256_of(path: &std::path::Path) -> String {
    let sha_out = if Command::new("sha256sum").arg("--version").output().is_ok() {
        Command::new("sha256sum").arg(path).output().unwrap()
    } else {
        Command::new("shasum")
            .args(["-a", "256"])
            .arg(path)
            .output()
            .unwrap()
    };
    String::from_utf8_lossy(&sha_out.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_string()
}

#[test]
fn self_update_verifies_sha256_rejects_symlink_tar_and_atomically_upgrades() {
    let dir = TestScratchDir::new("zenfind-e2e", "self_update");
    let home = dir.join("home");
    let cfg = home.join(".config");
    let cache = home.join(".cache");
    let bin_dir = home.join(".local/bin");
    let feed = dir.join("feed");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&feed).unwrap();

    let zf_exe = env!("CARGO_BIN_EXE_zf");
    let run_zf = |args: &[&str], tag: &str| -> Output {
        Command::new(zf_exe)
            .args(args)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &cfg)
            .env("XDG_CACHE_HOME", &cache)
            .env("ZENFIND_UPDATE_INSTALL_DIR", &bin_dir)
            .env(
                "ZENFIND_UPDATE_BASE_URL",
                format!("file://{}", feed.display()),
            )
            .env("ZENFIND_UPDATE_LATEST_TAG", tag)
            .output()
            .unwrap()
    };

    // 1. `--auto-update on|status|off` persists cleanly.
    let au_on = run_zf(&["--auto-update", "on"], "v0.0.1");
    assert!(au_on.status.success(), "{au_on:?}");
    let au_st = run_zf(&["--auto-update", "status"], "v0.0.1");
    assert!(String::from_utf8_lossy(&au_st.stdout).contains("enabled"));
    let au_off = run_zf(&["--auto-update", "off"], "v0.0.1");
    assert!(au_off.status.success());
    let au_st2 = run_zf(&["--auto-update", "status"], "v0.0.1");
    assert!(String::from_utf8_lossy(&au_st2.stdout).contains("disabled"));

    // 2. Older/equal tag or pre-release of current version is a fast no-op (never downgrades).
    let up_noop = run_zf(&["--update"], "v0.0.1");
    assert!(up_noop.status.success(), "{up_noop:?}");
    assert!(String::from_utf8_lossy(&up_noop.stdout).contains("already up to date"));
    let pre_tag = format!("v{}-rc.1", env!("CARGO_PKG_VERSION"));
    let up_pre = run_zf(&["--update"], &pre_tag);
    assert!(up_pre.status.success(), "{up_pre:?}");
    assert!(String::from_utf8_lossy(&up_pre.stdout).contains("already up to date"));

    let triple = active_unix_release_triple();
    let stage_name = format!("zenfind-99.0.0-{triple}");
    let archive_name = format!("{stage_name}.tar.gz");
    let archive_path = feed.join(&archive_name);

    // 3. Symlink entry inside tar archive MUST be rejected even with a valid SHA256SUMS!
    let evil_root = dir.join("evil-tar");
    let evil_stage = evil_root.join(&stage_name);
    fs::create_dir_all(&evil_stage).unwrap();
    symlink("/etc/passwd", evil_stage.join("zf")).unwrap();
    fs::write(evil_stage.join("zenfindd"), b"#!/bin/sh\nexit 0\n").unwrap();
    assert!(
        Command::new("tar")
            .args([
                "-czf",
                archive_path.to_str().unwrap(),
                "-C",
                evil_root.to_str().unwrap(),
                &stage_name,
            ])
            .status()
            .unwrap()
            .success()
    );
    let evil_sha = sha256_of(&archive_path);
    fs::write(
        feed.join("SHA256SUMS"),
        format!("{evil_sha}  {archive_name}\n"),
    )
    .unwrap();
    let sym_fail = run_zf(&["--update"], "v99.0.0");
    assert!(
        !sym_fail.status.success(),
        "archive containing symlink must be rejected: {sym_fail:?}"
    );
    assert!(!bin_dir.join("zf").exists());

    // 4. Stage a clean `v99.0.0` release archive for the active Unix target.
    let stage_dir = dir.join(&stage_name);
    fs::create_dir_all(&stage_dir).unwrap();
    fs::write(stage_dir.join("zf"), b"#!/bin/sh\necho zf-99.0.0\n").unwrap();
    fs::set_permissions(stage_dir.join("zf"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(stage_dir.join("zenfindd"), b"#!/bin/sh\necho zenfindd-99\n").unwrap();
    fs::set_permissions(
        stage_dir.join("zenfindd"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    assert!(
        Command::new("tar")
            .args([
                "-czf",
                archive_path.to_str().unwrap(),
                "-C",
                dir.to_str().unwrap(),
                &stage_name,
            ])
            .status()
            .unwrap()
            .success()
    );

    // 5. Tampered SHA256SUMS is rejected BEFORE unpacking!
    fs::write(
        feed.join("SHA256SUMS"),
        format!(
            "0000000000000000000000000000000000000000000000000000000000000000  {archive_name}\n"
        ),
    )
    .unwrap();
    let bad = run_zf(&["--update"], "v99.0.0");
    assert!(!bad.status.success(), "tampered archive must fail");
    assert!(!bin_dir.join("zf").exists());

    // 6. Valid SHA256SUMS succeeds and atomically installs `zf`, `zfd`, `zf-shim`, and `zenfindd`!
    let real_hex = sha256_of(&archive_path);
    fs::write(
        feed.join("SHA256SUMS"),
        format!("{real_hex}  {archive_name}\n"),
    )
    .unwrap();

    let preview = run_zf(&["--update", "--check"], "v99.0.0");
    assert!(preview.status.success(), "{preview:?}");
    assert!(String::from_utf8_lossy(&preview.stdout).contains("Update available"));
    assert!(!bin_dir.join("zf").exists());

    let ok = run_zf(&["--update"], "v99.0.0");
    assert!(ok.status.success(), "{ok:?}");
    assert!(String::from_utf8_lossy(&ok.stdout).contains("99.0.0"));
    assert_eq!(
        fs::read_to_string(bin_dir.join("zf")).unwrap(),
        "#!/bin/sh\necho zf-99.0.0\n"
    );
    assert_eq!(
        fs::read_to_string(bin_dir.join("zenfindd")).unwrap(),
        "#!/bin/sh\necho zenfindd-99\n"
    );
    assert!(bin_dir.join("zfd").exists());
    assert!(bin_dir.join("zf-shim").exists());
}
