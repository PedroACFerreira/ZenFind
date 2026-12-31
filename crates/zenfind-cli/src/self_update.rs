//! Built-in SHA-256-verified GitHub Release self-updater (`zf --update`).
//!
//! Queries the latest release tag via GitHub's zero-rate-limit `/releases/latest` redirect (with
//! REST API fallback), downloads `SHA256SUMS` and the matching platform archive into a private
//! `0700` user-cache directory (never `/tmp`), verifies the full 256-bit SHA-256 digest in pure
//! safe Rust before unpacking, blocks path-traversal and symlink/hardlink archive escapes,
//! atomically swaps binaries, restarts `zenfindd` if active, and re-heals coding-agent shims if
//! previously wired.

use std::cmp::Ordering;
use std::env;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zenfind_cli::common::{query_daemon_status, write_line_safe};
use zenfind_core::autoupdate::{autoupdate_stamp_file, is_package_managed_binary};
use zenfind_core::paths::{
    ensure_private_dir, preferred_socket_path, user_cache_dir, user_config_dir, write_private_file,
};

#[derive(Default, Clone, Copy)]
pub struct UpdateOpts {
    pub check_only: bool,
    pub force: bool,
    pub quiet_auto: bool,
}

struct ScratchGuard(PathBuf);

impl Drop for ScratchGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, &chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_be_bytes(chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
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
    for (st, add) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *st = st.wrapping_add(add);
    }
}

pub fn sha256_file_hex(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut carry = [0u8; 64];
    let mut carry_len = 0usize;
    let mut total_len = 0u64;
    let mut io_buf = vec![0u8; 64 * 1024];

    loop {
        let n = f.read(&mut io_buf)?;
        if n == 0 {
            break;
        }
        let mut slice = &io_buf[..n];
        total_len = total_len.wrapping_add(n as u64);
        if carry_len > 0 {
            let need = 64 - carry_len;
            if slice.len() < need {
                carry[carry_len..carry_len + slice.len()].copy_from_slice(slice);
                carry_len += slice.len();
                continue;
            }
            carry[carry_len..64].copy_from_slice(&slice[..need]);
            sha256_compress(&mut state, &carry);
            carry_len = 0;
            slice = &slice[need..];
        }
        let (blocks, rem) = slice.as_chunks::<64>();
        for blk in blocks {
            sha256_compress(&mut state, blk);
        }
        if !rem.is_empty() {
            carry[..rem.len()].copy_from_slice(rem);
            carry_len = rem.len();
        }
    }

    let bit_len = total_len.wrapping_mul(8);
    carry[carry_len] = 0x80;
    carry_len += 1;
    if carry_len > 56 {
        carry[carry_len..64].fill(0);
        sha256_compress(&mut state, &carry);
        carry_len = 0;
    }
    carry[carry_len..56].fill(0);
    carry[56..64].copy_from_slice(&bit_len.to_be_bytes());
    sha256_compress(&mut state, &carry);

    let mut hex = String::with_capacity(64);
    for word in state {
        for b in word.to_be_bytes() {
            let _ = write!(hex, "{b:02x}");
        }
    }
    Ok(hex)
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct SemverKey {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Vec<String>,
}

impl Ord for SemverKey {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => {
                    for (a, b) in self.pre.iter().zip(&other.pre) {
                        let ord = match (a.parse::<u64>(), b.parse::<u64>()) {
                            (Ok(na), Ok(nb)) => na.cmp(&nb),
                            (Ok(_), Err(_)) => Ordering::Less,
                            (Err(_), Ok(_)) => Ordering::Greater,
                            (Err(_), Err(_)) => a.cmp(b),
                        };
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                    self.pre.len().cmp(&other.pre.len())
                }
            })
    }
}

impl PartialOrd for SemverKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub fn parse_semver(raw: &str) -> Option<SemverKey> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    let clean = trimmed.strip_prefix('v').unwrap_or(trimmed);
    let without_build = clean.split('+').next().unwrap_or(clean);
    if clean.contains('+') {
        let (_, build) = clean.split_once('+')?;
        if build.is_empty()
            || !build
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return None;
        }
    }
    let (core, pre_opt) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let mut pre = Vec::new();
    if let Some(p) = pre_opt {
        if p.is_empty() {
            return None;
        }
        for seg in p.split('.') {
            if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return None;
            }
            pre.push(seg.to_string());
        }
    }
    Some(SemverKey {
        major,
        minor,
        patch,
        pre,
    })
}

pub fn is_valid_release_tag(raw: &str) -> bool {
    let t = raw.trim();
    !t.is_empty()
        && t.len() <= 64
        && !t.contains(['/', '\\', '?', '#'])
        && !t.contains("..")
        && t.bytes().all(|b| b.is_ascii_graphic())
        && parse_semver(t).is_some()
}

pub fn lookup_expected_sha256(sums_text: &str, archive_name: &str) -> Option<String> {
    for line in sums_text.lines() {
        let trimmed = line.trim_end_matches('\r').trim();
        if trimmed.len() < 66 {
            continue;
        }
        let (hash, rest) = trimmed.split_at(64);
        if !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let file = rest.trim_start_matches([' ', '*']);
        if file == archive_name {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

pub fn is_safe_archive_entry(entry: &str) -> bool {
    let e = entry.trim_end_matches(['\r', '\n']);
    if e.is_empty()
        || e.starts_with('/')
        || e.starts_with('\\')
        || e.starts_with(' ')
        || e.contains(':')
        || e.bytes().any(|b| b < 0x20)
    {
        return false;
    }
    !e.split(['/', '\\']).any(|seg| seg.trim() == "..")
}

/// Validates one verbose `tar -tvzf` listing line: allows regular files (`-`), directories (`d`),
/// and safe intra-archive hardlinks (`h`), while rejecting symlinks (`l`), block/char devices
/// (`b`/`c`), FIFOs (`p`), sockets (`s`), and unsafe paths.
pub fn is_safe_tar_verbose_line(line: &str) -> bool {
    let clean = line.trim_end_matches(['\r', '\n']);
    if clean.is_empty() {
        return true;
    }
    let Some(mode_first) = clean.bytes().next() else {
        return false;
    };
    if !matches!(mode_first, b'-' | b'd' | b'h') {
        return false;
    }
    // Extract member path from standard GNU/BSD `tar -tv` output: 5 whitespace-separated metadata
    // columns (`mode`, `owner/group`, `size`, `date`, `time`) or BSD 8 columns (`mode`, `links`,
    // `owner`, `group`, `size`, `month`, `day`, `time/year`) followed by the raw entry path.
    let cols = if clean.split_whitespace().nth(5).is_some_and(|tok| {
        matches!(
            tok,
            "Jan"
                | "Feb"
                | "Mar"
                | "Apr"
                | "May"
                | "Jun"
                | "Jul"
                | "Aug"
                | "Sep"
                | "Oct"
                | "Nov"
                | "Dec"
        )
    }) {
        8
    } else {
        5
    };
    let mut rest = clean;
    for _ in 0..cols {
        rest = rest.trim_start_matches([' ', '\t']);
        let Some(idx) = rest.find([' ', '\t']) else {
            return false;
        };
        rest = &rest[idx..];
    }
    let path = rest
        .strip_prefix(' ')
        .unwrap_or(rest.trim_start_matches('\t'));
    if mode_first == b'h' {
        let Some((member, target)) = path.split_once(" link to ") else {
            return false;
        };
        return is_safe_archive_entry(member) && is_safe_archive_entry(target);
    }
    is_safe_archive_entry(path)
}

fn repo_web_url() -> String {
    env!("CARGO_PKG_REPOSITORY")
        .trim()
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .to_string()
}

fn current_release_target() -> io::Result<(&'static str, &'static str)> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "musl"))]
    {
        return Ok(("x86_64-unknown-linux-musl", "tar.gz"));
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64", not(target_env = "musl")))]
    {
        return Ok(("x86_64-unknown-linux-gnu", "tar.gz"));
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64", target_env = "musl"))]
    {
        return Ok(("aarch64-unknown-linux-musl", "tar.gz"));
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64", not(target_env = "musl")))]
    {
        return Ok(("aarch64-unknown-linux-gnu", "tar.gz"));
    }
    #[cfg(target_os = "macos")]
    {
        let arm64 = cfg!(target_arch = "aarch64")
            || Command::new("sysctl")
                .args(["-n", "hw.optional.arm64"])
                .output()
                .ok()
                .is_some_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "1");
        return Ok(if arm64 {
            ("aarch64-apple-darwin", "tar.gz")
        } else {
            ("x86_64-apple-darwin", "tar.gz")
        });
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        return Ok(("x86_64-pc-windows-msvc", "zip"));
    }
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    {
        return Ok(("aarch64-pc-windows-msvc", "zip"));
    }
    #[allow(unreachable_code)]
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "prebuilt GitHub Release updates are not available for this OS/architecture",
    ))
}

fn normalize_tag_v(tag: &str) -> String {
    let t = tag.trim();
    if t.starts_with('v') {
        t.to_string()
    } else {
        format!("v{t}")
    }
}

fn extract_tag_from_effective_url(eff: &str) -> Option<String> {
    let before_q = eff.trim().split(['?', '#']).next().unwrap_or("");
    let (_, raw_tag) = before_q.rsplit_once("/releases/tag/")?;
    let clean = raw_tag.trim_matches('/');
    is_valid_release_tag(clean).then(|| normalize_tag_v(clean))
}

fn fetch_latest_tag(repo_url: &str) -> io::Result<String> {
    if let Ok(override_tag) = env::var("ZENFIND_UPDATE_LATEST_TAG")
        && env::var("ZENFIND_UPDATE_BASE_URL")
            .ok()
            .is_some_and(|u| u.starts_with("file://"))
    {
        let tag = override_tag.trim().to_string();
        if !is_valid_release_tag(&tag) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid release tag '{tag}'"),
            ));
        }
        return Ok(normalize_tag_v(&tag));
    }

    let curl_bin = if cfg!(windows) { "curl.exe" } else { "curl" };
    let null_sink = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let latest_url = format!("{repo_url}/releases/latest");
    if let Ok(out) = Command::new(curl_bin)
        .args([
            "-fsSLI",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--max-time",
            "15",
            "-o",
            null_sink,
            "-w",
            "%{url_effective}",
            &latest_url,
        ])
        .output()
        && out.status.success()
        && let Some(tag) = extract_tag_from_effective_url(&String::from_utf8_lossy(&out.stdout))
    {
        return Ok(tag);
    }

    if let Some(slug) = repo_url.strip_prefix("https://github.com/") {
        let api_url = format!("https://api.github.com/repos/{slug}/releases/latest");
        if let Ok(out) = Command::new(curl_bin)
            .args([
                "-fsSL",
                "--proto",
                "=https",
                "--tlsv1.2",
                "--max-time",
                "15",
                &api_url,
            ])
            .output()
            && out.status.success()
            && let Some(tag) = extract_json_tag_name(&String::from_utf8_lossy(&out.stdout))
            && is_valid_release_tag(&tag)
        {
            return Ok(normalize_tag_v(&tag));
        }
        #[cfg(windows)]
        if let Ok(out) = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; (Invoke-RestMethod -UseBasicParsing -Uri $env:ZF_UPD_URL).tag_name",
            ])
            .env("ZF_UPD_URL", &api_url)
            .output()
            && out.status.success()
        {
            let tag = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if is_valid_release_tag(&tag) {
                return Ok(normalize_tag_v(&tag));
            }
        }
    }

    Err(io::Error::other(
        "could not determine latest GitHub Release tag (check network connectivity)",
    ))
}

fn extract_json_tag_name(json: &str) -> Option<String> {
    let parsed: serde_json::Value = serde_json::from_str(json).ok()?;
    parsed.get("tag_name")?.as_str().map(str::to_string)
}

fn download_file(url: &str, dest: &Path) -> io::Result<()> {
    if let Some(local_path) = url.strip_prefix("file://") {
        fs::copy(Path::new(local_path), dest)?;
        return Ok(());
    }
    if !url.starts_with("https://") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing non-HTTPS update URL",
        ));
    }
    let curl_bin = if cfg!(windows) { "curl.exe" } else { "curl" };
    let dest_str = dest.to_string_lossy();
    if let Ok(status) = Command::new(curl_bin)
        .args([
            "-fsSL",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--max-time",
            "120",
            url,
            "-o",
            &dest_str,
        ])
        .status()
        && status.success()
    {
        return Ok(());
    }
    #[cfg(windows)]
    {
        if let Ok(status) = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$ProgressPreference = 'SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -UseBasicParsing -Uri $env:ZF_UPD_URL -OutFile $env:ZF_UPD_OUT",
            ])
            .env("ZF_UPD_URL", url)
            .env("ZF_UPD_OUT", dest)
            .status()
            && status.success()
        {
            return Ok(());
        }
    }
    Err(io::Error::other(format!("failed to download {url}")))
}

fn verify_and_extract_archive(
    archive_path: &Path,
    stage_dir: &Path,
    is_zip: bool,
) -> io::Result<()> {
    if is_zip {
        #[cfg(windows)]
        {
            let ps_extract = "\
$ErrorActionPreference = 'Stop'; \
Add-Type -AssemblyName System.IO.Compression.FileSystem; \
$destFull = [IO.Path]::GetFullPath($env:ZF_UPD_DEST); \
$prefix = $destFull.TrimEnd('\\') + '\\'; \
$z = [IO.Compression.ZipFile]::OpenRead($env:ZF_UPD_ZIP); \
try { \
  foreach ($e in $z.Entries) { \
    if ([string]::IsNullOrWhiteSpace($e.FullName)) { continue } \
    $target = [IO.Path]::GetFullPath((Join-Path $destFull $e.FullName)); \
    if (-not $target.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { \
      throw \"Unsafe zip entry: $($e.FullName)\" \
    } \
  } \
} finally { $z.Dispose() } \
[IO.Compression.ZipFile]::ExtractToDirectory($env:ZF_UPD_ZIP, $destFull)";
            let out = Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", ps_extract])
                .env("ZF_UPD_ZIP", archive_path)
                .env("ZF_UPD_DEST", stage_dir)
                .output()?;
            if !out.status.success() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "refusing or failing zip extraction: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    ),
                ));
            }
            return Ok(());
        }
        #[cfg(not(windows))]
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zip archives are only used on Windows targets",
            ));
        }
    }

    let arch_s = archive_path.to_string_lossy();
    let stage_s = stage_dir.to_string_lossy();

    let listed = Command::new("tar")
        .env("LC_ALL", "C")
        .args(["-tvzf", &arch_s])
        .output()?;
    if !listed.status.success() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "failed to inspect downloaded release archive",
        ));
    }
    let listing = String::from_utf8_lossy(&listed.stdout);
    if listing.lines().next().is_none() || !listing.lines().all(is_safe_tar_verbose_line) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "refusing release archive containing symlink, hardlink, device, or path-traversal entries",
        ));
    }
    let plain_list = Command::new("tar")
        .env("LC_ALL", "C")
        .args(["-tzf", &arch_s])
        .output()?;
    if !plain_list.status.success() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "failed to list downloaded release archive",
        ));
    }
    let plain_names = String::from_utf8_lossy(&plain_list.stdout);
    if plain_names.lines().next().is_none() || !plain_names.lines().all(is_safe_archive_entry) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "refusing release archive containing unsafe path entries",
        ));
    }

    let extracted = Command::new("tar")
        .env("LC_ALL", "C")
        .args(["-xzf", &arch_s, "-C", &stage_s])
        .status()?;
    if !extracted.success() {
        return Err(io::Error::other(
            "failed to unpack verified release archive",
        ));
    }
    Ok(())
}

fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
}

fn sweep_retired_binaries(dir: &Path) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let name = ent.file_name();
        let s = name.to_string_lossy();
        if (s.starts_with("zf") || s.starts_with("zenfind")) && s.contains(".old.") {
            let _ = fs::remove_file(ent.path());
            continue;
        }
        if let Some(rest) = s.strip_prefix('.')
            && (rest.starts_with("zf") || rest.starts_with("zenfind"))
            && let Some((_, pid_s)) = rest.rsplit_once(".new.")
            && let Ok(pid) = pid_s.parse::<u32>()
            && pid != std::process::id()
        {
            #[cfg(unix)]
            let dead = (pid as i32) > 0
                && unsafe { libc::kill(pid as i32, 0) } != 0
                && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
            #[cfg(not(unix))]
            let dead = true;
            if dead {
                let _ = fs::remove_file(ent.path());
            }
        }
    }
}

fn replace_binary_atomic(src: &Path, dest: &Path) -> io::Result<()> {
    let parent = dest
        .parent()
        .ok_or_else(|| io::Error::other("invalid destination path"))?;
    fs::create_dir_all(parent)?;
    let name = dest.file_name().and_then(|s| s.to_str()).unwrap_or("zf");

    #[cfg(windows)]
    {
        sweep_retired_binaries(parent);
        let tmp = parent.join(format!(".{name}.new.{}", std::process::id()));
        fs::copy(src, &tmp)?;
        let mut retired_opt = None;
        if dest.exists() && fs::remove_file(dest).is_err() {
            let retired = parent.join(format!("{name}.old.{}", std::process::id()));
            let _ = fs::remove_file(&retired);
            fs::rename(dest, &retired)?;
            retired_opt = Some(retired);
        }
        if let Err(e) = fs::rename(&tmp, dest) {
            if let Some(ref retired) = retired_opt {
                let _ = fs::rename(retired, dest);
            }
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        return Ok(());
    }

    #[cfg(not(windows))]
    {
        let tmp = parent.join(format!(".{name}.new.{}", std::process::id()));
        fs::copy(src, &tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
        }
        let res = fs::rename(&tmp, dest);
        if res.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        res
    }
}

fn refresh_zf_link(zf_dest: &Path, link_dest: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        if link_dest.exists() && fs::remove_file(link_dest).is_err() {
            let name = link_dest
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("zfd.exe");
            let retired = zf_dest
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(format!("{name}.old.{}", std::process::id()));
            let _ = fs::remove_file(&retired);
            let _ = fs::rename(link_dest, &retired);
        }
        if fs::hard_link(zf_dest, link_dest).is_err() {
            fs::copy(zf_dest, link_dest)?;
        }
        return Ok(());
    }
    #[cfg(not(windows))]
    {
        let parent = zf_dest.parent().unwrap_or_else(|| Path::new("."));
        let name = link_dest
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("zfd");
        let tmp = parent.join(format!(".{name}.new.{}", std::process::id()));
        let _ = fs::remove_file(&tmp);
        if fs::hard_link(zf_dest, &tmp).is_err() {
            #[cfg(unix)]
            std::os::unix::fs::symlink("zf", &tmp)?;
        }
        let res = fs::rename(&tmp, link_dest);
        if res.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        res
    }
}

fn resolve_target_install_dir(force: bool) -> io::Result<PathBuf> {
    if let Ok(override_dir) = env::var("ZENFIND_UPDATE_INSTALL_DIR")
        && !override_dir.is_empty()
    {
        return Ok(PathBuf::from(override_dir));
    }
    let exe = env::current_exe()?;
    if !force && is_package_managed_binary(&exe) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "ZenFind at {} is managed by a system or package manager (update via your package manager, or pass --force)",
                exe.display()
            ),
        ));
    }
    exe.parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| io::Error::other("could not determine ZenFind install directory"))
}

fn wait_for_live_daemon() {
    let sock = preferred_socket_path();
    for _ in 0..30 {
        if query_daemon_status(&sock, Duration::from_millis(200)).is_some() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn restart_daemon_if_needed(zf_bin: &Path, was_live_before: bool) {
    #[cfg(target_os = "linux")]
    if Command::new("systemctl")
        .args(["--user", "is-active", "--quiet", "zenfindd-user.service"])
        .status()
        .is_ok_and(|s| s.success())
    {
        let _ = Command::new("systemctl")
            .args(["--user", "restart", "zenfindd-user.service"])
            .status();
        wait_for_live_daemon();
        return;
    }

    #[cfg(target_os = "macos")]
    {
        let uid = unsafe { libc::geteuid() };
        for domain in ["gui", "user"] {
            let svc = format!("{domain}/{uid}/io.zenfind.zenfindd");
            if Command::new("launchctl")
                .args(["print", &svc])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
            {
                let _ = Command::new("launchctl")
                    .args(["kickstart", "-k", &svc])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                wait_for_live_daemon();
                return;
            }
        }
    }

    if was_live_before {
        let _ = Command::new(zf_bin)
            .arg("--stop-daemon")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = Command::new(zf_bin)
            .arg("--daemon")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        wait_for_live_daemon();
    }
}

fn touch_autoupdate_stamp() {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let _ = write_private_file(&autoupdate_stamp_file(), format!("{now_secs}\n").as_bytes());
}

fn reheal_wired_agents_if_present(zf_bin: &Path, quiet: bool) {
    if !user_config_dir().join("backup_manifest.tsv").is_file() {
        return;
    }
    let mut cmd = Command::new(zf_bin);
    cmd.args(["--audit-agents", "--fix"]);
    if quiet {
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
    }
    let _ = cmd.status();
}

pub fn run_self_update(opts: UpdateOpts) -> io::Result<()> {
    if opts.quiet_auto {
        zenfind_core::lower_background_thread_priority();
    }
    let cur_str = env!("CARGO_PKG_VERSION");
    let cur_ver = parse_semver(cur_str)
        .ok_or_else(|| io::Error::other(format!("invalid current version '{cur_str}'")))?;
    let install_dir = resolve_target_install_dir(opts.force)?;
    sweep_retired_binaries(&install_dir);
    let repo_url = repo_web_url();

    touch_autoupdate_stamp();
    let latest_tag = fetch_latest_tag(&repo_url)?;
    let latest_ver = parse_semver(&latest_tag).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("refusing non-standard release tag '{latest_tag}'"),
        )
    })?;
    let latest_num = latest_tag.strip_prefix('v').unwrap_or(&latest_tag);

    if !opts.force && latest_ver <= cur_ver {
        if opts.quiet_auto {
            let zf_bin = install_dir.join(format!("zf{}", env::consts::EXE_SUFFIX));
            if zf_bin.is_file() {
                reheal_wired_agents_if_present(&zf_bin, true);
            }
            return Ok(());
        }
        return write_line_safe(&format!(
            "ZenFind {cur_str} is already up to date (latest GitHub Release: {latest_tag})."
        ));
    }

    if opts.check_only {
        return write_line_safe(&format!(
            "Update available: ZenFind {cur_str} -> {latest_num} (run `zf --update` to install)."
        ));
    }

    let (target_triple, ext) = current_release_target()?;
    let stage_name = format!("zenfind-{latest_num}-{target_triple}");
    let archive_name = format!("{stage_name}.{ext}");
    let base_url = env::var("ZENFIND_UPDATE_BASE_URL")
        .ok()
        .filter(|u| u.starts_with("file://"))
        .map(|u| u.trim_end_matches('/').to_string())
        .unwrap_or_else(|| format!("{repo_url}/releases/download/{latest_tag}"));

    let cache_root = user_cache_dir();
    ensure_private_dir(&cache_root)?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let scratch = ScratchGuard(cache_root.join(format!("update-{}-{nonce}", std::process::id())));
    ensure_private_dir(&scratch.0)?;

    let sums_path = scratch.0.join("SHA256SUMS");
    let archive_path = scratch.0.join(&archive_name);
    download_file(&format!("{base_url}/SHA256SUMS"), &sums_path)?;
    let sums_text = fs::read_to_string(&sums_path)?;
    let expected_sha = lookup_expected_sha256(&sums_text, &archive_name).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("SHA256SUMS for {latest_tag} has no entry for {archive_name}"),
        )
    })?;

    if !opts.quiet_auto {
        let _ = write_line_safe(&format!(
            "Downloading ZenFind {latest_num} ({target_triple}) and verifying SHA-256..."
        ));
    }
    download_file(&format!("{base_url}/{archive_name}"), &archive_path)?;
    let actual_sha = sha256_file_hex(&archive_path)?;
    if actual_sha != expected_sha {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "SHA-256 mismatch for {archive_name}: expected {expected_sha}, got {actual_sha}"
            ),
        ));
    }

    verify_and_extract_archive(&archive_path, &scratch.0, ext == "zip")?;
    let unpacked_dir = scratch.0.join(&stage_name);
    let exe_sfx = env::consts::EXE_SUFFIX;
    let src_zf = unpacked_dir.join(format!("zf{exe_sfx}"));
    let src_daemon = unpacked_dir.join(format!("zenfindd{exe_sfx}"));
    if !is_regular_non_symlink(&src_zf) || !is_regular_non_symlink(&src_daemon) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("verified archive {archive_name} is missing regular binary zf or zenfindd"),
        ));
    }

    let isolated_test_install =
        env::var_os("ZENFIND_UPDATE_INSTALL_DIR").is_some_and(|v| !v.is_empty());
    let sock = preferred_socket_path();
    let was_daemon_live =
        !isolated_test_install && query_daemon_status(&sock, Duration::from_millis(400)).is_some();
    #[cfg(windows)]
    if was_daemon_live {
        let old_zf = install_dir.join("zf.exe");
        if old_zf.is_file() {
            let _ = Command::new(&old_zf)
                .arg("--stop-daemon")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    let dst_zf = install_dir.join(format!("zf{exe_sfx}"));
    let dst_daemon = install_dir.join(format!("zenfindd{exe_sfx}"));
    let had_daemon_caps = zenfind_core::autoupdate::binary_has_linux_capabilities(&dst_daemon);
    replace_binary_atomic(&src_zf, &dst_zf)?;
    replace_binary_atomic(&src_daemon, &dst_daemon)?;
    refresh_zf_link(&dst_zf, &install_dir.join(format!("zfd{exe_sfx}")))?;
    refresh_zf_link(&dst_zf, &install_dir.join(format!("zf-shim{exe_sfx}")))?;

    let src_ui = unpacked_dir.join(format!("zenfind-ui{exe_sfx}"));
    let dst_ui = install_dir.join(format!("zenfind-ui{exe_sfx}"));
    if is_regular_non_symlink(&src_ui) && dst_ui.is_file() {
        replace_binary_atomic(&src_ui, &dst_ui)?;
    }

    if !isolated_test_install {
        restart_daemon_if_needed(&dst_zf, was_daemon_live);
        reheal_wired_agents_if_present(&dst_zf, opts.quiet_auto);
    }

    if !opts.quiet_auto {
        let _ = write_line_safe(&format!(
            "Updated ZenFind {cur_str} -> {latest_num} in {} (SHA-256 verified).",
            install_dir.display()
        ));
        if had_daemon_caps {
            let _ = write_line_safe(&format!(
                "Note: re-grant Linux fanotify capabilities on the updated daemon if desired: sudo setcap cap_sys_admin,cap_dac_read_search=ep {}",
                dst_daemon.display()
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_semver_and_archive_safety_guards() {
        let dir = zenfind_core::TestScratchDir::new("zf-self-update", "unit");
        let sample = dir.join("sample.bin");
        fs::write(&sample, b"abc").unwrap();
        assert_eq!(
            sha256_file_hex(&sample).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let v090 = parse_semver("v0.9.0").unwrap();
        let v090_rc2 = parse_semver("0.9.0-rc.2").unwrap();
        let v090_rc10 = parse_semver("0.9.0-rc.10+build.5").unwrap();
        assert!(v090 > v090_rc10);
        assert!(v090_rc10 > v090_rc2);
        assert!(parse_semver("invalid").is_none());
        assert!(!is_valid_release_tag("v1.0.0/../../evil"));
        assert_eq!(
            extract_tag_from_effective_url(
                "https://github.com/PedroACFerreira/ZenFind/releases/tag/v0.9.0?utm=1#top"
            )
            .as_deref(),
            Some("v0.9.0")
        );
        assert_eq!(
            extract_json_tag_name(r#"{"name":"rel","tag_name":"v0.9.1"}"#).as_deref(),
            Some("v0.9.1")
        );

        let sums = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  zenfind-99.0.0-x86_64-unknown-linux-gnu.tar.gz\n";
        assert_eq!(
            lookup_expected_sha256(sums, "zenfind-99.0.0-x86_64-unknown-linux-gnu.tar.gz")
                .as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert!(lookup_expected_sha256(sums, "other.tar.gz").is_none());

        assert!(is_safe_archive_entry(
            "zenfind-0.9.0-x86_64-unknown-linux-gnu/zf"
        ));
        assert!(!is_safe_archive_entry("/etc/passwd"));
        assert!(!is_safe_archive_entry("zenfind/../../evil"));
        assert!(!is_safe_archive_entry(" ../leading-space-escape"));
        assert!(!is_safe_archive_entry("C:\\evil.exe"));

        assert!(is_safe_tar_verbose_line(
            "-rwxr-xr-x 0/0 3145728 2026-12-29 20:00 zenfind-0.9.0-x86_64-unknown-linux-musl/zf"
        ));
        assert!(is_safe_tar_verbose_line(
            "hrwxr-xr-x 0/0 0 2026-12-29 20:00 zenfind-0.9.0-x86_64-unknown-linux-musl/zfd link to zenfind-0.9.0-x86_64-unknown-linux-musl/zf"
        ));
        assert!(is_safe_tar_verbose_line(
            "hrwxr-xr-x  0 root   wheel       0 Dec 29 20:00 zenfind-0.9.0-aarch64-apple-darwin/zf-shim link to zenfind-0.9.0-aarch64-apple-darwin/zf"
        ));
        assert!(!is_safe_tar_verbose_line(
            "lrwxrwxrwx 0/0 0 2026-12-29 20:00 zenfind-0.9.0/zf -> /etc/passwd"
        ));
        assert!(!is_safe_tar_verbose_line(
            "hrwxr-xr-x 0/0 0 2026-12-29 20:00 zenfind-0.9.0/zf link to /etc/passwd"
        ));
        assert!(!is_safe_tar_verbose_line(
            "hrwxr-xr-x 0/0 0 2026-12-29 20:00 zenfind-0.9.0/zf link to zenfind-0.9.0/../../evil"
        ));
    }
}
