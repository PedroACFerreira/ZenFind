//! Seamless content-search bridge to ZenGrep (`zrg`).
//!
//! ZenFind narrows millions of files down to matching filenames/extensions/dates/sizes
//! in sub-millisecond time, then hands those exact candidate files straight to `zrg`
//! so ZenGrep's SIMD content engine searches inside them without crawling the disk.

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MAX_ZRG_STDOUT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ZRG_STDERR_BYTES: u64 = 256 * 1024;
const ZRG_BATCH_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ContentHit {
    pub path: String,
    pub line_number: u64,
    pub line_text: String,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ContentSearchResult {
    pub engine: String,
    pub searched_files: usize,
    #[serde(default)]
    pub matched_files: usize,
    #[serde(default)]
    pub truncated: bool,
    pub elapsed_us: u64,
    pub hits: Vec<ContentHit>,
}

/// Locate ZenGrep (`zrg`) first, falling back to `rg` if `zrg` is not installed.
///
/// When running privileged (`geteuid() == 0` or `AT_SECURE`), refuses untrusted
/// `ZENFIND_ZRG_BIN` / `$HOME` overrides and searches only standard system directories.
pub fn find_zengrep_binary() -> Option<(PathBuf, &'static str)> {
    let privileged = unsafe { libc::geteuid() == 0 || libc::getauxval(libc::AT_SECURE) != 0 };
    if !privileged {
        if let Ok(custom) = std::env::var("ZENFIND_ZRG_BIN") {
            let p = PathBuf::from(custom);
            if p.is_file() {
                return Some((p, "zrg"));
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let local_zrg = PathBuf::from(home).join(".local/bin/zrg");
            if local_zrg.is_file() {
                return Some((local_zrg, "zrg"));
            }
        }
    }
    let search_dirs: Vec<PathBuf> = if privileged {
        vec![
            PathBuf::from("/usr/local/bin"),
            PathBuf::from("/usr/bin"),
            PathBuf::from("/bin"),
        ]
    } else {
        std::env::var("PATH")
            .unwrap_or_default()
            .split(':')
            .filter(|d| !d.is_empty())
            .map(PathBuf::from)
            .collect()
    };
    for (bin, label) in [("zrg", "zrg"), ("rg", "rg")] {
        for dir in &search_dirs {
            let cand = dir.join(bin);
            if cand.is_file() {
                return Some((cand, label));
            }
        }
    }
    None
}

/// Run ZenGrep across a bounded set of verified regular candidate files, falling back
/// to `rg` and then to a built-in pure-Rust regex scanner when neither binary is installed.
pub fn search_file_contents(
    candidate_paths: &[String],
    pattern: &str,
    case_sensitive: bool,
    max_hits_per_file: usize,
    max_total_hits: usize,
) -> io::Result<ContentSearchResult> {
    let t0 = Instant::now();

    // Only pass real regular files (never symlinks, FIFOs, devices, or directories — matching
    // ripgrep's default `--no-follow` behavior and preventing symlinks inside a scoped folder
    // from escaping to arbitrary host files when passed as positional arguments to `zrg`/`rg`).
    let truncated_by_file_cap = candidate_paths.len() > 2_000;
    let files: Vec<&String> = candidate_paths
        .iter()
        .take(2_000)
        .filter(|p| {
            std::fs::symlink_metadata(Path::new(p.as_str())).is_ok_and(|m| m.file_type().is_file())
        })
        .collect();

    let Some((bin_path, engine_label)) = find_zengrep_binary() else {
        return search_file_contents_builtin(
            &files,
            pattern,
            case_sensitive,
            max_hits_per_file.max(1),
            max_total_hits,
            truncated_by_file_cap,
            t0,
        );
    };

    if files.is_empty() {
        return Ok(ContentSearchResult {
            engine: engine_label.into(),
            searched_files: 0,
            matched_files: 0,
            truncated: truncated_by_file_cap,
            elapsed_us: t0.elapsed().as_micros() as u64,
            hits: Vec::new(),
        });
    }

    let mut hits = Vec::new();
    let eff_per_file = max_hits_per_file.max(1);
    let probe_per_file = eff_per_file.saturating_add(1);
    let batch_size = 250;
    let mut searched = 0usize;
    let mut hit_cap_reached = false;
    let mut per_file_cap_reached = false;

    for chunk in files.chunks(batch_size) {
        if hits.len() >= max_total_hits {
            hit_cap_reached = true;
            break;
        }
        let mut cmd = Command::new(&bin_path);
        cmd.arg("--no-heading")
            .arg("--line-number")
            .arg("--with-filename")
            .arg("--null")
            .arg("--color=never")
            .arg("--no-messages")
            .arg("--max-columns=256")
            .arg("--max-columns-preview")
            .arg("--max-count")
            .arg(probe_per_file.to_string());

        if !case_sensitive {
            cmd.arg("-i");
        }
        // Avoid umbrella guard when searching specific resolved file paths.
        cmd.env("ZRG_ALLOW_UMBRELLA", "1");
        cmd.arg("-e").arg(pattern).arg("--");
        for p in chunk {
            cmd.arg(p);
        }

        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn()?;
        let out_pipe = child.stdout.take();
        let err_pipe = child.stderr.take();
        let out_thread = std::thread::Builder::new()
            .name("zf-zrg-out".into())
            .spawn(move || {
                let mut buf = Vec::new();
                if let Some(p) = out_pipe {
                    let _ = p.take(MAX_ZRG_STDOUT_BYTES).read_to_end(&mut buf);
                }
                buf
            })?;
        let err_thread = std::thread::Builder::new()
            .name("zf-zrg-err".into())
            .spawn(move || {
                let mut buf = Vec::new();
                if let Some(p) = err_pipe {
                    let _ = p.take(MAX_ZRG_STDERR_BYTES).read_to_end(&mut buf);
                }
                buf
            })?;

        let deadline = Instant::now() + ZRG_BATCH_TIMEOUT;
        let status = loop {
            match child.try_wait()? {
                Some(st) => break st,
                None if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_thread.join();
                    let _ = err_thread.join();
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "content search timed out after 15s",
                    ));
                }
                None => std::thread::sleep(Duration::from_millis(10)),
            }
        };
        let stdout_bytes = out_thread.join().unwrap_or_default();
        let stderr_bytes = err_thread.join().unwrap_or_default();
        searched += chunk.len();
        let code = status.code();
        // Exit 0 = matches found; exit 2 = partial error (e.g. 1 vanished file in batch) — still parse stdout!
        if (code == Some(0) || code == Some(2)) && !stdout_bytes.is_empty() {
            let stdout = String::from_utf8_lossy(&stdout_bytes);
            let mut per_file_counts: rustc_hash::FxHashMap<&str, usize> =
                rustc_hash::FxHashMap::default();
            for line in stdout.lines() {
                if let Some((path, rest)) = line.split_once('\0')
                    && let Some((lnum_str, text)) = rest.split_once(':')
                    && let Ok(line_number) = lnum_str.parse::<u64>()
                {
                    let c = per_file_counts.entry(path).or_insert(0);
                    if *c >= eff_per_file {
                        per_file_cap_reached = true;
                        continue;
                    }
                    if hits.len() >= max_total_hits {
                        hit_cap_reached = true;
                        break;
                    }
                    *c += 1;
                    let trimmed = if text.len() > 240 {
                        format!("{}...", &text[..text.floor_char_boundary(240)])
                    } else {
                        text.to_string()
                    };
                    hits.push(ContentHit {
                        path: path.to_string(),
                        line_number,
                        line_text: trimmed,
                    });
                }
            }
        } else if code == Some(2) && stdout_bytes.is_empty() && !stderr_bytes.is_empty() {
            let msg = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
            return Err(io::Error::new(io::ErrorKind::InvalidInput, msg));
        }
    }

    let mut matched_set: rustc_hash::FxHashSet<&str> = rustc_hash::FxHashSet::default();
    for h in &hits {
        matched_set.insert(h.path.as_str());
    }

    Ok(ContentSearchResult {
        engine: engine_label.into(),
        searched_files: searched,
        matched_files: matched_set.len(),
        truncated: truncated_by_file_cap || hit_cap_reached || per_file_cap_reached,
        elapsed_us: t0.elapsed().as_micros() as u64,
        hits,
    })
}

/// Narrow candidate regular files from `base` (plus optional `delta`) in `ModifiedDesc` order
/// using zero-alloc raw paths (no `SearchHit` parent/name/highlight allocations!) and run `zrg`.
#[allow(clippy::too_many_arguments)]
pub fn search_indexed_contents(
    base: &crate::index::MmapIndex,
    delta: Option<&crate::index::DeltaOverlay>,
    query: &crate::query::ParsedQuery,
    pattern: &str,
    case_sensitive: bool,
    include_hidden: bool,
    skip_ignored: bool,
    max_files: usize,
    max_hits_per_file: usize,
    max_total_hits: usize,
) -> io::Result<ContentSearchResult> {
    if let Some(ref err) = query.error {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, err.clone()));
    }
    let mut q = query.clone();
    q.force_files_only();
    let eff_max_files = max_files.clamp(1, 2_000);
    let opts = crate::search::SearchOptions {
        sort: crate::query::SortBy::ModifiedDesc,
        limit: eff_max_files,
        offset: 0,
        include_hidden,
        skip_ignored,
    };
    let raw = match delta {
        Some(d) => crate::search::execute_paths_raw_with_delta(base, d, &q, &opts),
        None => crate::search::execute_mmap_paths_raw(base, &q, &opts),
    };
    let files: Vec<String> = raw
        .data
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    let mut res = search_file_contents(
        &files,
        pattern,
        case_sensitive,
        max_hits_per_file,
        max_total_hits.clamp(1, 100_000),
    )?;
    if (raw.total_matches as usize) > files.len() {
        res.truncated = true;
    }
    Ok(res)
}

fn search_file_contents_builtin(
    files: &[&String],
    pattern: &str,
    case_sensitive: bool,
    eff_per_file: usize,
    max_total_hits: usize,
    truncated_by_file_cap: bool,
    t0: Instant,
) -> io::Result<ContentSearchResult> {
    use std::io::BufRead;
    use std::os::unix::fs::OpenOptionsExt;

    let re = regex::bytes::RegexBuilder::new(pattern)
        .case_insensitive(!case_sensitive)
        .size_limit(2 * 1024 * 1024)
        .dfa_size_limit(2 * 1024 * 1024)
        .build()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid regex: {e}")))?;

    if files.is_empty() {
        return Ok(ContentSearchResult {
            engine: "builtin".into(),
            searched_files: 0,
            matched_files: 0,
            truncated: truncated_by_file_cap,
            elapsed_us: t0.elapsed().as_micros() as u64,
            hits: Vec::new(),
        });
    }

    let mut hits = Vec::new();
    let mut searched = 0usize;
    let mut matched_files = 0usize;
    let mut hit_cap_reached = false;
    let mut per_file_cap_reached = false;

    for path in files {
        if hits.len() >= max_total_hits {
            hit_cap_reached = true;
            break;
        }
        let Ok(file) = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path.as_str())
        else {
            continue;
        };
        let Ok(meta) = file.metadata() else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        searched += 1;
        let mut reader = io::BufReader::new(file.take(MAX_ZRG_STDOUT_BYTES));
        let Ok(peek) = reader.fill_buf() else {
            continue;
        };
        if peek.iter().take(8192).any(|&b| b == 0) {
            continue;
        }

        let mut line_buf = Vec::new();
        let mut line_no = 0u64;
        let mut file_hits = 0usize;
        while reader.read_until(b'\n', &mut line_buf).unwrap_or(0) > 0 {
            line_no += 1;
            let trimmed_bytes = line_buf
                .strip_suffix(b"\r\n")
                .or_else(|| line_buf.strip_suffix(b"\n"))
                .unwrap_or(&line_buf);
            if re.is_match(trimmed_bytes) {
                if file_hits >= eff_per_file {
                    per_file_cap_reached = true;
                    break;
                }
                if hits.len() >= max_total_hits {
                    hit_cap_reached = true;
                    break;
                }
                file_hits += 1;
                let text = String::from_utf8_lossy(trimmed_bytes);
                let display = if text.len() > 240 {
                    format!("{}...", &text[..text.floor_char_boundary(240)])
                } else {
                    text.into_owned()
                };
                hits.push(ContentHit {
                    path: (*path).clone(),
                    line_number: line_no,
                    line_text: display,
                });
            }
            line_buf.clear();
        }
        if file_hits > 0 {
            matched_files += 1;
        }
    }

    Ok(ContentSearchResult {
        engine: "builtin".into(),
        searched_files: searched,
        matched_files,
        truncated: truncated_by_file_cap || hit_cap_reached || per_file_cap_reached,
        elapsed_us: t0.elapsed().as_micros() as u64,
        hits,
    })
}
