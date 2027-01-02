//! Seamless content-search bridge to ZenGrep (`zrg`).
//!
//! ZenFind narrows millions of files down to matching filenames/extensions/dates/sizes
//! in sub-millisecond time, then hands those exact candidate files straight to `zrg`
//! so ZenGrep's SIMD content engine searches inside them without crawling the disk.

use std::ffi::OsStr;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rayon::prelude::*;

const MAX_ZRG_STDOUT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ZRG_STDERR_BYTES: u64 = 256 * 1024;
#[cfg(windows)]
const MAX_ZRG_ARGV_BYTES: usize = 14 * 1024;
#[cfg(not(windows))]
const MAX_ZRG_ARGV_BYTES: usize = 96 * 1024;
const ZRG_BATCH_TIMEOUT: Duration = Duration::from_secs(15);
/// How often a running content search looks at its cancel callback.
const CANCEL_POLL: Duration = Duration::from_millis(5);
/// Lines the built-in scanner reads between two looks at the cancel callback.
const CANCEL_POLL_LINES: u64 = 4_096;

fn cancelled_error() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "content search cancelled")
}

/// Start the child in a process group of its own, for [`kill_child_group`].
fn own_process_group(cmd: &mut Command) {
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(cmd, 0);
    #[cfg(not(unix))]
    let _ = cmd;
}

/// Kill a not-yet-reaped child and, on Unix, its whole process group, so no grandchild can hold its
/// pipes open. It must have been started with [`own_process_group`].
fn kill_child_group(child: &mut std::process::Child) {
    #[cfg(unix)]
    if let Ok(pgid) = libc::pid_t::try_from(child.id())
        && pgid > 0
    {
        unsafe {
            let _ = libc::kill(-pgid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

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
    /// True when candidate-file or total-hit caps stopped the search (excluding per-file caps).
    #[serde(default)]
    pub files_truncated: bool,
    pub elapsed_us: u64,
    pub hits: Vec<ContentHit>,
}

/// Whether this process has more rights than the user who started it, or is root.
#[cfg(unix)]
fn is_privileged() -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let elevated = unsafe { libc::getauxval(libc::AT_SECURE) != 0 };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let elevated =
        unsafe { libc::getuid() != libc::geteuid() || libc::getgid() != libc::getegid() };
    elevated || unsafe { libc::geteuid() } == 0
}

#[cfg(not(unix))]
fn is_privileged() -> bool {
    false
}

/// Locate ZenGrep (`zrg`) first, falling back to `rg` if `zrg` is not installed.
///
/// When running privileged (`geteuid() == 0` or `AT_SECURE`), refuses untrusted
/// `ZENFIND_ZRG_BIN` / `$HOME` overrides and searches only standard system directories.
pub fn find_zengrep_binary() -> Option<(PathBuf, &'static str)> {
    let privileged = is_privileged();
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
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .filter(|d| !d.as_os_str().is_empty())
            .collect()
    };
    for (bin, label) in [("zrg", "zrg"), ("rg", "rg")] {
        for dir in &search_dirs {
            let cand = dir.join(format!("{bin}{}", std::env::consts::EXE_SUFFIX));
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
    search_file_contents_cancellable(
        candidate_paths,
        pattern,
        case_sensitive,
        max_hits_per_file,
        max_total_hits,
        &|| false,
    )
}

/// Slice the next argv batch starting at `start` whose total argv byte cost stays within `max_bytes`.
/// Always advances by at least one path so an oversized single path still makes progress.
fn next_argv_batch<P: AsRef<OsStr>>(files: &[P], start: usize, max_bytes: usize) -> &[P] {
    let ptr_sz = std::mem::size_of::<usize>();
    let mut end = start + 1;
    let mut bytes = files[start].as_ref().len() + 1 + ptr_sz;
    while end < files.len() {
        let next_cost = files[end].as_ref().len() + 1 + ptr_sz;
        if bytes + next_cost > max_bytes {
            break;
        }
        bytes += next_cost;
        end += 1;
    }
    &files[start..end]
}

/// Outcome of a single `zrg`/`rg` child-process invocation managed in its own process group.
struct ZrgRunResult {
    hits: Vec<ContentHit>,
    per_file_cap_reached: bool,
    hit_cap_reached: bool,
    stopped_early: bool,
    timed_out: bool,
    wait_err: Option<io::Error>,
    exit_code: Option<i32>,
    stderr: Vec<u8>,
}

/// Spawn `cmd` in a dedicated process group, stream `--null`-framed stdout hits up to
/// `max_batch_hits`, and guarantee `killpg` (`kill_child_group`) on cancellation, early hit-cap
/// stop, `deadline` expiry, or thread/wait errors.
fn run_zrg_child(
    mut cmd: Command,
    eff_per_file: usize,
    max_batch_hits: usize,
    deadline: Instant,
    cancel: &dyn Fn() -> bool,
) -> io::Result<ZrgRunResult> {
    if cancel() {
        return Err(cancelled_error());
    }
    own_process_group(&mut cmd);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn()?;
    let out_pipe = child.stdout.take();
    let err_pipe = child.stderr.take();
    // `(finished, stop_early)`
    let done = std::sync::Arc::new((
        std::sync::Mutex::new((false, false)),
        std::sync::Condvar::new(),
    ));
    let done_out = std::sync::Arc::clone(&done);
    let out_thread = match std::thread::Builder::new()
        .name("zf-zrg-out".into())
        .spawn(move || {
            let res = if let Some(p) = out_pipe {
                let notify_early = std::sync::Arc::clone(&done_out);
                read_null_framed_stream(p, eff_per_file, max_batch_hits, move || {
                    if let Ok(mut g) = notify_early.0.lock() {
                        g.1 = true;
                        notify_early.1.notify_one();
                    }
                })
            } else {
                (Vec::new(), false, false)
            };
            if let Ok(mut g) = done_out.0.lock() {
                g.0 = true;
                done_out.1.notify_one();
            }
            res
        }) {
        Ok(t) => t,
        Err(e) => {
            kill_child_group(&mut child);
            return Err(e);
        }
    };
    let err_thread = match std::thread::Builder::new()
        .name("zf-zrg-err".into())
        .spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut p) = err_pipe {
                let _ = (&mut p).take(MAX_ZRG_STDERR_BYTES).read_to_end(&mut buf);
                let _ = io::copy(&mut p, &mut io::sink());
            }
            buf
        }) {
        Ok(t) => t,
        Err(e) => {
            kill_child_group(&mut child);
            let _ = out_thread.join();
            return Err(e);
        }
    };

    let mut cancelled = false;
    let mut stopped_early = false;
    if let Ok(mut state) = done.0.lock() {
        loop {
            stopped_early = state.1;
            if state.0 || stopped_early {
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            if cancel() {
                cancelled = true;
                break;
            }
            match done
                .1
                .wait_timeout(state, (deadline - now).min(CANCEL_POLL))
            {
                Ok((g, _)) => state = g,
                Err(_) => break,
            }
        }
    }

    let mut timed_out = false;
    let mut wait_err = None;
    let status = if cancelled || stopped_early {
        kill_child_group(&mut child);
        None
    } else {
        let mut last_poll = Instant::now();
        loop {
            if last_poll.elapsed() >= CANCEL_POLL {
                last_poll = Instant::now();
                if cancel() {
                    cancelled = true;
                    kill_child_group(&mut child);
                    break None;
                }
            }
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) if Instant::now() >= deadline => {
                    kill_child_group(&mut child);
                    timed_out = true;
                    break None;
                }
                Ok(None) => std::thread::sleep(Duration::from_micros(200)),
                Err(e) => {
                    kill_child_group(&mut child);
                    wait_err = Some(e);
                    break None;
                }
            }
        }
    };

    let (hits, per_file_cap_reached, hit_cap_reached) = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();

    if cancelled {
        return Err(cancelled_error());
    }

    Ok(ZrgRunResult {
        hits,
        per_file_cap_reached,
        hit_cap_reached,
        stopped_early,
        timed_out,
        wait_err,
        exit_code: status.and_then(|s| s.code()),
        stderr,
    })
}

fn search_file_contents_cancellable<P: AsRef<Path> + Sync>(
    candidate_paths: &[P],
    pattern: &str,
    case_sensitive: bool,
    max_hits_per_file: usize,
    max_total_hits: usize,
    cancel: &dyn Fn() -> bool,
) -> io::Result<ContentSearchResult> {
    search_file_contents_with_deadline(
        candidate_paths,
        pattern,
        case_sensitive,
        max_hits_per_file,
        max_total_hits,
        Instant::now() + ZRG_BATCH_TIMEOUT,
        cancel,
    )
}

fn search_file_contents_with_deadline<P: AsRef<Path> + Sync>(
    candidate_paths: &[P],
    pattern: &str,
    case_sensitive: bool,
    max_hits_per_file: usize,
    max_total_hits: usize,
    overall_deadline: Instant,
    cancel: &dyn Fn() -> bool,
) -> io::Result<ContentSearchResult> {
    let t0 = Instant::now();

    // Only pass real regular files (never symlinks, FIFOs, devices, or directories — matching
    // ripgrep's default `--no-follow` behavior and preventing symlinks inside a scoped folder
    // from escaping to arbitrary host files when passed as positional arguments to `zrg`/`rg`).
    let truncated_by_file_cap = candidate_paths.len() > 2_000;
    let cand_slice = &candidate_paths[..candidate_paths.len().min(2_000)];
    let is_regular =
        |p: &&Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file());
    let files: Vec<&Path> = if cand_slice.len() >= 128 {
        cand_slice
            .par_iter()
            .map(AsRef::as_ref)
            .filter(is_regular)
            .collect()
    } else {
        cand_slice
            .iter()
            .map(AsRef::as_ref)
            .filter(is_regular)
            .collect()
    };

    let Some((bin_path, engine_label)) = find_zengrep_binary() else {
        return search_file_contents_builtin(
            &files,
            pattern,
            case_sensitive,
            max_hits_per_file.max(1),
            max_total_hits,
            truncated_by_file_cap,
            t0,
            overall_deadline,
            cancel,
        );
    };

    if files.is_empty() {
        return Ok(empty_content_result(
            engine_label,
            truncated_by_file_cap,
            t0,
        ));
    }

    let mut hits = Vec::new();
    let eff_per_file = max_hits_per_file.max(1);
    let probe_per_file = eff_per_file.saturating_add(1);
    let mut searched = 0usize;
    let mut hit_cap_reached = false;
    let mut per_file_cap_reached = false;

    let mut pos = 0usize;
    while pos < files.len() {
        let chunk = next_argv_batch(&files, pos, MAX_ZRG_ARGV_BYTES);
        pos += chunk.len();
        if cancel() {
            return Err(cancelled_error());
        }
        if hits.len() >= max_total_hits {
            hit_cap_reached = true;
            break;
        }
        if Instant::now() >= overall_deadline {
            if !hits.is_empty() {
                hit_cap_reached = true;
                break;
            }
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "content search timed out after 15s",
            ));
        }
        let mut cmd = Command::new(&bin_path);
        cmd.arg("--no-config")
            .arg("--no-heading")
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

        let rem_hits = max_total_hits.saturating_sub(hits.len());
        let run = match run_zrg_child(cmd, eff_per_file, rem_hits, overall_deadline, cancel) {
            Ok(r) => r,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return Err(e),
            Err(_) if !hits.is_empty() => {
                hit_cap_reached = true;
                break;
            }
            Err(e) => return Err(e),
        };
        per_file_cap_reached |= run.per_file_cap_reached;
        hit_cap_reached |= run.hit_cap_reached;
        if let Some(e) = run.wait_err {
            hits.extend(run.hits);
            if !hits.is_empty() {
                hit_cap_reached = true;
                break;
            }
            return Err(e);
        }
        if run.timed_out {
            hits.extend(run.hits);
            if !hits.is_empty() {
                hit_cap_reached = true;
                break;
            }
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "content search timed out after 15s",
            ));
        }
        searched += chunk.len();
        if !run.hits.is_empty() {
            hits.extend(run.hits);
            if run.stopped_early {
                break;
            }
        } else if !run.stopped_early && run.exit_code == Some(2) && !run.stderr.is_empty() {
            if !hits.is_empty() {
                hit_cap_reached = true;
                break;
            }
            let msg = String::from_utf8_lossy(&run.stderr).trim().to_string();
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
        files_truncated: truncated_by_file_cap || hit_cap_reached,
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
    search_indexed_contents_cancellable(
        base,
        delta,
        query,
        pattern,
        case_sensitive,
        include_hidden,
        skip_ignored,
        max_files,
        max_hits_per_file,
        max_total_hits,
        &|| false,
    )
}

/// True when `scope` is a broad umbrella root that should never trigger an unbounded direct crawl.
#[inline]
fn is_umbrella_scope(scope: &str) -> bool {
    let trimmed = crate::paths::trim_trailing_slash(scope);
    trimmed.is_empty() || trimmed == "/" || crate::paths::is_umbrella_root(Path::new(trimmed))
}

/// Returns `Some(scope_dir)` when `query` is a pure single-directory scope with no ZenFind-only
/// filters, making it eligible for single-process direct `zrg` execution without the 2,000-file cap.
fn direct_dir_scope(query: &crate::query::ParsedQuery) -> Option<&str> {
    if query.error.is_some()
        || query.dupe_mode != crate::query::DupeMode::None
        || query.branches.len() != 1
        || !query.content_also.is_empty()
        || !query.content_not.is_empty()
    {
        return None;
    }
    let b = &query.branches[0];
    if b.unsatisfiable
        || b.kind == crate::query::KindFilter::DirsOnly
        || b.size_range.is_some()
        || b.mtime_range.is_some()
        || b.empty_filter.is_some()
        || !b.child_must.is_empty()
        || !b.child_must_not.is_empty()
        || b.child_count_range.is_some()
        || b.child_file_count_range.is_some()
        || b.child_folder_count_range.is_some()
        || b.len_range.is_some()
        || b.depth_range.is_some()
        || !b.negated_ranges.is_empty()
        || !b.name_must.is_empty()
        || !b.name_must_not.is_empty()
        || !b.path_must.is_empty()
        || !b.path_must_not.is_empty()
        || !b.kind_must_not.is_empty()
        || !b.kind_branch_must_not.is_empty()
        || !b.in_dir_not.is_empty()
        || !b.skip_dirs.is_empty()
        || b.parent_dir.is_some()
        || !b.parent_dir_not.is_empty()
        || !b.exts_include.is_empty()
        || b.exts_constrained
        || !b.exts_exclude.is_empty()
        || b.symlink_filter.is_some()
        || b.regular_filter.is_some()
        || b.hidden_filter.is_some()
        || b.root_filter.is_some()
    {
        return None;
    }
    let scope = b.in_dir.as_deref()?;
    if is_umbrella_scope(scope) || !Path::new(scope).is_dir() {
        return None;
    }
    Some(scope)
}

/// O(1)-per-range count of indexed non-directory entries under `scope` from `base` (0 if unindexed).
fn scope_indexed_file_count(base: &crate::index::MmapIndex, scope: &str) -> usize {
    let total_entries = base.entry_count() as u32;
    if total_entries == 0 {
        return 0;
    }
    let mut files = 0usize;
    for (_, lo, hi) in base.resolve_scope_ranges(scope) {
        let hi = hi.min(total_entries);
        if lo >= hi {
            continue;
        }
        let dirs_hi = base.dir_rank_inclusive(hi - 1);
        let dirs_lo = if lo > 0 {
            base.dir_rank_inclusive(lo - 1)
        } else {
            0
        };
        files += ((hi - lo) as usize).saturating_sub(dirs_hi.saturating_sub(dirs_lo));
    }
    files
}

/// Incrementally stream `--null` framed records (`<path>\0<line_no>:<text>\n`), stopping immediately
/// and firing `on_stop_early` once `max_total_hits` is exceeded or `MAX_ZRG_STDOUT_BYTES` is reached.
fn read_null_framed_stream<R: Read>(
    pipe: R,
    eff_per_file: usize,
    max_total_hits: usize,
    on_stop_early: impl FnOnce(),
) -> (Vec<ContentHit>, bool, bool) {
    use std::io::BufRead;
    let mut reader = io::BufReader::with_capacity(64 * 1024, pipe.take(MAX_ZRG_STDOUT_BYTES + 1));
    let mut hits = Vec::new();
    let mut per_file_counts: rustc_hash::FxHashMap<Vec<u8>, usize> =
        rustc_hash::FxHashMap::default();
    let mut per_file_cap_reached = false;
    let mut hit_cap_reached = false;
    let mut total_bytes = 0u64;
    let mut path_buf = Vec::with_capacity(256);
    let mut rest_buf = Vec::with_capacity(512);
    let mut stop_cb = Some(on_stop_early);

    loop {
        path_buf.clear();
        let Ok(n_path) = reader.read_until(0, &mut path_buf) else {
            break;
        };
        if n_path == 0 {
            break;
        }
        total_bytes += n_path as u64;
        if total_bytes > MAX_ZRG_STDOUT_BYTES {
            hit_cap_reached = true;
            if let Some(cb) = stop_cb.take() {
                cb();
            }
            break;
        }
        if path_buf.last() != Some(&0) {
            break;
        }
        path_buf.pop();
        let mut path_bytes = path_buf.as_slice();
        while let Some(at) = memchr::memmem::find(path_bytes, b": binary file matches (found ")
            .or_else(|| {
                memchr::memmem::find(
                    path_bytes,
                    b": WARNING: stopped searching binary file after match (found ",
                )
            })
            && let Some(nl) = memchr::memchr(b'\n', &path_bytes[at..])
        {
            path_bytes = &path_bytes[at + nl + 1..];
        }

        rest_buf.clear();
        let Ok(n_rest) = reader.read_until(b'\n', &mut rest_buf) else {
            break;
        };
        if n_rest == 0 {
            break;
        }
        total_bytes += n_rest as u64;
        if total_bytes > MAX_ZRG_STDOUT_BYTES {
            hit_cap_reached = true;
            if let Some(cb) = stop_cb.take() {
                cb();
            }
            break;
        }
        let record_rest = rest_buf.strip_suffix(b"\n").unwrap_or(&rest_buf);
        let record_rest = record_rest.strip_suffix(b"\r").unwrap_or(record_rest);
        let Some(colon_pos) = memchr::memchr(b':', record_rest) else {
            continue;
        };
        let Some(line_number) = std::str::from_utf8(&record_rest[..colon_pos])
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        let c = if let Some(v) = per_file_counts.get_mut(path_bytes) {
            v
        } else {
            per_file_counts.entry(path_bytes.to_vec()).or_insert(0)
        };
        if *c >= eff_per_file {
            per_file_cap_reached = true;
            continue;
        }
        if hits.len() >= max_total_hits {
            hit_cap_reached = true;
            if let Some(cb) = stop_cb.take() {
                cb();
            }
            break;
        }
        *c += 1;
        hits.push(ContentHit {
            path: String::from_utf8_lossy(path_bytes).into_owned(),
            line_number,
            line_text: preview_line_bytes(&record_rest[colon_pos + 1..]),
        });
    }

    (hits, per_file_cap_reached, hit_cap_reached)
}

/// Run `zrg`/`rg` once directly on `scope`, streaming hits and killing its process group
/// immediately on `cancel()`, `deadline`, or when `max_total_hits` is exceeded.
#[allow(clippy::too_many_arguments)]
fn search_dir_contents_direct_cancellable(
    bin_path: &Path,
    engine_label: &'static str,
    base: &crate::index::MmapIndex,
    scope: &str,
    pattern: &str,
    case_sensitive: bool,
    include_hidden: bool,
    skip_ignored: bool,
    max_hits_per_file: usize,
    max_total_hits: usize,
    deadline: Instant,
    cancel: &dyn Fn() -> bool,
) -> io::Result<ContentSearchResult> {
    let t0 = Instant::now();
    let eff_per_file = max_hits_per_file.max(1);
    let probe_per_file = eff_per_file.saturating_add(1);

    let mut cmd = Command::new(bin_path);
    cmd.arg("--no-config")
        .arg("--no-heading")
        .arg("--line-number")
        .arg("--with-filename")
        .arg("--null")
        .arg("--color=never")
        .arg("--no-messages")
        .arg("--max-columns=256")
        .arg("--max-columns-preview")
        .arg("--no-follow")
        .arg("--max-count")
        .arg(probe_per_file.to_string());
    if include_hidden {
        cmd.arg("--hidden");
    }
    cmd.arg("--no-ignore");
    if skip_ignored {
        for &dir in crate::search::IGNORED_DIR_NAMES {
            if let Ok(name) = std::str::from_utf8(dir) {
                cmd.arg("--glob").arg(format!("!{name}/"));
            }
        }
    }
    if !case_sensitive {
        cmd.arg("-i");
    }
    cmd.arg("-e").arg(pattern).arg("--").arg(scope);

    let run = run_zrg_child(cmd, eff_per_file, max_total_hits, deadline, cancel)?;
    let ZrgRunResult {
        hits,
        per_file_cap_reached,
        mut hit_cap_reached,
        stopped_early,
        timed_out,
        wait_err,
        exit_code,
        stderr,
    } = run;

    if let Some(e) = wait_err {
        if !hits.is_empty() {
            hit_cap_reached = true;
        } else {
            return Err(e);
        }
    } else if timed_out {
        if !hits.is_empty() {
            hit_cap_reached = true;
        } else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "content search timed out after 15s",
            ));
        }
    } else if !stopped_early && exit_code == Some(2) && hits.is_empty() && !stderr.is_empty() {
        let msg = String::from_utf8_lossy(&stderr).trim().to_string();
        return Err(io::Error::new(io::ErrorKind::InvalidInput, msg));
    }

    let mut matched_set: rustc_hash::FxHashSet<&str> = rustc_hash::FxHashSet::default();
    for h in &hits {
        matched_set.insert(h.path.as_str());
    }
    let matched_files = matched_set.len();
    let searched_files = scope_indexed_file_count(base, scope).max(matched_files);

    Ok(ContentSearchResult {
        engine: engine_label.into(),
        searched_files,
        matched_files,
        truncated: hit_cap_reached || per_file_cap_reached,
        files_truncated: hit_cap_reached,
        elapsed_us: t0.elapsed().as_micros() as u64,
        hits,
    })
}

/// [`search_indexed_contents`] that stops within a few milliseconds of `cancel()` turning true,
/// killing any running `zrg` and returning [`io::ErrorKind::Interrupted`].
#[allow(clippy::too_many_arguments)]
pub fn search_indexed_contents_cancellable(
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
    cancel: &(dyn Fn() -> bool + Sync),
) -> io::Result<ContentSearchResult> {
    if let Some(ref err) = query.error {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, err.clone()));
    }
    if cancel() {
        return Err(cancelled_error());
    }
    let overall_deadline = Instant::now() + ZRG_BATCH_TIMEOUT;
    let clamped_hits = max_total_hits.clamp(1, 100_000);
    if let Some(scope) = direct_dir_scope(query)
        && base
            .roots
            .iter()
            .any(|r| crate::paths::str_is_under_dir(scope, &r.path))
        && let Some((bin_path, engine_label)) = find_zengrep_binary()
    {
        match search_dir_contents_direct_cancellable(
            &bin_path,
            engine_label,
            base,
            scope,
            pattern,
            case_sensitive,
            include_hidden,
            skip_ignored,
            max_hits_per_file,
            clamped_hits,
            overall_deadline,
            cancel,
        ) {
            Ok(res) => return Ok(res),
            Err(e)
                if e.kind() == io::ErrorKind::InvalidInput
                    && e.to_string().to_ascii_lowercase().contains("umbrella") =>
            {
                // Fall through to bounded 2,000-file indexed candidate path on custom umbrella dirs.
            }
            Err(e) => return Err(e),
        }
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
    let mut files: Vec<PathBuf> = raw
        .iter_bytes()
        .filter(|s| !s.is_empty())
        .map(|s| crate::search::os_str(s).into_owned().into())
        .collect();
    if cancel() {
        return Err(cancelled_error());
    }
    let capped = raw.total_matches as usize > files.len();
    let mut filter_cut_short = false;
    let also = query.content_also.iter().map(|p| (p, true));
    for (term, wanted) in also.chain(query.content_not.iter().map(|p| (p, false))) {
        // One hit per file tells whether it holds `term`; all terms share `overall_deadline`.
        let found = search_file_contents_with_deadline(
            &files,
            term,
            case_sensitive,
            1,
            usize::MAX,
            overall_deadline,
            cancel,
        )?;
        filter_cut_short |= found.files_truncated;
        let holders: rustc_hash::FxHashSet<&str> =
            found.hits.iter().map(|h| h.path.as_str()).collect();
        files.retain(|f| holders.contains(&*f.to_string_lossy()) == wanted);
    }
    let mut res = search_file_contents_with_deadline(
        &files,
        pattern,
        case_sensitive,
        max_hits_per_file,
        clamped_hits,
        overall_deadline,
        cancel,
    )?;
    if capped || filter_cut_short {
        res.truncated = true;
        res.files_truncated = true;
    }
    Ok(res)
}

#[allow(clippy::too_many_arguments)]
fn search_file_contents_builtin(
    files: &[&Path],
    pattern: &str,
    case_sensitive: bool,
    eff_per_file: usize,
    max_total_hits: usize,
    truncated_by_file_cap: bool,
    t0: Instant,
    overall_deadline: Instant,
    cancel: &dyn Fn() -> bool,
) -> io::Result<ContentSearchResult> {
    use std::io::BufRead;

    let re = regex::bytes::RegexBuilder::new(pattern)
        .case_insensitive(!case_sensitive)
        .size_limit(2 * 1024 * 1024)
        .dfa_size_limit(2 * 1024 * 1024)
        .build()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid regex: {e}")))?;

    if files.is_empty() {
        return Ok(empty_content_result("builtin", truncated_by_file_cap, t0));
    }

    let mut hits = Vec::new();
    let mut searched = 0usize;
    let mut matched_files = 0usize;
    let mut hit_cap_reached = false;
    let mut per_file_cap_reached = false;

    for path in files {
        if cancel() {
            return Err(cancelled_error());
        }
        if Instant::now() >= overall_deadline {
            if !hits.is_empty() {
                hit_cap_reached = true;
                break;
            }
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "content search timed out after 15s",
            ));
        }
        if hits.len() >= max_total_hits {
            hit_cap_reached = true;
            break;
        }
        let mut open = std::fs::OpenOptions::new();
        open.read(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::custom_flags(&mut open, libc::O_NOFOLLOW);
        let Ok(file) = open.open(path) else {
            continue;
        };
        let Ok(meta) = file.metadata() else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        // When running unprivileged with file capabilities (`AT_SECURE != 0`, e.g. `cap_dac_read_search`
        // for `fanotify`), never allow content search to read files unreadable by the real user/group
        // or inside ancestor directories lacking real-UID/GID search (`+x`) permission.
        #[cfg(target_os = "linux")]
        if unsafe { libc::geteuid() != 0 && libc::getauxval(libc::AT_SECURE) != 0 } {
            use std::os::unix::fs::MetadataExt;
            let uid = unsafe { libc::getuid() };
            let gid = unsafe { libc::getgid() };
            let has_perm = |m: &std::fs::Metadata, u_bit: u32, g_bit: u32, o_bit: u32| -> bool {
                let mode = m.mode();
                if m.uid() == uid {
                    (mode & u_bit) != 0
                } else if m.gid() == gid {
                    (mode & g_bit) != 0
                } else {
                    (mode & o_bit) != 0
                }
            };
            if !has_perm(&meta, 0o400, 0o040, 0o004) {
                continue;
            }
            let mut anc_ok = true;
            for anc in path.ancestors().skip(1) {
                if anc.as_os_str().is_empty() {
                    break;
                }
                let Ok(dm) = std::fs::metadata(anc) else {
                    anc_ok = false;
                    break;
                };
                if !has_perm(&dm, 0o100, 0o010, 0o001) {
                    anc_ok = false;
                    break;
                }
            }
            if !anc_ok {
                continue;
            }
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
        let mut stopped_early = false;
        while reader.read_until(b'\n', &mut line_buf).unwrap_or(0) > 0 {
            line_no += 1;
            if line_no.is_multiple_of(CANCEL_POLL_LINES) {
                if cancel() {
                    return Err(cancelled_error());
                }
                if Instant::now() >= overall_deadline {
                    if !hits.is_empty() || file_hits > 0 {
                        hit_cap_reached = true;
                        stopped_early = true;
                        break;
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "content search timed out after 15s",
                    ));
                }
            }
            let trimmed_bytes = line_buf
                .strip_suffix(b"\r\n")
                .or_else(|| line_buf.strip_suffix(b"\n"))
                .unwrap_or(&line_buf);
            if re.is_match(trimmed_bytes) {
                if file_hits >= eff_per_file {
                    per_file_cap_reached = true;
                    stopped_early = true;
                    break;
                }
                if hits.len() >= max_total_hits {
                    hit_cap_reached = true;
                    stopped_early = true;
                    break;
                }
                file_hits += 1;
                hits.push(ContentHit {
                    path: path.to_string_lossy().into_owned(),
                    line_number: line_no,
                    line_text: preview_line_bytes(trimmed_bytes),
                });
            }
            line_buf.clear();
        }
        if meta.len() > MAX_ZRG_STDOUT_BYTES && !stopped_early {
            hit_cap_reached = true;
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
        files_truncated: truncated_by_file_cap || hit_cap_reached,
        elapsed_us: t0.elapsed().as_micros() as u64,
        hits,
    })
}

#[inline]
fn empty_content_result(engine: &str, truncated: bool, t0: Instant) -> ContentSearchResult {
    ContentSearchResult {
        engine: engine.into(),
        searched_files: 0,
        matched_files: 0,
        truncated,
        files_truncated: truncated,
        elapsed_us: t0.elapsed().as_micros() as u64,
        hits: Vec::new(),
    }
}

#[inline]
fn preview_line_bytes(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    if text.len() > 240 {
        format!("{}...", &text[..text.floor_char_boundary(240)])
    } else {
        text.into_owned()
    }
}

/// Byte-level `--null` record parser (`<path>\0<line_no>:<text>\n`) safe for paths containing `\n` or `:`.
#[cfg(test)]
fn parse_null_framed_hits(
    stdout_bytes: &[u8],
    eff_per_file: usize,
    max_total_hits: usize,
    hits: &mut Vec<ContentHit>,
    per_file_cap_reached: &mut bool,
    hit_cap_reached: &mut bool,
) {
    let rem = max_total_hits.saturating_sub(hits.len());
    let (batch, p_cap, h_cap) =
        read_null_framed_stream(io::Cursor::new(stdout_bytes), eff_per_file, rem, || {});
    hits.extend(batch);
    *per_file_cap_reached |= p_cap;
    *hit_cap_reached |= h_cap;
}

#[cfg(test)]
mod tests {
    use super::{
        ContentHit, MAX_ZRG_ARGV_BYTES, direct_dir_scope, next_argv_batch, parse_null_framed_hits,
        search_file_contents_cancellable, search_indexed_contents_cancellable,
    };
    use crate::query::ParsedQuery;

    #[test]
    fn zengrep_null_framing_preserves_colons_and_newlines_in_paths() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"/data/odd:dir\nname/file:1.rs\x0042:let x = 1;\n");
        raw.extend_from_slice(b"/data/clean.rs\x007:fn ok() {}\n");
        let mut hits: Vec<ContentHit> = Vec::new();
        let mut per_cap = false;
        let mut hit_cap = false;
        parse_null_framed_hits(&raw, 10, 10, &mut hits, &mut per_cap, &mut hit_cap);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].path, "/data/odd:dir\nname/file:1.rs");
        assert_eq!(hits[0].line_number, 42);
        assert_eq!(hits[0].line_text, "let x = 1;");
        assert_eq!(hits[1].path, "/data/clean.rs");
        assert_eq!(hits[1].line_number, 7);
        assert!(!per_cap && !hit_cap);
    }

    #[test]
    fn binary_file_notices_do_not_leak_into_the_next_path() {
        let raw = b"/d/a.bin: binary file matches (found \"\\0\" byte around offset 7)\n\
/d/b.bin: binary file matches (found \"\\0\" byte around offset 9)\n\
/d/ok.rs\x003:needle\n\
/d/c.bin: binary file matches (found \"\\0\" byte around offset 1)\n";
        let mut hits: Vec<ContentHit> = Vec::new();
        let (mut per_cap, mut hit_cap) = (false, false);
        parse_null_framed_hits(raw, 10, 10, &mut hits, &mut per_cap, &mut hit_cap);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, "/d/ok.rs");
        assert_eq!(
            (hits[0].line_number, hits[0].line_text.as_str()),
            (3, "needle")
        );
    }

    #[test]
    fn cancelled_content_search_is_interrupted() {
        let me = concat!(env!("CARGO_MANIFEST_DIR"), "/src/zengrep.rs").to_string();
        let err = search_file_contents_cancellable(&[me], "fn", true, 1, 1, &|| true).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Interrupted);
    }

    #[test]
    fn every_content_term_counts_and_odd_names_are_searched() {
        let dir = crate::TestScratchDir::new("zenfind-zengrep", "terms");
        for (name, text) in [
            ("both.txt", "alpha\nbeta\n"),
            ("one.txt", "alpha\n"),
            ("bad.txt", "alpha\nbeta\ngamma\n"),
        ] {
            std::fs::write(dir.join(name), text).unwrap();
        }
        #[cfg(target_os = "linux")]
        std::fs::write(
            dir.join(crate::search::os_str(b"odd\xff.txt")),
            "alpha\nbeta\n",
        )
        .unwrap();
        let idx = dir.join("test.zfn");
        let root_pb = dir.path().to_path_buf();
        crate::index::build_index_with_logging(std::slice::from_ref(&root_pb), Some(&idx), false)
            .unwrap();
        let base = crate::index::MmapIndex::open(&idx).unwrap();
        let find = |terms: &str| {
            let q = ParsedQuery::parse(&format!("ext:txt {terms}"));
            let pattern = q.content_pattern.clone().unwrap();
            let r = search_indexed_contents_cancellable(
                &base,
                None,
                &q,
                &pattern,
                true,
                true,
                false,
                2_000,
                10,
                100,
                &|| false,
            )
            .unwrap();
            assert!(!r.truncated);
            let mut names: Vec<String> = r
                .hits
                .iter()
                .map(|h| h.path.rsplit('/').next().unwrap().to_string())
                .collect();
            names.sort();
            names
        };
        let odd = |names: &[&str]| -> Vec<String> {
            let odd = cfg!(target_os = "linux").then_some("odd\u{fffd}.txt");
            let mut all: Vec<String> = names.iter().copied().chain(odd).map(String::from).collect();
            all.sort();
            all
        };
        assert_eq!(
            find("content:alpha"),
            odd(&["bad.txt", "both.txt", "one.txt"])
        );
        assert_eq!(
            find("content:alpha content:beta"),
            odd(&["bad.txt", "both.txt"])
        );
        assert_eq!(
            find("content:alpha content:beta !content:gamma"),
            odd(&["both.txt"])
        );
        assert_eq!(find("content:alpha !content:beta"), ["one.txt"]);
        drop(base);
    }

    #[test]
    fn direct_dir_scope_and_dynamic_argv_batching() {
        let dir = crate::TestScratchDir::new("zenfind-zengrep", "direct");
        let s = dir.to_string_lossy().into_owned();
        assert_eq!(
            direct_dir_scope(&ParsedQuery::parse(&format!("in:{s}"))),
            Some(s.as_str())
        );
        assert_eq!(
            direct_dir_scope(&ParsedQuery::parse(&format!("file: in:{s}"))),
            Some(s.as_str())
        );
        for ineligible in [
            "in:/".to_string(),
            "in:/home".to_string(),
            format!("in:{s} ext:rs"),
            format!("in:{s} size:>10"),
            format!("in:{s} dupe:"),
            format!("in:{s} foo"),
            format!("in:{s} !in:{s}/sub"),
            format!("in:{s} | in:{s}/sub"),
            format!("in:{s}/does_not_exist"),
        ] {
            assert!(
                direct_dir_scope(&ParsedQuery::parse(&ineligible)).is_none(),
                "should not use direct dir mode for {ineligible:?}"
            );
        }

        // Dynamic argv batching packs >1,200 typical paths into one 96 KiB batch and never loops.
        let paths: Vec<String> = (0..1_500)
            .map(|i| format!("/workspace/project/crates/core/src/mod_{i:04}.rs"))
            .collect();
        let refs: Vec<&String> = paths.iter().collect();
        let b0 = next_argv_batch(&refs, 0, 96 * 1024);
        assert!(
            b0.len() >= 1_200,
            "expected >=1200 in 96 KiB batch, got {}",
            b0.len()
        );
        let huge = ["a".repeat(MAX_ZRG_ARGV_BYTES + 128)];
        let huge_refs: Vec<&String> = huge.iter().collect();
        assert_eq!(next_argv_batch(&huge_refs, 0, MAX_ZRG_ARGV_BYTES).len(), 1);

        // End-to-end direct directory search respects hidden/ignore flags and early hit-cap kill.
        std::fs::write(dir.join("a.txt"), "needle one\nneedle two\nneedle three\n").unwrap();
        std::fs::write(dir.join(".secret.txt"), "needle hidden\n").unwrap();
        let idx_path = dir.join("test.zfn");
        let roots = [dir.path().to_path_buf()];
        crate::index::build_index_with_logging(&roots, Some(&idx_path), false).unwrap();
        let base = crate::index::MmapIndex::open(&idx_path).unwrap();
        let q = ParsedQuery::parse(&format!("in:{s}"));
        let res = search_indexed_contents_cancellable(
            &base,
            None,
            &q,
            "needle",
            true,
            false,
            false,
            2_000,
            10,
            2,
            &|| false,
        )
        .unwrap();
        assert_eq!(res.hits.len(), 2);
        assert!(res.truncated && res.files_truncated);
        assert!(res.hits.iter().all(|h| !h.path.ends_with(".secret.txt")));

        let res_all = search_indexed_contents_cancellable(
            &base,
            None,
            &q,
            "needle",
            true,
            true,
            false,
            2_000,
            10,
            20,
            &|| false,
        )
        .unwrap();
        assert_eq!(res_all.hits.len(), 4);
        assert!(!res_all.truncated && !res_all.files_truncated);
        assert!(res_all.searched_files >= res_all.matched_files);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn shared_runner_kills_process_group_on_deadline() {
        use std::process::Command;
        use std::time::{Duration, Instant};

        let mut cmd = Command::new("sh");
        // Spawn a backgrounded grandchild holding stdout open; `killpg` must reap both cleanly.
        cmd.arg("-c").arg("(sleep 30) & sleep 30");
        let t0 = Instant::now();
        let res = super::run_zrg_child(
            cmd,
            10,
            10,
            Instant::now() + Duration::from_millis(40),
            &|| false,
        )
        .unwrap();
        assert!(res.timed_out);
        assert!(t0.elapsed() < Duration::from_secs(2));
    }
}
