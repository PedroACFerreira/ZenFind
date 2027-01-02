//! `zf` — Sub-millisecond whole-disk file finder CLI with full Everything parity & ZenGrep bridge.

mod agent_audit;
mod self_update;

use std::fmt::Write as _;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::time::{Duration, Instant};

use zenfind_cli::common::{
    check_existing_dir, depth_term, dir_slash_prefix, display_hit_path, exact_depth_term,
    install_sigpipe_ignore, is_digits, is_trivial_pattern, maybe_escape_tty,
    normalize_changed_within, note_capped, parse_find_size, parse_flag_num,
    print_shell_completions, query_daemon_status, quoted, require_next, resolve_abs_cwd,
    resolve_existing_dir, resolve_guarded_limit, warn_if_unindexed, write_buffered_stdout,
    write_line_safe, write_raw_paths, write_rich_hits, write_streaming_json, write_tty_safe_str,
};
use zenfind_cli::{write_json_pretty, write_jsonl_line};
use zenfind_core::format::RootMeta;
use zenfind_core::index::{MmapIndex, build_and_write_index};
use zenfind_core::paths::{
    find_sibling_binary, is_umbrella_canon_root, load_saved_watch_limit, preferred_index_path,
    preferred_socket_path, save_watch_limit_spec, slash_depth, user_index_path,
};
use zenfind_core::protocol::{
    RawStream, Request, Response, current_hwm_kib, current_rss_kib, query_raw_hits_or_local,
    query_raw_paths_or_local, send_request,
};
use zenfind_core::query::{ParsedQuery, QueryModes, SortBy, compose_filtered_query};
use zenfind_core::scanner::scan_roots_logged;
use zenfind_core::search::{Encoding, Listing, SearchOptions, execute_mmap_search};
use zenfind_core::simd::detect_simd_tier;
use zenfind_core::telemetry::{record_event, render_gain_report_since, set_telemetry_mode};
use zenfind_core::watcher::{
    WatcherInfo, parse_watch_limit_spec, read_kernel_max_watches, resolve_watch_cap,
    user_watch_cap_for_ram,
};
use zenfind_core::zengrep::{find_zengrep_binary, search_indexed_contents};
use zenfind_core::{format_bytes, format_count, format_relative_age, format_timestamp};

#[derive(Default)]
enum Mode {
    #[default]
    Search,
    Reindex,
    Status,
    Doctor,
    AuditAgents {
        fix: bool,
    },
    UnwireAgents,
    Update(self_update::UpdateOpts),
    AutoUpdate(String),
    Telemetry(String),
    Gain,
    SetWatchLimit(String),
    StartDaemon,
    StopDaemon,
    LaunchGui,
    Bench,
    Completions(String),
}

#[derive(Default)]
struct CliOpts {
    mode: Mode,
    gain_since: Option<String>,
    query_parts: Vec<String>,
    filter_parts: Vec<String>,
    in_scopes: Vec<PathBuf>,
    roots: Vec<PathBuf>,
    excludes: Vec<PathBuf>,
    modes: QueryModes,
    limit: usize,
    explicit_limit: bool,
    offset: usize,
    sort: Option<SortBy>,
    count_only: bool,
    print0: bool,
    long_fmt: bool,
    files_with_matches: bool,
    csv: bool,
    json: bool,
    jsonl: bool,
    relative: bool,
    summary: bool,
    include_hidden: bool,
    /// Unset, a content search skips build and dependency folders and a filename search does not.
    skip_ignored: Option<bool>,
    unrestricted: bool,
    direct_mmap: bool,
}

const ZF_COMPLETION_EXTRAS: &str = "stats du recent tree find grep status audit gain update \
    indir: under: dir: in: ext: size: dm: path: parent: file: folder: empty: \
    child: dupe: sizedupe: regex: content:";

const ZF_EXTRA_FLAGS: &[(&str, &str)] = &[
    ("--offset=", "Skip first N results"),
    ("--root=", "Index root directory"),
    ("--exclude=", "Exclude directory from indexing/watching"),
    ("--fix", "Wire agent PATH shims"),
    ("--unwire-agents", "Remove agent PATH shims"),
    ("--update", "Update ZenFind from GitHub Releases"),
    (
        "--auto-update=",
        "Configure automatic updates (on|off|status)",
    ),
    ("-V, --version", "Show version"),
];

const ZF_HELP: &str = "\
zf (ZenFind) — Instant whole-disk file finder (Everything parity + ZenGrep)

USAGE:
  zf [OPTIONS] [QUERY...]
  zf grep [OPTIONS] <PATTERN> [QUERY...]            (search file contents after instant index narrowing)
  zf stats [PATH] [-n top] [-a] [-I] [--json]       (instant zero-I/O repo X-ray & disk usage; alias: `zf du`)
  zf recent [PATH] [-n 25] [--within 24h] [-e EXT]  (recently modified files, newest first)
  zf tree [PATH] [-L depth] [-a] [-I] [-d] [--sizes] [-n max]
  zf find [PATH] [-name ...] [-iname ...] [-type f|d|l] [-maxdepth N] ...
  zf status [--json] / zf audit [--fix]             (index status / agent PATH shim health)
  zfd [FD_OPTIONS] [PATTERN] [PATH...]              (fd-compatible cached CLI)

QUERY SYNTAX:
  report 2026             Match both words in filename (case-insensitive)
  *.rs | *.toml           Wildcards and OR
  !target !node_modules   Exclude matching names
  ext:pdf;md              Extension filter (inverted-index accelerated)
  audio: video: pic: doc: zip: code: exe:   Built-in category macros
  size:>100mb / size:huge Size ranges or presets (empty, tiny, small, medium, large, huge, gigantic)
  dm:today / dm:past15m   Modified date (today, week, past15m, past2h, before7d, YYYY-MM-DD)
  file: / folder: / dir:<name> / empty:  Kind, folder-name, & empty filter
  in:~/Desktop            Recursive O(1) subtree filter
  indir:Downloads         Entries inside any matching folder name (alias: under:)
  parent:~/Desktop        Direct children only (non-recursive)
  path:projects           Full-path match (directory-interval accelerated)
  startwith: / endwith:   Filename prefix / suffix
  ww:word / len:>40       Whole-word match / filename length
  depth:<=3               Folder depth filter (O(1))
  child:Cargo.toml        Folders containing a matching direct child
  childcount:>100         Folders by direct child count
  dupe: / sizedupe:       Duplicate filenames or duplicate non-zero sizes
  dmdupe: / !dupe:        Same modification time; `!` keeps only the unique ones
  regex:^zen.*rs$         Regular expression on filename
  content:AVX512          Narrow by filename first, then search inside with ZenGrep

OPTIONS:
  -n, --limit <N>         Max results (default: 50; 0 = all)
  -s, --sort <KEY>        Sort order (rel | name | -name | size | +size | mtime | +mtime | path)
  -C, --case              Match case
  -i, --ignore-case       Ignore case (default)
  -p, --match-path        Match full path
  -w, --whole-word        Match whole words
  -r, --regex             Treat query terms as regex
      --diacritics        Match accents / diacritics
  -f, --files-only        Only files
  -d, --dirs-only         Only directories
  -e, --ext <EXT>         Filter by extension (repeatable)
      --in <DIR>          Scope search to directory subtree
      --within <TIME>     Modified within timeframe (e.g. 15m, 2h, 7d, today)
      --skip-ignored      Skip .git, node_modules, target, .venv, etc. (default for `grep` / content:)
  -I, --no-ignore         Search those folders too (default for filenames)
  -u, --unrestricted      Same as -I; -uu also undoes --no-hidden
  -l, --long              Show size, modified date, and full path
  -c, --count             Print only total match count
  -0, --print0            NUL-terminated paths (for xargs -0)
      --rel, --relative   Display paths relative to current directory
      --csv               Export results as CSV
      --json              Structured JSON output
      --jsonl             Compact newline-delimited JSON (one hit per line)
      --summary           Print match count & timing summary to stderr
      --no-hidden         Skip dotfiles
      --direct            Query mmap index directly without daemon
      --gui               Open the ZenFind desktop window
      --reindex           Rebuild the index (--root <DIR> indexes only that folder)
      --exclude <DIR>     Exclude folder from `--reindex` / `--daemon` (repeatable)
      --daemon            Start the live background watcher daemon
      --stop-daemon       Stop the background watcher daemon
      --watch-limit <S>   Set live folder watch cap (`auto` | `max` | `500k` | `1.8m` | `2.5m`)
      --status            Show index stats, mounts, watcher mode, and memory
      --doctor            Check index, daemon, SIMD tier, watcher limits, and ZenGrep
      --audit-agents      Audit PATH shims & coding-agent routing (`--fix` to wire)
      --update            Update ZenFind from the latest GitHub Release (`--check` to preview)
      --auto-update <M>   Configure 24h automatic updates (`on` | `off` | `status`)
      --telemetry <MODE>  Configure opt-in local telemetry (`on` | `off` | `status` | `scrub`)
      --gain              Show local call counts, latency, and estimated time saved (`--since 1h`)
      --since <WINDOW>    Filter `--gain` lookback window (`15m` | `1h` | `24h` | `7d` | `all`)
      --bench             Benchmark warm query latency and memory
      --completions <SH>  Print shell completion script (bash | zsh | fish)
  -h, --help              Show this help";

fn print_and_exit(msg: &str) -> ! {
    let _ = write_line_safe(msg);
    std::process::exit(0);
}

fn parse_sort(s: &str) -> Result<SortBy, String> {
    match s.to_ascii_lowercase().as_str() {
        "rel" | "relevance" => Ok(SortBy::Relevance),
        "name" | "+name" => Ok(SortBy::NameAsc),
        "-name" | "name-desc" => Ok(SortBy::NameDesc),
        "path" | "+path" => Ok(SortBy::PathAsc),
        "-path" | "path-desc" => Ok(SortBy::PathDesc),
        "size" | "-size" | "size-desc" => Ok(SortBy::SizeDesc),
        "+size" | "size-asc" => Ok(SortBy::SizeAsc),
        "mtime" | "date" | "-mtime" | "dm" => Ok(SortBy::ModifiedDesc),
        "+mtime" | "+date" | "mtime-asc" => Ok(SortBy::ModifiedAsc),
        other => Err(format!(
            "invalid --sort '{other}' (expected rel, name, -name, path, -path, size, +size, mtime, or +mtime)"
        )),
    }
}

fn die2<T>(msg: impl std::fmt::Display) -> T {
    eprintln!("zf error: {msg}");
    std::process::exit(2);
}

fn push_exts(cli_exts: &mut Vec<String>, raw: &str) {
    for part in raw.trim_start_matches('=').split([';', ',']) {
        let clean = part.trim().trim_start_matches('.').to_ascii_lowercase();
        if !clean.is_empty() && !cli_exts.contains(&clean) {
            cli_exts.push(clean);
        }
    }
}

fn take_short_opt_val<'a>(
    a: &'a str,
    j: usize,
    args: &'a [String],
    i: &mut usize,
    flag: &str,
) -> &'a str {
    if j + 1 < a.len() {
        a[j + 1..].trim_start_matches('=')
    } else {
        require_next(args, i, "zf", flag)
    }
}

#[derive(Clone, Copy)]
enum ZfValFlag {
    AutoUpdate,
    Telemetry,
    Since,
    Days,
    WatchLimit,
    Completions,
    Ext,
    In,
    Within,
    Limit,
    Offset,
    Sort,
    Root,
    Exclude,
}

impl ZfValFlag {
    fn from_long(flag: &str) -> Option<Self> {
        Some(match flag {
            "--auto-update" => Self::AutoUpdate,
            "--telemetry" => Self::Telemetry,
            "--since" => Self::Since,
            "--days" => Self::Days,
            "--watch-limit" => Self::WatchLimit,
            "--completions" => Self::Completions,
            "--ext" => Self::Ext,
            "--in" => Self::In,
            "--within" => Self::Within,
            "--limit" => Self::Limit,
            "--offset" => Self::Offset,
            "--sort" => Self::Sort,
            "--root" => Self::Root,
            "--exclude" => Self::Exclude,
            _ => return None,
        })
    }

    fn from_short(ch: u8) -> Option<Self> {
        Some(match ch {
            b'e' => Self::Ext,
            b'n' => Self::Limit,
            b's' => Self::Sort,
            _ => return None,
        })
    }
}

fn is_zf_bool_short(ch: u8) -> bool {
    b"hVCipwrfdc0lIu".contains(&ch)
}

/// Canonical check shared with `parse_cli` for whether CLI flag token `arg` consumes the next argument.
fn zf_flag_takes_next(arg: &str) -> bool {
    if arg.starts_with("--") {
        !arg.contains('=') && ZfValFlag::from_long(arg).is_some()
    } else if arg.starts_with('-') && arg.len() > 1 {
        let bytes = arg.as_bytes();
        for j in 1..bytes.len() {
            if ZfValFlag::from_short(bytes[j]).is_some() {
                return j + 1 == bytes.len();
            }
            if !is_zf_bool_short(bytes[j]) {
                return false;
            }
        }
        false
    } else {
        false
    }
}

fn apply_val_flag(opts: &mut CliOpts, exts: &mut Vec<String>, vf: ZfValFlag, flag: &str, v: &str) {
    match vf {
        ZfValFlag::AutoUpdate => opts.mode = Mode::AutoUpdate(v.into()),
        ZfValFlag::Telemetry => opts.mode = Mode::Telemetry(v.into()),
        ZfValFlag::Since => (opts.gain_since, opts.mode) = (Some(v.into()), Mode::Gain),
        ZfValFlag::Days => {
            let d: u32 = parse_flag_num("zf", flag, v);
            (opts.gain_since, opts.mode) = (Some(format!("{d}d")), Mode::Gain);
        }
        ZfValFlag::WatchLimit => opts.mode = Mode::SetWatchLimit(v.into()),
        ZfValFlag::Completions => opts.mode = Mode::Completions(v.into()),
        ZfValFlag::Ext => push_exts(exts, v),
        ZfValFlag::In => {
            let abs = resolve_existing_dir(v).unwrap_or_else(die2);
            opts.filter_parts.push(quoted("in", &abs.to_string_lossy()));
            opts.in_scopes.push(abs);
        }
        ZfValFlag::Within => {
            let within = normalize_changed_within(v);
            opts.filter_parts.push(format!("dm:{within}"));
        }
        ZfValFlag::Limit => {
            (opts.limit, opts.explicit_limit) = (parse_flag_num("zf", flag, v), true);
        }
        ZfValFlag::Offset => opts.offset = parse_flag_num("zf", flag, v),
        ZfValFlag::Sort => opts.sort = Some(parse_sort(v).unwrap_or_else(die2)),
        ZfValFlag::Root => opts.roots.push(PathBuf::from(v)),
        ZfValFlag::Exclude => opts.excludes.push(PathBuf::from(v)),
    }
}

fn parse_cli(args: &[String], allow_subcommands: bool) -> CliOpts {
    let mut opts = CliOpts {
        limit: 50,
        include_hidden: true,
        ..Default::default()
    };

    let apply_common = |opts: &mut CliOpts, ch: u8| -> bool {
        match ch {
            b'h' => print_and_exit(ZF_HELP),
            b'V' => print_and_exit(&format!("zf {}", env!("CARGO_PKG_VERSION"))),
            b'C' => opts.modes.match_case = true,
            b'i' => opts.modes.match_case = false,
            b'p' => opts.modes.match_path = true,
            b'w' => opts.modes.whole_word = true,
            b'r' => opts.modes.regex_mode = true,
            b'f' => opts.filter_parts.push("file:".into()),
            b'd' => opts.filter_parts.push("folder:".into()),
            b'c' => opts.count_only = true,
            b'0' => opts.print0 = true,
            b'l' => opts.long_fmt = true,
            b'I' => opts.skip_ignored = Some(false),
            b'u' => {
                opts.skip_ignored = Some(false);
                opts.include_hidden |= std::mem::replace(&mut opts.unrestricted, true);
            }
            _ => return false,
        }
        true
    };

    let (mut saw_fix, mut saw_upd_check, mut saw_upd_force, mut saw_upd_quiet) =
        (false, false, false, false);
    let (mut after_ddash, mut i) = (false, 0usize);
    let mut cli_exts: Vec<String> = Vec::new();
    while i < args.len() {
        let a = args[i].as_str();
        if after_ddash {
            opts.query_parts.push(args[i].clone());
            i += 1;
            continue;
        }
        if a == "--" {
            after_ddash = true;
            i += 1;
            continue;
        }
        if a.starts_with("--") {
            let (flag, eq_val) = a.split_once('=').map_or((a, None), |(f, v)| (f, Some(v)));
            if let Some(vf) = ZfValFlag::from_long(flag) {
                let v = eq_val.unwrap_or_else(|| require_next(args, &mut i, "zf", flag));
                apply_val_flag(&mut opts, &mut cli_exts, vf, flag, v);
                i += 1;
                continue;
            }
            match flag {
                _ if eq_val.is_some() => die2(format!("option '{flag}' does not take a value")),
                "--reindex" => opts.mode = Mode::Reindex,
                "--status" => opts.mode = Mode::Status,
                "--doctor" => opts.mode = Mode::Doctor,
                "--audit-agents" => opts.mode = Mode::AuditAgents { fix: saw_fix },
                "--fix" => {
                    saw_fix = true;
                    if let Mode::AuditAgents { ref mut fix } = opts.mode {
                        *fix = true;
                    }
                }
                "--unwire-agents" => opts.mode = Mode::UnwireAgents,
                "--update" | "--self-update" => {
                    opts.mode = Mode::Update(self_update::UpdateOpts {
                        check_only: saw_upd_check,
                        force: saw_upd_force,
                        quiet_auto: saw_upd_quiet,
                    });
                }
                "--check" => {
                    saw_upd_check = true;
                    if let Mode::Update(ref mut u) = opts.mode {
                        u.check_only = true;
                    }
                }
                "--force" => {
                    saw_upd_force = true;
                    if let Mode::Update(ref mut u) = opts.mode {
                        u.force = true;
                    }
                }
                "--quiet-auto" => {
                    saw_upd_quiet = true;
                    if let Mode::Update(ref mut u) = opts.mode {
                        u.quiet_auto = true;
                    }
                }
                "--gain" => opts.mode = Mode::Gain,
                "--daemon" => opts.mode = Mode::StartDaemon,
                "--stop-daemon" => opts.mode = Mode::StopDaemon,
                "--gui" => opts.mode = Mode::LaunchGui,
                "--bench" => opts.mode = Mode::Bench,
                "--diacritics" => opts.modes.match_diacritics = true,
                "--skip-ignored" => opts.skip_ignored = Some(true),
                "--csv" => opts.csv = true,
                "--json" => opts.json = true,
                "--jsonl" => opts.jsonl = true,
                "--rel" | "--relative" => opts.relative = true,
                "--summary" => opts.summary = true,
                "--no-hidden" => opts.include_hidden = false,
                "--direct" => opts.direct_mmap = true,
                _ => {
                    let short = match flag {
                        "--help" => b'h',
                        "--version" => b'V',
                        "--case" => b'C',
                        "--ignore-case" => b'i',
                        "--match-path" => b'p',
                        "--whole-word" => b'w',
                        "--regex" => b'r',
                        "--files-only" => b'f',
                        "--dirs-only" => b'd',
                        "--count" => b'c',
                        "--print0" => b'0',
                        "--long" => b'l',
                        "--no-ignore" => b'I',
                        "--unrestricted" => b'u',
                        _ => 0,
                    };
                    if !apply_common(&mut opts, short) {
                        die2::<()>(format!(
                            "unknown option '{a}' (pass '--' before search terms starting with '-')"
                        ));
                    }
                }
            }
            i += 1;
            continue;
        }
        if a.starts_with('-') && a.len() > 1 {
            let bytes = a.as_bytes();
            let mut j = 1usize;
            while j < bytes.len() {
                if apply_common(&mut opts, bytes[j]) {
                    j += 1;
                    continue;
                }
                let flag = format!("-{}", bytes[j] as char);
                if let Some(vf) = ZfValFlag::from_short(bytes[j]) {
                    let v = take_short_opt_val(a, j, args, &mut i, &flag);
                    apply_val_flag(&mut opts, &mut cli_exts, vf, &flag, v);
                    break;
                }
                die2::<()>(format!(
                    "unknown option '{flag}' in '{a}' (pass '--' before search terms starting with '-')"
                ));
            }
            i += 1;
            continue;
        }
        if allow_subcommands && i == 0 && a == "gain" {
            opts.mode = Mode::Gain;
        } else if allow_subcommands && i == 0 && (a == "update" || a == "self-update") {
            opts.mode = Mode::Update(self_update::UpdateOpts {
                check_only: saw_upd_check,
                force: saw_upd_force,
                quiet_auto: saw_upd_quiet,
            });
        } else {
            opts.query_parts.push(args[i].clone());
        }
        i += 1;
    }
    if saw_fix && !matches!(opts.mode, Mode::AuditAgents { .. }) {
        die2::<()>("'--fix' is only valid together with '--audit-agents'");
    }
    if (saw_upd_check || saw_upd_force || saw_upd_quiet) && !matches!(opts.mode, Mode::Update(_)) {
        die2::<()>("'--check' / '--force' are only valid together with '--update'");
    }
    if !cli_exts.is_empty() {
        opts.filter_parts
            .push(format!("ext:{}", cli_exts.join(";")));
    }
    opts
}

fn sibling_or_path_bin(name: &str) -> PathBuf {
    let bin = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    find_sibling_binary(&bin).unwrap_or_else(|| PathBuf::from(name))
}

fn spawn_detached(mut cmd: Command) -> io::Result<Child> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    // `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP`
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x208);
    cmd.spawn()
}

fn next_arg<'a>(args: &'a [String], i: &mut usize, cmd: &str) -> (&'a str, &'a str) {
    let flag = args[*i].as_str();
    (flag, require_next(args, i, cmd, flag))
}

fn next_num<T: FromStr>(args: &[String], i: &mut usize, cmd: &str) -> T {
    let (flag, val) = next_arg(args, i, cmd);
    parse_flag_num(cmd, flag, val)
}

fn bad_input(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn open_cli_mmap() -> io::Result<MmapIndex> {
    zenfind_core::ensure_cli_search_pool();
    MmapIndex::open(&preferred_index_path())
}

fn run_reindex(roots: &[PathBuf]) -> io::Result<()> {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 2);
    }

    let explicit_socket = std::env::var_os("ZENFIND_SOCKET").is_some_and(|v| !v.is_empty());
    if explicit_socket || std::env::var_os("ZENFIND_INDEX").is_none() {
        let mut abs_roots = Vec::with_capacity(roots.len());
        for r in roots {
            let abs = resolve_abs_cwd(&r.to_string_lossy());
            let (kind, reason) = match check_existing_dir(&abs) {
                Ok(()) => {
                    abs_roots.push(abs.to_string_lossy().into_owned());
                    continue;
                }
                Err(true) => (io::ErrorKind::InvalidInput, "is not a directory"),
                Err(false) => (io::ErrorKind::NotFound, "does not exist"),
            };
            return Err(io::Error::new(
                kind,
                format!("root path {reason}: {}", r.display()),
            ));
        }
        let sock = preferred_socket_path();
        let excludes: Vec<String> = std::env::var_os("ZENFIND_EXCLUDE")
            .as_deref()
            .into_iter()
            .flat_map(std::env::split_paths)
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| resolve_abs_path(&p).to_string_lossy().into_owned())
            .collect();
        let req = Request::Reindex {
            roots: abs_roots,
            excludes,
        };
        let retry_deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match send_request(&sock, &req, Duration::from_secs(2)) {
                Ok(Response::Ack(msg)) if msg == "reindex already in progress" => {
                    if Instant::now() < retry_deadline {
                        std::thread::sleep(Duration::from_millis(25));
                        continue;
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "daemon reindex already in progress after 15s; retry once `zf --status` shows idle",
                    ));
                }
                Ok(Response::Ack(msg)) => {
                    return write_line_safe(&format!(
                        "Triggered live daemon reindex: {msg}\nRun `zf --status` to monitor progress."
                    ));
                }
                Ok(Response::Error(err)) => return Err(io::Error::other(err)),
                _ => break,
            }
        }
    }

    zenfind_core::configure_thread_pool(if zenfind_core::is_low_ram_host() {
        8
    } else {
        16
    });
    let dest = user_index_path();
    let t0 = Instant::now();
    let scanned = scan_roots_logged(roots, Duration::from_secs(2), |files, dirs, rate, secs| {
        format!(
            "Indexing... {} files, {} folders ({}/s, {secs:.1}s)",
            format_count(files),
            format_count(dirs),
            format_count(rate),
        )
    })?;
    let scan_secs = t0.elapsed().as_secs_f64();
    let t1 = Instant::now();
    let idx = build_and_write_index(scanned, &dest)?;
    let build_secs = t1.elapsed().as_secs_f64();

    let mut msg = format!(
        "Indexed {} entries ({} folders) across {} root(s) in {:.2}s scan + {:.2}s build\nIndex file: {} ({})\n",
        format_count(idx.entry_count() as u64),
        format_count(idx.header().dir_count as u64),
        idx.roots.len(),
        scan_secs,
        build_secs,
        idx.path.display(),
        format_bytes(idx.file_size_bytes()),
    );
    append_roots(&mut msg, "  - ", "backend: ", &idx.roots);
    write_line_safe(msg.trim_end_matches('\n'))
}

fn append_watcher_limit_details(
    out: &mut String,
    cap_label: &str,
    tip_label: &str,
    w: &WatcherInfo,
) {
    let src = if w.watch_limit_source.is_empty() {
        "auto"
    } else {
        w.watch_limit_source.as_str()
    };
    if w.watch_cap > 0 || !w.watch_limit_source.is_empty() || w.kernel_max_watches > 0 {
        let kmax = if w.kernel_max_watches > 0 {
            format!(
                ", kernel max: {}",
                format_count(w.kernel_max_watches as u64)
            )
        } else {
            String::new()
        };
        if w.watch_cap > 0 {
            let _ = writeln!(
                out,
                "  {cap_label}{} (source: {src}{kmax})",
                format_count(w.watch_cap as u64)
            );
        } else {
            let _ = writeln!(out, "  {cap_label}source: {src}{kmax}");
        }
    }
    if w.watch_cap_hit {
        let _ = writeln!(
            out,
            "  {tip_label}raise or tune live folder cap via `zf --watch-limit <auto|1.8m|2.5m|max>`"
        );
    }
}

fn append_roots(s: &mut String, indent: &str, pfx: &str, roots: &[RootMeta]) {
    for r in roots {
        let _ = writeln!(
            s,
            "{indent}{} ({}, {pfx}{})",
            r.path, r.fstype, r.scan_backend
        );
    }
}

fn format_daemon_rss(anon_rss_kib: u64, rss_kib: u64) -> String {
    if anon_rss_kib > 0 && rss_kib > anon_rss_kib {
        format!(
            "{} heap ({} with index cache)",
            format_bytes(anon_rss_kib * 1024),
            format_bytes(rss_kib * 1024)
        )
    } else {
        format_bytes(rss_kib * 1024)
    }
}

fn run_status(json: bool) -> io::Result<()> {
    let sock = preferred_socket_path();
    if let Some(st) = query_daemon_status(&sock, Duration::from_secs(2)) {
        if json {
            return write_json_pretty!(&st);
        }
        let state = if st.watcher.active {
            "active"
        } else {
            "inactive"
        };
        let live_note = if st.live_delta_entries > 0 || st.live_events_total > 0 {
            format!(
                "{} pending live changes, {} events",
                format_count(st.live_delta_entries as u64),
                format_count(st.live_events_total)
            )
        } else {
            "0 live changes".into()
        };
        let mut s = format!(
            "ZenFind Status (daemon PID {})\n  Index:      {} ({})\n  Entries:    {} total ({} folders, {live_note})\n  Watcher:    {} ({state})\n  Coverage:   {}\n",
            st.pid,
            st.index_path,
            format_bytes(st.index_bytes),
            format_count(st.entry_count),
            format_count(st.dir_count),
            st.watcher.mode,
            st.watcher.coverage(st.dir_count),
        );
        append_watcher_limit_details(&mut s, "Watch cap:  ", "Watch tip:  ", &st.watcher);
        if st.indexing_in_progress {
            s.push_str("  Rescan:     running now\n");
        }
        let rss_str = format_daemon_rss(st.anon_rss_kib, st.rss_kib);
        let _ = writeln!(
            s,
            "  SIMD Tier:  {}\n  Daemon RSS: {rss_str}\n  Built:      {}\n  Roots:",
            st.simd_tier,
            format_timestamp(st.built_unix_sec),
        );
        append_roots(&mut s, "    - ", "", &st.roots);
        return write_line_safe(s.trim_end_matches('\n'));
    }

    let idx_path = preferred_index_path();
    if !idx_path.exists() {
        if json {
            return write_json_pretty!(&serde_json::json!({
                "daemon_online": false,
                "index_exists": false,
                "index_path": idx_path.to_string_lossy(),
                "simd_tier": detect_simd_tier().name(),
            }));
        }
        return write_line_safe("ZenFind has no index yet. Run `zf --reindex` to build it.");
    }
    let idx = MmapIndex::open(&idx_path)?;
    if json {
        return write_json_pretty!(&serde_json::json!({
            "daemon_online": false,
            "index_exists": true,
            "index_path": idx.path.to_string_lossy(),
            "index_bytes": idx.file_size_bytes(),
            "entry_count": idx.entry_count(),
            "dir_count": idx.header().dir_count,
            "simd_tier": detect_simd_tier().name(),
            "built_unix_sec": idx.header().built_unix_sec,
            "roots": idx.roots,
        }));
    }
    let mut s = format!(
        "ZenFind Status (daemon offline — direct mmap mode)\n  Index:     {} ({})\n  Entries:   {} total ({} folders)\n  SIMD Tier: {}\n  Built:     {}\n",
        idx.path.display(),
        format_bytes(idx.file_size_bytes()),
        format_count(idx.entry_count() as u64),
        format_count(idx.header().dir_count as u64),
        detect_simd_tier().name(),
        format_timestamp(idx.header().built_unix_sec),
    );
    append_roots(&mut s, "    - ", "", &idx.roots);
    write_line_safe(s.trim_end_matches('\n'))
}

fn has_btrfs_subvolume_root() -> bool {
    let Ok(raw) = std::fs::read("/proc/self/mountinfo") else {
        return false;
    };
    let info = String::from_utf8_lossy(&raw);
    info.lines().any(|line| {
        let Some((left, right)) = line.split_once(" - ") else {
            return false;
        };
        let lf: Vec<&str> = left.split_whitespace().collect();
        lf.len() >= 5
            && right.split_whitespace().next() == Some("btrfs")
            && matches!(lf[4], "/" | "/home")
            && lf[3] != "/"
    })
}

fn run_doctor() -> io::Result<()> {
    let mut s = String::new();
    let _ = writeln!(s, "ZenFind Doctor ({})", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(s, "  SIMD tier:       {}", detect_simd_tier().name());
    let ram_mib = zenfind_core::system_ram_mib();
    let default_cap = user_watch_cap_for_ram(usize::MAX, ram_mib, None);
    let ram_profile = if zenfind_core::is_low_ram_host() {
        format!(
            "low-RAM profile (48 MiB soft-cap, {} default watch cap)",
            format_count(default_cap as u64)
        )
    } else {
        "standard workstation profile (hot lookup tables pinned)".to_string()
    };
    let _ = writeln!(
        s,
        "  Host memory:     {} ({ram_profile})",
        format_bytes((ram_mib as u64) * 1024 * 1024)
    );
    let sock = preferred_socket_path();
    if let Some(st) = query_daemon_status(&sock, Duration::from_secs(2)) {
        let rss_str = format_daemon_rss(st.anon_rss_kib, st.rss_kib);
        let deltas = format_count(st.live_delta_entries as u64);
        let _ = writeln!(
            s,
            "  Daemon:          OK (PID {}, {rss_str}, {deltas} live changes, watcher: {})\n  Live coverage:   {}",
            st.pid,
            st.watcher.mode,
            st.watcher.coverage(st.dir_count),
        );
        append_watcher_limit_details(
            &mut s,
            "Watch limit:     ",
            "Watch limit tip: ",
            &st.watcher,
        );
        if st.watcher.mode.starts_with("inotify")
            && !has_btrfs_subvolume_root()
            && (st.watcher.watch_cap_hit || st.dir_count > 500_000)
        {
            s.push_str("  Whole-drive tip: `scripts/install.sh --enable-fanotify` upgrades ext4/XFS user mode to 1 watch/drive\n");
        }
    } else {
        let _ = writeln!(
            s,
            "  Daemon:          OFFLINE ({} — start with `zf --daemon`)",
            sock.display()
        );
    }
    let idx_path = preferred_index_path();
    let idx_disp = idx_path.display();
    let mut index_err: Option<String> = None;
    match MmapIndex::open(&idx_path) {
        Ok(idx) => {
            if !idx.verify_body_checksum() {
                let _ = writeln!(
                    s,
                    "  Index file:      CORRUPT ({idx_disp} — body checksum mismatch; run `zf --reindex`)"
                );
                index_err = Some(format!(
                    "index body checksum mismatch ({idx_disp}); run `zf --reindex`"
                ));
            } else if !idx.has_embedded_name_tables() {
                let _ = writeln!(
                    s,
                    "  Index file:      INCOMPLETE ({idx_disp} — missing embedded lookup tables; run `zf --reindex`)"
                );
                index_err = Some(format!(
                    "index missing embedded lookup tables ({idx_disp}); run `zf --reindex`"
                ));
            } else {
                let entries = format_count(idx.entry_count() as u64);
                let bytes = idx.file_size_bytes();
                let _ = writeln!(
                    s,
                    "  Index file:      OK (embedded tables verified, {idx_disp}, {entries} entries, {})",
                    format_bytes(bytes)
                );
            }
        }
        Err(e) => {
            let _ = writeln!(
                s,
                "  Index file:      MISSING/INVALID ({idx_disp} — {e}; run `zf --reindex`)"
            );
            index_err = Some(format!("index missing or invalid ({idx_disp}): {e}"));
        }
    }
    match find_zengrep_binary() {
        Some((p, label)) => {
            let _ = writeln!(s, "  Content search:  OK ({label} at {})", p.display());
        }
        None => s.push_str(
            "  Content search:  NOT INSTALLED (install `zrg` / ZenGrep or `rg` / ripgrep for `content:` search)\n",
        ),
    }
    let auto_upd = if zenfind_core::autoupdate::is_autoupdate_enabled() {
        "enabled (24h background GitHub Release check)"
    } else {
        "disabled (run `zf --auto-update on` or `zf --update`)"
    };
    let _ = writeln!(s, "  Auto-update:     {auto_upd}");
    let kmax = read_kernel_max_watches();
    if cfg!(target_os = "linux") && kmax > 0 {
        let saved = load_saved_watch_limit().unwrap_or_else(|| "auto".into());
        let _ = writeln!(
            s,
            "  inotify limit:   {} max_user_watches (configured source: {saved})",
            format_count(kmax as u64)
        );
    }
    write_line_safe(s.trim_end_matches('\n'))?;
    if let Some(diag) = index_err {
        return Err(io::Error::new(io::ErrorKind::InvalidData, diag));
    }
    Ok(())
}

fn run_set_watch_limit(spec: &str) -> io::Result<()> {
    let parsed = parse_watch_limit_spec(spec).unwrap_or_else(die2);
    save_watch_limit_spec(spec)?;
    let req = Request::SetWatchLimit {
        spec: spec.to_string(),
    };
    match send_request(&preferred_socket_path(), &req, Duration::from_secs(5)) {
        Ok(Response::Ack(msg)) => write_line_safe(&msg),
        Ok(Response::Error(e)) => {
            eprintln!("zf error: {e}");
            std::process::exit(1);
        }
        Ok(_) => Ok(()),
        Err(_) => {
            let eff = resolve_watch_cap(
                read_kernel_max_watches(),
                zenfind_core::system_ram_mib(),
                parsed,
            );
            write_line_safe(&format!(
                "Saved watch limit '{}' ({} folders); will take effect next time zenfindd starts.",
                spec.trim(),
                format_count(eff as u64)
            ))
        }
    }
}

fn resolve_abs_path(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().map_or_else(|_| p.to_path_buf(), |cwd| cwd.join(p))
    };
    std::fs::canonicalize(&abs).unwrap_or(abs)
}

fn apply_cli_excludes_env(excludes: &[PathBuf]) -> io::Result<()> {
    if excludes.is_empty() {
        return Ok(());
    }
    let resolved: Vec<PathBuf> = excludes.iter().map(|ex| resolve_abs_path(ex)).collect();
    zenfind_core::scanner::set_cli_excludes(&resolved);
    let mut paths: Vec<PathBuf> = std::env::var_os("ZENFIND_EXCLUDE")
        .as_deref()
        .into_iter()
        .flat_map(std::env::split_paths)
        .filter(|p| !p.as_os_str().is_empty())
        .collect();
    for abs in resolved {
        if !paths.contains(&abs) {
            paths.push(abs);
        }
    }
    let joined = std::env::join_paths(&paths).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid --exclude / ZENFIND_EXCLUDE path list: {e}"),
        )
    })?;
    // Called on the single CLI thread before spawning workers or child processes.
    unsafe { std::env::set_var("ZENFIND_EXCLUDE", joined) };
    Ok(())
}

fn start_daemon(roots: &[PathBuf], excludes: &[PathBuf]) -> io::Result<()> {
    let sock = preferred_socket_path();
    if query_daemon_status(&sock, Duration::from_millis(500)).is_some() {
        return write_line_safe(&format!(
            "zenfindd is already running on {}",
            sock.display()
        ));
    }
    let daemon_bin = sibling_or_path_bin("zenfindd");
    let mut cmd = Command::new(&daemon_bin);
    for r in roots {
        cmd.arg("--root").arg(r);
    }
    for ex in excludes {
        cmd.arg("--exclude").arg(resolve_abs_path(ex));
    }
    let mut child = spawn_detached(cmd)?;
    let pid = child.id();
    let deadline = Instant::now() + Duration::from_millis(400);
    loop {
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                return Err(io::Error::other(format!(
                    "zenfindd exited immediately ({status})"
                )));
            }
            break;
        }
        let cur_sock = preferred_socket_path();
        if cur_sock.exists() && query_daemon_status(&cur_sock, Duration::from_millis(50)).is_some()
        {
            break;
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    write_line_safe(&format!("Started zenfindd (PID {pid})"))
}

fn stop_daemon() -> io::Result<()> {
    let sock = preferred_socket_path();
    match send_request(&sock, &Request::Shutdown, Duration::from_secs(2)) {
        Ok(Response::Ack(msg)) => write_line_safe(&format!("zenfindd: {msg}"))?,
        Ok(Response::Error(err)) => eprintln!("zenfindd error: {err}"),
        Err(_) => write_line_safe("zenfindd is not running.")?,
        _ => {}
    }
    Ok(())
}

fn launch_gui(query: &str) -> io::Result<()> {
    let mut cmd = Command::new(sibling_or_path_bin("zenfind-ui"));
    if !query.is_empty() {
        cmd.arg("--query").arg(query);
    }
    spawn_detached(cmd).map(|_| ())
}

fn run_bench() -> io::Result<()> {
    if !preferred_index_path().exists() {
        eprintln!("No index found. Run `zf --reindex` first.");
        std::process::exit(1);
    }
    let idx = open_cli_mmap()?;
    let queries = [
        ("rare literal", "zengrep"),
        ("multi-word AND", "cargo toml"),
        ("ext inverted index", "*.rs"),
        ("ext + size (>1MB)", "*.pdf size:>1mb"),
        ("rare ext (*.typ)", "*.typ"),
        ("child:Cargo.toml", "child:Cargo.toml"),
        ("path: dir-interval", "path:src *.rs"),
        ("recent files (7d)", "dm:week"),
    ];

    write_line_safe(&format!(
        "ZenFind Benchmark — {} entries ({}) · SIMD: {}",
        format_count(idx.entry_count() as u64),
        format_bytes(idx.file_size_bytes()),
        detect_simd_tier().name(),
    ))?;
    let def = SearchOptions::default();
    let _ = execute_mmap_search(&idx, &ParsedQuery::parse("cargo"), &def);

    let opts = SearchOptions { limit: 50, ..def };
    for (label, q) in queries {
        let parsed = ParsedQuery::parse(q);
        let mut times = [0u64; 5];
        let mut total_matches = 0;
        for slot in &mut times {
            let r = execute_mmap_search(&idx, &parsed, &opts);
            *slot = r.elapsed_us;
            total_matches = r.total_matches;
        }
        times.sort_unstable();
        idx.release_cold_pages();
        write_line_safe(&format!(
            "  {:<22} {:<28} {:>10} matches   {:>6.2} ms median",
            label,
            format!("`{q}`"),
            format_count(total_matches),
            times[2] as f64 / 1000.0
        ))?;
    }
    write_line_safe(&format!(
        "  Client RSS:      {} live after cold-page trim (peak HWM {})",
        format_bytes(current_rss_kib() * 1024),
        format_bytes(current_hwm_kib() * 1024),
    ))
}

fn compose_cli_query(opts: &CliOpts) -> (String, QueryModes) {
    let raw = opts.query_parts.join(" ");
    let mut modes = opts.modes;
    let user_q = if modes.regex_mode && (raw.trim().is_empty() || !opts.filter_parts.is_empty()) {
        modes.regex_mode = false;
        match raw.trim() {
            "" => String::new(),
            t => quoted("regex", t),
        }
    } else {
        raw
    };
    let refs: Vec<&str> = opts.filter_parts.iter().map(String::as_str).collect();
    (compose_filtered_query(&user_q, &refs), modes)
}

#[inline]
fn query_may_have_content(raw_query: &str, modes: QueryModes) -> bool {
    let b = raw_query.as_bytes();
    !modes.regex_mode
        && (b.windows(8).any(|w| w.eq_ignore_ascii_case(b"content:"))
            || b.windows(4).any(|w| w.eq_ignore_ascii_case(b"zrg:")))
}

fn collect_search_in_scopes(opts: &CliOpts) -> Vec<PathBuf> {
    let mut scopes = opts.in_scopes.clone();
    if opts.modes.regex_mode {
        return scopes;
    }
    for part in &opts.query_parts {
        let mut rest = part.as_str();
        while let Some(pos) = rest.to_ascii_lowercase().find("in:") {
            let prev_ok =
                pos == 0 || matches!(rest.as_bytes()[pos - 1], b' ' | b'\t' | b'<' | b'(' | b'|');
            rest = &rest[pos + 3..];
            if !prev_ok {
                continue;
            }
            let raw_dir = if let Some(q) = rest.strip_prefix('"') {
                let end = q.find('"').unwrap_or(q.len());
                let s = &q[..end];
                rest = &q[(end + usize::from(end < q.len()))..];
                s
            } else {
                let end = rest
                    .find(|c: char| c.is_whitespace() || matches!(c, '>' | ')' | '|'))
                    .unwrap_or(rest.len());
                let s = &rest[..end];
                rest = &rest[end..];
                s
            };
            let trimmed = raw_dir.trim();
            if trimmed.is_empty() {
                continue;
            }
            let expanded = if let Some(sub) = trimmed.strip_prefix("~/") {
                match zenfind_core::paths::home_dir() {
                    Some(h) => h.join(sub).to_string_lossy().into_owned(),
                    None => continue,
                }
            } else if trimmed == "~" {
                match zenfind_core::paths::home_dir() {
                    Some(h) => h.to_string_lossy().into_owned(),
                    None => continue,
                }
            } else {
                trimmed.to_string()
            };
            let abs = resolve_abs_cwd(&expanded);
            if !scopes.contains(&abs) {
                scopes.push(abs);
            }
        }
    }
    scopes
}

/// The engine gives up on a content search after 15 seconds and still answers with what it found, so
/// waiting less than that would throw the answer away and search all over again.
const CONTENT_TIMEOUT: Duration = Duration::from_secs(20);

/// Search file contents and return a `grep`-style exit code: 0 for a hit, 1 when everything was
/// searched without one, 2 when a cap stopped the search before any hit (absence was not proven).
fn run_content_search(
    opts: &CliOpts,
    raw_query: &str,
    eff_modes: QueryModes,
    parsed: &ParsedQuery,
    content_pat: &str,
) -> io::Result<i32> {
    let unbounded = (opts.count_only && !opts.explicit_limit) || opts.limit == 0;
    let max_hits = if unbounded || (opts.files_with_matches && !opts.explicit_limit) {
        100_000
    } else {
        opts.limit.max(1)
    };
    let per_file = if opts.files_with_matches {
        1
    } else if unbounded || opts.explicit_limit {
        max_hits
    } else {
        5
    };
    let candidate_cap = if opts.count_only { 2_000 } else { 1_000 };
    // Build output is newer than the sources, so it would use up the cap before they are reached.
    let skip_ignored = opts.skip_ignored.unwrap_or(true);
    let sock = preferred_socket_path();
    let req = Request::ContentSearch {
        query: raw_query.to_string(),
        modes: eff_modes,
        pattern: content_pat.to_string(),
        case_sensitive: parsed.modes.match_case,
        max_files: candidate_cap,
        max_hits,
        max_hits_per_file: Some(per_file),
        include_hidden: opts.include_hidden,
        skip_ignored,
    };
    let is_timeout = |k| {
        matches!(
            k,
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::UnexpectedEof
        )
    };
    let content_res = (!opts.direct_mmap)
        .then(|| match send_request(&sock, &req, CONTENT_TIMEOUT) {
            Ok(Response::Content(c)) => Some(c),
            Err(e) if sock.exists() && is_timeout(e.kind()) => {
                eprintln!(
                    "zf: zenfindd content request timed out ({e}); falling back to offline index"
                );
                None
            }
            _ => None,
        })
        .flatten();

    let tag = if content_res.is_some() {
        "daemon_content"
    } else {
        "direct_content"
    };
    let res = match content_res {
        Some(c) => c,
        None => {
            let idx = open_cli_mmap()?;
            search_indexed_contents(
                &idx,
                None,
                parsed,
                content_pat,
                parsed.modes.match_case,
                opts.include_hidden,
                skip_ignored,
                candidate_cap,
                per_file,
                max_hits,
            )?
        }
    };
    record_event("zf", tag, res.elapsed_us, res.hits.len() as u64);
    if res.searched_files == 0 {
        // No file reached the engine, so nothing has checked the pattern yet. This build of `regex`
        // lacks some Unicode tables that `zrg`/`rg` have; those errors do not make a pattern invalid.
        if let Err(regex::Error::Syntax(msg)) = regex::bytes::Regex::new(content_pat)
            && !msg.contains("Unicode")
        {
            return Err(bad_input(format!("invalid regex: {msg}")));
        }
        // `grep PATTERN DIR` habit: here a bare term filters file names, so a folder never matches.
        if let Some(term) = opts.query_parts.iter().find(|t| {
            !t.starts_with(['-', '!'])
                && !t.contains(':')
                && (t.contains('/') || Path::new(t.as_str()).is_dir())
        }) {
            eprintln!(
                "zf: 0 files matched the filename query '{term}'; to search inside that folder use --in {term}"
            );
            return Ok(2);
        }
        let scopes = collect_search_in_scopes(opts);
        warn_if_unindexed("zf", &scopes);
    }
    let eff_truncated = if opts.files_with_matches {
        res.files_truncated
    } else {
        res.truncated
    };
    let exit_code = match (res.hits.is_empty(), eff_truncated) {
        (false, _) => 0,
        (true, false) => 1,
        (true, true) => 2,
    };

    if opts.count_only {
        if res.truncated {
            eprintln!(
                "zf note: content search capped at {} candidate files ({} hits counted); narrow filename or folder filters for exact exhaustive counts",
                res.searched_files,
                res.hits.len()
            );
        }
        return write_line_safe(&res.hits.len().to_string()).map(|()| exit_code);
    }
    if opts.json {
        return write_json_pretty!(&res).map(|()| exit_code);
    }
    let cap_note = if !eff_truncated {
        ""
    } else if res.searched_files >= candidate_cap || res.hits.is_empty() {
        " [capped at 1,000 candidate files — narrow filename or folder filters]"
    } else {
        " [capped — pass -n N for more matches]"
    };
    let escape_tty = !opts.print0 && io::stdout().is_terminal();
    if opts.files_with_matches {
        write_buffered_stdout(|out| {
            let mut last_path = "";
            for hit in &res.hits {
                if hit.path == last_path {
                    continue;
                }
                last_path = &hit.path;
                if opts.print0 {
                    out.write_all(hit.path.as_bytes())?;
                    out.write_all(b"\0")?;
                } else {
                    writeln!(out, "{}", maybe_escape_tty(&hit.path, escape_tty))?;
                }
            }
            Ok(())
        })?;
        if eff_truncated {
            eprintln!("zf note: content search{cap_note}");
        }
        return Ok(exit_code);
    }
    write_buffered_stdout(|out| {
        for hit in &res.hits {
            if opts.jsonl {
                write_jsonl_line!(out, hit)?;
            } else if opts.print0 {
                out.write_all(hit.path.as_bytes())?;
                out.write_all(b"\0")?;
            } else {
                let (p, l) = (
                    maybe_escape_tty(&hit.path, escape_tty),
                    maybe_escape_tty(&hit.line_text, escape_tty),
                );
                writeln!(out, "{p}:{}: {l}", hit.line_number)?;
            }
        }
        Ok(())
    })?;
    eprintln!(
        "({} content hits across {} searched / {} matched files via {} in {:.2} ms{cap_note})",
        res.hits.len(),
        res.searched_files,
        res.matched_files,
        res.engine,
        res.elapsed_us as f64 / 1000.0
    );
    Ok(exit_code)
}

/// Run a search and return the process exit code. A filename search is 0 even without matches;
/// a content search follows `grep` (see [`run_content_search`]).
fn run_search(opts: &CliOpts) -> io::Result<i32> {
    let (raw_query, eff_modes) = compose_cli_query(opts);
    // Only parse/compile regexes client-side when bypassing the daemon (`--direct`) or when the
    // query may specify `content:`/`zrg:` — normal daemon searches compile once in `zenfindd`.
    let pre_parsed = if opts.direct_mmap || query_may_have_content(&raw_query, eff_modes) {
        let pq = ParsedQuery::parse_with_modes(&raw_query, eff_modes);
        if let Some(err) = pq.error {
            return Err(bad_input(err));
        }
        Some(pq)
    } else {
        None
    };

    if let Some((parsed, content_pat)) = pre_parsed
        .as_ref()
        .and_then(|pq| pq.content_pattern.as_deref().map(|cp| (pq, cp)))
    {
        return run_content_search(opts, &raw_query, eff_modes, parsed, content_pat);
    }

    let search_opts = SearchOptions {
        sort: opts.sort.unwrap_or(SortBy::Relevance),
        limit: if opts.count_only {
            0
        } else if opts.limit == 0 {
            usize::MAX / 2
        } else {
            opts.limit
        },
        offset: opts.offset,
        include_hidden: opts.include_hidden,
        skip_ignored: opts.skip_ignored.unwrap_or(false),
    };

    let rel_prefix = opts
        .relative
        .then(|| {
            std::env::current_dir()
                .ok()
                .map(|c| dir_slash_prefix(&zenfind_core::paths::canonicalize(&c).unwrap_or(c)))
        })
        .flatten();

    let finish_search = |tag: &str, ok: bool, shown: u64, total: u64, us: u64| {
        record_event("zf", tag, us, total);
        if ok && opts.summary {
            eprintln!(
                "[zenfind] showing {} of {} matches in {:.2} ms",
                format_count(shown),
                format_count(total),
                us as f64 / 1000.0
            );
        }
    };

    let warn_empty_scope = |total: u64| {
        if total == 0 {
            let scopes = collect_search_in_scopes(opts);
            warn_if_unindexed("zf", &scopes);
        }
    };

    let direct = match pre_parsed.as_ref().filter(|_| opts.direct_mmap) {
        Some(parsed) => Some((open_cli_mmap()?, parsed)),
        None => None,
    };

    if !(opts.json || opts.jsonl || opts.csv || opts.long_fmt) {
        let client_t0 = Instant::now();
        let (resp, tag) = match direct {
            Some((ref idx, parsed)) => (
                Listing::of_index(
                    idx,
                    parsed,
                    &search_opts,
                    Encoding::Paths { dir_slash: false },
                )
                .into(),
                "direct_paths",
            ),
            None => {
                let resp = query_raw_paths_or_local(&raw_query, eff_modes, &search_opts)?;
                let tag = resp.mode("daemon_paths", "offline_paths");
                (resp, tag)
            }
        };
        warn_empty_scope(resp.total_matches);
        if opts.count_only {
            let res = write_line_safe(&resp.total_matches.to_string());
            let wall_us = (client_t0.elapsed().as_micros() as u64).max(resp.elapsed_us);
            record_event("zf", tag, wall_us, resp.total_matches);
            return res.map(|()| 0);
        }
        let ok = write_raw_paths(
            resp.chunks,
            rel_prefix.as_deref().map(str::as_bytes),
            opts.print0,
        )?;
        let wall_us = (client_t0.elapsed().as_micros() as u64).max(resp.elapsed_us);
        finish_search(tag, ok, resp.count as u64, resp.total_matches, wall_us);
        return Ok(0);
    }

    let client_t0 = Instant::now();
    let (resp, tag): (RawStream, _) = match direct {
        Some((ref idx, parsed)) => (
            Listing::of_index(idx, parsed, &search_opts, Encoding::Hits).into(),
            "direct_query",
        ),
        None => {
            let resp = query_raw_hits_or_local(&raw_query, eff_modes, &search_opts)?;
            let tag = resp.mode("daemon_query", "offline_query");
            (resp, tag)
        }
    };
    let (shown, total, daemon_us) = (resp.count as u64, resp.total_matches, resp.elapsed_us);
    warn_empty_scope(total);
    if opts.json {
        let res = write_streaming_json(resp);
        let wall_us = (client_t0.elapsed().as_micros() as u64).max(daemon_us);
        record_event("zf", tag, wall_us, total);
        return res.map(|()| 0);
    }
    let ok = write_rich_hits(resp.chunks, rel_prefix.as_deref(), opts.jsonl, opts.csv)?;
    let wall_us = (client_t0.elapsed().as_micros() as u64).max(daemon_us);
    finish_search(tag, ok, shown, total, wall_us);
    Ok(0)
}

fn run_tree_subcommand(args: &[String]) -> io::Result<()> {
    let mut target = resolve_abs_cwd(".");
    let (mut max_depth, mut max_entries) = (3usize, 500usize);
    let (mut include_hidden, mut skip_ignored) = (false, true);
    let (mut dirs_only, mut show_sizes, mut allow_root) = (false, false, false);

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                return write_line_safe(
                    "zf tree [PATH] [-L depth] [-a] [-I] [-d] [--sizes] [-n max] [--allow-root]\n\n\
                     Instant zero-disk-I/O cached directory tree (auto-skips .git, node_modules, target, .venv).",
                );
            }
            "-L" | "--level" => {
                max_depth = next_num::<usize>(args, &mut i, "zf tree").clamp(1, 20);
            }
            "-a" | "--all" => include_hidden = true,
            "-I" | "--no-ignore" => skip_ignored = false,
            "-d" | "--dirs-only" => dirs_only = true,
            "--sizes" => show_sizes = true,
            "--allow-root" => allow_root = true,
            "-n" | "--max-entries" => {
                max_entries = next_num::<usize>(args, &mut i, "zf tree").clamp(1, 50_000);
            }
            p if !p.starts_with('-') => target = resolve_existing_dir(p).map_err(bad_input)?,
            other => return Err(bad_input(format!("unknown option: {other}"))),
        }
        i += 1;
    }

    if is_umbrella_canon_root(&target) && !allow_root {
        max_depth = max_depth.min(2);
        max_entries = max_entries.min(250);
        eprintln!(
            "[zenfind guard] capped `zf tree` on `{}` to depth {max_depth} / {max_entries} entries (pass --allow-root to expand)",
            target.display()
        );
    }

    let wall_t0 = Instant::now();
    let ((rendered, dirs, files, truncated, elapsed_us), is_daemon) =
        zenfind_core::protocol::tree_daemon_or_local_with_source(
            &target.to_string_lossy(),
            max_depth,
            include_hidden,
            skip_ignored,
            dirs_only,
            show_sizes,
            max_entries,
        )?;
    record_event(
        "zf",
        if is_daemon {
            "daemon_tree"
        } else {
            "offline_tree"
        },
        wall_t0.elapsed().as_micros() as u64,
        (dirs as u64).saturating_add(files as u64),
    );

    write_tty_safe_str(&rendered)?;
    if truncated {
        eprintln!(
            "[zenfind tree] capped at {max_entries} entries (pass -n N or -L depth to adjust)"
        );
    }
    write_line_safe(&format!(
        "\n{dirs} directories, {files} files (cached in {:.2} ms)",
        elapsed_us as f64 / 1000.0
    ))
}

fn run_stats_subcommand(args: &[String]) -> io::Result<()> {
    let mut target = resolve_abs_cwd(".");
    let (mut include_hidden, mut skip_ignored, mut json) = (false, true, false);
    let mut top_n = 10usize;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                return write_line_safe(
                    "zf stats [PATH] [-n top] [-a] [-I] [--json]  (alias: `zf du`)\n\n\
                     Instant zero-disk-I/O directory X-ray: totals, top subdirectories by size,\n\
                     top extensions by file count/bytes, largest files, and newest files.",
                );
            }
            "-a" | "--all" => include_hidden = true,
            "-I" | "--no-ignore" => skip_ignored = false,
            "--json" => json = true,
            "-n" | "--top" => top_n = next_num::<usize>(args, &mut i, "zf stats").clamp(1, 100),
            p if !p.starts_with('-') => target = resolve_existing_dir(p).map_err(bad_input)?,
            other => return Err(bad_input(format!("unknown option: {other}"))),
        }
        i += 1;
    }

    let wall_t0 = Instant::now();
    let (st, is_daemon) = zenfind_core::protocol::stats_daemon_or_local_with_source(
        &target.to_string_lossy(),
        include_hidden,
        skip_ignored,
        top_n,
    )?;
    record_event(
        "zf",
        if is_daemon {
            "daemon_stats"
        } else {
            "offline_stats"
        },
        wall_t0.elapsed().as_micros() as u64,
        st.total_files,
    );
    if json {
        return write_json_pretty!(&st);
    }

    let prefix = dir_slash_prefix(Path::new(&st.path));
    let scope_note = if st.skipped_ignored {
        "skipping ignored caches; pass -I for all"
    } else {
        "including ignored caches"
    };
    let mut out = String::with_capacity(2048);
    let _ = writeln!(
        out,
        "{}  —  {} files, {} folders, {}  ({:.2} ms, {scope_note})",
        st.path,
        format_count(st.total_files),
        format_count(st.total_dirs),
        format_bytes(st.total_bytes),
        st.elapsed_us as f64 / 1000.0
    );

    if !st.top_subdirs.is_empty() {
        out.push_str("\nTop Subdirectories:\n");
        let denom = st.total_bytes.max(1) as f64;
        for s in &st.top_subdirs {
            let pct = if st.total_bytes > 0 {
                (s.bytes as f64 * 100.0) / denom
            } else {
                0.0
            };
            let (sz, fc) = (format_bytes(s.bytes), format_count(s.files));
            let _ = writeln!(out, "  {sz:>9} ({pct:>4.1}%)  {fc:>8} files  {}/", s.name);
        }
    }

    if !st.top_extensions.is_empty() {
        out.push_str("\nTop Extensions:\n");
        for e in &st.top_extensions {
            let (fc, sz) = (format_count(e.files), format_bytes(e.bytes));
            let _ = writeln!(out, "  {:>12}  {fc:>9} files  {sz:>9}", e.ext);
        }
    }

    fn rel_disp<'a>(p: &'a str, prefix: &str) -> &'a str {
        p.strip_prefix(prefix).unwrap_or(p)
    }
    if !st.largest_files.is_empty() {
        out.push_str("\nLargest Files:\n");
        for f in st.largest_files.iter().take(5.min(top_n)) {
            let _ = writeln!(
                out,
                "  {:>9}  {}",
                format_bytes(f.size),
                rel_disp(&f.path, &prefix)
            );
        }
    }

    if !st.newest_files.is_empty() {
        out.push_str("\nRecently Modified:\n");
        for f in st.newest_files.iter().take(5.min(top_n)) {
            let (age, sz) = (format_relative_age(f.mtime_sec), format_bytes(f.size));
            let _ = writeln!(out, "  {age:>8}  {sz:>9}  {}", rel_disp(&f.path, &prefix));
        }
    }

    write_tty_safe_str(&out)
}

fn run_recent_subcommand(args: &[String]) -> io::Result<()> {
    let mut target: Option<PathBuf> = None;
    let mut limit = 25usize;
    let mut within = "24h".to_string();
    let mut exts: Vec<String> = Vec::new();
    let (mut include_hidden, mut skip_ignored) = (false, true);
    let (mut json, mut jsonl, mut relative) = (false, false, false);

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                return write_line_safe(
                    "zf recent [PATH] [-n 25] [--within 24h] [-e EXT] [-a] [-I] [--rel] [--json|--jsonl]\n\n\
                     Show the most recently modified files (auto-skips .git, node_modules, target, .venv).",
                );
            }
            "-a" | "--all" => include_hidden = true,
            "-I" | "--no-ignore" => skip_ignored = false,
            "--json" => json = true,
            "--jsonl" => jsonl = true,
            "--rel" | "--relative" => relative = true,
            "-n" | "--limit" => {
                let raw = next_num::<usize>(args, &mut i, "zf recent");
                limit = if raw == 0 { 50_000 } else { raw.min(50_000) };
            }
            "--within" | "-w" => {
                within = next_arg(args, &mut i, "zf recent")
                    .1
                    .trim()
                    .to_ascii_lowercase();
            }
            "-e" | "--ext" => {
                let raw = next_arg(args, &mut i, "zf recent").1;
                let clean = raw.trim_start_matches('.').to_ascii_lowercase();
                if !clean.is_empty() {
                    exts.push(clean);
                }
            }
            p if !p.starts_with('-') => target = Some(resolve_existing_dir(p).map_err(bad_input)?),
            other => return Err(bad_input(format!("unknown option: {other}"))),
        }
        i += 1;
    }

    let mut terms = vec![
        "file:".to_string(),
        format!("dm:{}", normalize_changed_within(&within)),
    ];
    if let Some(ref dir) = target {
        let ds = dir.to_string_lossy();
        if ds != "/" {
            terms.push(quoted("in", &ds));
        }
    }
    if !exts.is_empty() {
        terms.push(format!("ext:{}", exts.join(";")));
    }

    let resp = query_raw_hits_or_local(
        &terms.join(" "),
        QueryModes::default(),
        &SearchOptions {
            sort: SortBy::ModifiedDesc,
            limit,
            offset: 0,
            include_hidden,
            skip_ignored,
        },
    )?;
    let tag = resp.mode("daemon_recent", "offline_recent");
    record_event("zf", tag, resp.elapsed_us, resp.total_matches);

    if json {
        return write_streaming_json(resp);
    }
    if jsonl {
        return write_rich_hits(resp.chunks, None, true, false).map(|_| ());
    }
    let rel_prefix = relative
        .then(|| {
            target
                .or_else(|| std::env::current_dir().ok())
                .map(|c| dir_slash_prefix(&c))
        })
        .flatten();
    let escape_tty = io::stdout().is_terminal();
    write_buffered_stdout(|out| {
        for chunk in resp.chunks {
            for hit in zenfind_core::search::read_hits(&chunk?) {
                let hit = hit?;
                writeln!(
                    out,
                    "{:>8}  {:>9}  {}",
                    format_relative_age(hit.mtime_sec),
                    format_bytes(hit.size),
                    display_hit_path(hit.path, rel_prefix.as_deref(), escape_tty)
                )?;
            }
        }
        Ok(())
    })
}

fn parse_num_or_err<T: FromStr>(flag: &str, s: &str) -> io::Result<T> {
    s.parse()
        .map_err(|_| bad_input(format!("invalid {flag} '{s}'")))
}

/// `text` as a glob that matches just that.
fn glob_literal(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    #[cfg(windows)]
    {
        for c in text.chars() {
            match c {
                '\\' => out.push('/'),
                '*' | '?' | '[' | ']' | '{' | '}' => out.extend(['[', c, ']']),
                _ => out.push(c),
            }
        }
    }
    #[cfg(not(windows))]
    {
        for c in text.chars() {
            if matches!(c, '*' | '?' | '[' | ']' | '{' | '}' | '\\') {
                out.push('\\');
            }
            out.push(c);
        }
    }
    out
}

/// A `find` pattern as a ZenFind glob: to `find`, braces are plain characters and `**` is just `*`.
fn find_glob(pat: &str) -> String {
    let mut out = String::with_capacity(pat.len() + 8);
    let (mut chars, mut after_star) = (pat.chars(), false);
    while let Some(c) = chars.next() {
        match c {
            '*' if after_star => continue,
            '{' | '}' => {
                #[cfg(windows)]
                out.extend(['[', c, ']']);
                #[cfg(not(windows))]
                out.extend(['\\', c]);
            }
            '\\' => {
                #[cfg(windows)]
                if let Some(esc) = chars.next() {
                    if matches!(esc, '*' | '?' | '[' | ']' | '{' | '}') {
                        out.extend(['[', esc, ']']);
                    } else {
                        out.push(esc);
                    }
                }
                #[cfg(not(windows))]
                {
                    out.push(c);
                    out.extend(chars.next());
                }
            }
            _ => out.push(c),
        }
        after_star = c == '*';
    }
    out
}

/// The glob for a `find -path` pattern, taken relative to the folder `dir` unless it can match anywhere.
fn find_path_glob(dir: &str, pat: &str) -> String {
    let rel = pat
        .strip_prefix("./")
        .or_else(|| cfg!(windows).then(|| pat.strip_prefix(".\\")).flatten());
    if rel.is_none()
        && (zenfind_core::paths::is_abs_bytes(pat.as_bytes())
            || Path::new(pat).is_absolute()
            || pat.contains(['*', '?', '[']))
    {
        return find_glob(pat);
    }
    let dir = glob_literal(dir.trim_end_matches(['/', '\\']));
    format!("{dir}/{}", find_glob(rel.unwrap_or(pat)))
}

fn run_find_subcommand(args: &[String]) -> io::Result<()> {
    let mut target = resolve_abs_cwd(".");
    let mut terms: Vec<String> = Vec::new();
    let (mut skip_ignored, mut include_hidden) = (true, true);
    let (mut print0, mut allow_root, mut has_narrowing) = (false, false, false);
    let mut max_results: Option<usize> = None;
    // As in `find`, the last of a repeated option counts.
    let (mut max_depth, mut min_depth) = (None::<usize>, None::<usize>);

    let mut i = 0;
    if i < args.len() && !args[i].starts_with('-') {
        target = resolve_existing_dir(&args[i]).map_err(bad_input)?;
        i += 1;
    }

    let target_str = target.to_string_lossy().to_string();
    let base_depth = slash_depth(&target_str);

    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "-h" | "--help" => {
                return write_line_safe(
                    "zf find [PATH] [-name PAT] [-iname PAT] [-path PAT] [-type f|d|l] [-maxdepth N] [-mindepth N] [-size SPEC] [-mtime N] [-empty] [-print0] [--no-ignore] [--allow-root]\n\n\
                     Safe cached `find` wrapper backed by ZenFind's sub-millisecond whole-disk index.",
                );
            }
            "-name" | "-iname" | "-path" | "-ipath" | "-wholename" | "-iwholename" => {
                let val = require_next(args, &mut i, "zf find", flag);
                has_narrowing |= !is_trivial_pattern(val);
                let pfx = if flag.starts_with("-i") {
                    "nocase:"
                } else {
                    "case:"
                };
                let glob = if flag.ends_with("name") && !flag.ends_with("wholename") {
                    find_glob(val)
                } else {
                    find_path_glob(&target_str, val)
                };
                terms.push(format!("{pfx}{}", quoted("glob", &glob)));
            }
            "-type" => {
                let tok = match require_next(args, &mut i, "zf find", "-type") {
                    "f" => "regular:",
                    "d" => "folder:",
                    "l" => "symlink:",
                    other => {
                        return Err(bad_input(format!(
                            "unsupported -type '{other}' (use f, d, or l)"
                        )));
                    }
                };
                terms.push(tok.into());
            }
            "-maxdepth" | "-mindepth" => {
                let d: usize = parse_num_or_err(flag, require_next(args, &mut i, "zf find", flag))?;
                if flag == "-maxdepth" {
                    (max_depth, has_narrowing) = (Some(d), true);
                } else {
                    min_depth = Some(d);
                }
            }
            "-size" => {
                has_narrowing = true;
                terms.push(format!(
                    "size:{}",
                    parse_find_size(require_next(args, &mut i, "zf find", "-size"))
                ));
            }
            "-mtime" => {
                has_narrowing = true;
                let val = require_next(args, &mut i, "zf find", "-mtime");
                if let Some(d_str) = val.strip_prefix('-') {
                    terms.push(format!(
                        "dm:past{}d",
                        parse_num_or_err::<u64>("-mtime", d_str)?
                    ));
                } else if let Some(d_str) = val.strip_prefix('+') {
                    terms.push(format!(
                        "dm:before{}d",
                        parse_num_or_err::<u64>("-mtime", d_str)?.saturating_add(1)
                    ));
                } else {
                    let d: u64 = parse_num_or_err("-mtime", val)?;
                    terms.push(format!("dm:past{}d", d.saturating_add(1)));
                    if d > 0 {
                        terms.push(format!("dm:before{d}d"));
                    }
                }
            }
            "-empty" => terms.push("empty:".into()),
            "-print0" => print0 = true,
            "--no-ignore" => skip_ignored = false,
            "--no-hidden" => include_hidden = false,
            "--allow-root" => allow_root = true,
            "-n" | "--limit" => {
                let val = require_next(args, &mut i, "zf find", flag);
                max_results = Some(parse_num_or_err("-n", val)?);
            }
            other => {
                return Err(bad_input(format!(
                    "unsupported predicate '{other}' (run `zf find --help`)"
                )));
            }
        }
        i += 1;
    }

    let mut check_depth = false;
    for (op, depth) in [("<=", max_depth), (">=", min_depth)] {
        terms.extend(depth.map(|d| {
            exact_depth_term(op, base_depth, d).unwrap_or_else(|| {
                check_depth = true;
                depth_term(op, base_depth, d)
            })
        }));
    }

    let limit = resolve_guarded_limit(
        is_umbrella_canon_root(&target).then_some(target.as_path()),
        allow_root,
        has_narrowing,
        max_results,
        false,
        500,
    )
    .map_err(bad_input)?;

    if target_str != "/" {
        terms.insert(0, quoted("in", &target_str));
    }
    let client_t0 = Instant::now();
    let resp = query_raw_paths_or_local(
        &terms.join(" "),
        QueryModes::default(),
        &SearchOptions {
            sort: SortBy::PathAsc,
            limit,
            offset: 0,
            include_hidden,
            skip_ignored,
        },
    )?;
    let tag = resp.mode("daemon_find", "offline_find");
    if resp.total_matches == 0 {
        warn_if_unindexed("zf find", std::slice::from_ref(&target));
    }

    let mut chunks = resp.chunks;
    if check_depth {
        let levels = min_depth.unwrap_or(0)..=max_depth.unwrap_or(usize::MAX);
        chunks = Box::new(chunks.map(move |chunk| {
            let mut kept = chunk?;
            kept = kept
                .split_inclusive(|&b| b == 0)
                .filter(|p| {
                    let depth = p.iter().filter(|&&b| b == b'/').count();
                    levels.contains(&depth.saturating_sub(base_depth))
                })
                .flatten()
                .copied()
                .collect();
            Ok(kept)
        }));
    }
    let completed = write_raw_paths(chunks, None, print0)?;
    let wall_us = (client_t0.elapsed().as_micros() as u64).max(resp.elapsed_us);
    record_event("zf", tag, wall_us, resp.total_matches);
    if completed && max_results.is_none() {
        note_capped("zenfind find", resp.count as u64, resp.total_matches);
    }
    Ok(())
}

/// Whether `flag`, the only option `cmd` takes, is in `args`.
fn parse_only_flag(cmd: &str, args: &[String], flag: &str, help: &str) -> bool {
    for a in args {
        match a.as_str() {
            "-h" | "--help" => print_and_exit(help),
            a if a != flag => die2(format!("{cmd}: unknown option '{a}'")),
            _ => {}
        }
    }
    !args.is_empty()
}

fn main() {
    let argv0 = std::env::args_os().next().unwrap_or_default();
    let name = Path::new(&argv0).file_name().and_then(|n| n.to_str());
    #[cfg(windows)]
    let win_stem = name.map(|n| {
        let lower = n.to_ascii_lowercase();
        lower
            .strip_suffix(std::env::consts::EXE_SUFFIX)
            .unwrap_or(&lower)
            .to_string()
    });
    #[cfg(windows)]
    let stem = win_stem.as_deref();
    #[cfg(not(windows))]
    let stem = name.map(|n| n.strip_suffix(std::env::consts::EXE_SUFFIX).unwrap_or(n));
    match stem {
        Some("zfd") => return zenfind_cli::zfd_main(),
        Some("fd" | "fdfind") if cfg!(windows) => return zenfind_cli::zfd_main(),
        Some("zf-shim" | "zenfind-shim" | "find" | "fd" | "fdfind" | "plocate" | "locate") => {
            return zenfind_cli::shim_main();
        }
        _ => {}
    }
    install_sigpipe_ignore();
    let raw_args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|os| {
            os.into_string()
                .unwrap_or_else(|_| die2("invalid UTF-8 in command-line argument"))
        })
        .collect();
    if let Some(first) = raw_args.first().map(String::as_str) {
        if first == "grep" {
            let grep_args = &raw_args[1..];
            if grep_args.is_empty()
                || grep_args
                    .iter()
                    .take_while(|s| *s != "--")
                    .any(|s| matches!(s.as_str(), "-h" | "--help"))
            {
                print_and_exit(
                    "Usage: zf grep [OPTIONS] <PATTERN> [QUERY...]\n\n\
                     Search indexed file contents (alias for `zf content:<PATTERN> [QUERY...]`).\n\n\
                     Options:\n  \
                       -i / -C          Ignore case (default) / match case\n  \
                       -F               Treat <PATTERN> as a fixed literal string\n  \
                       -w               Match <PATTERN> only as a whole word\n  \
                       -l               Print only matching file paths\n  \
                       -c / -n <N>      Print match count / cap returned hits\n  \
                       -e <EXT>         Restrict to file extension(s)\n  \
                       --in <DIR>       Restrict to directory subtree\n  \
                       -I, --no-ignore  Search .git, target, node_modules, .venv, etc. too\n  \
                       -u / -uu         Same as -I / also undo --no-hidden\n\n\
                     Build and dependency folders are skipped unless --in points inside one.\n\n\
                     Exit status: 0 = match found, 1 = no match, 2 = error, or a file cap stopped\n\
                     the search before any match.\n\n\
                     Examples:\n  \
                       zf grep \"TODO\" ext:rs\n  \
                       zf grep -i \"connection refused\" ext:log dm:today\n  \
                       zf grep -F -l \"fn main(\" --in .\n",
                );
            }
            let opts = prepare_grep_opts(grep_args);
            let code = run_search(&opts).unwrap_or_else(|e| {
                eprintln!("zf grep error: {e}");
                2
            });
            std::process::exit(code);
        }
        if first == "status" {
            let json = parse_only_flag(
                "zf status",
                &raw_args[1..],
                "--json",
                "Usage: zf status [--json]\n\nShow ZenFind index, live watcher, and daemon memory status.\n",
            );
            if let Err(e) = run_status(json) {
                eprintln!("zf status error: {e}");
                std::process::exit(1);
            }
            return;
        }
        if first == "audit" {
            let fix = parse_only_flag(
                "zf audit",
                &raw_args[1..],
                "--fix",
                "Usage: zf audit [--fix]\n\n\
                 Audit local AI coding agent configs (Claude, Cursor, Codex, Grok, OpenCode) \
                 for ZenFind accelerator wiring. Pass `--fix` to wire automatically.\n",
            );
            std::process::exit(agent_audit::run_audit_agents(fix));
        }
        let sub_res = match first {
            "tree" => Some(("zf tree", run_tree_subcommand(&raw_args[1..]))),
            "find" => Some(("zf find", run_find_subcommand(&raw_args[1..]))),
            "stats" | "du" => Some(("zf stats", run_stats_subcommand(&raw_args[1..]))),
            "recent" => Some(("zf recent", run_recent_subcommand(&raw_args[1..]))),
            _ => None,
        };
        if let Some((label, res)) = sub_res {
            if let Err(e) = res {
                eprintln!("{label} error: {e}");
                std::process::exit(1);
            }
            return;
        }
    }

    let opts = parse_cli(&raw_args, true);
    let res = match opts.mode {
        Mode::Search => {
            let code = run_search(&opts).unwrap_or_else(|e| {
                eprintln!("zf error: {e}");
                // `zf content:PAT` is the same search as `zf grep PAT`, so it fails the same way.
                1 + i32::from(query_may_have_content(
                    &opts.query_parts.join(" "),
                    opts.modes,
                ))
            });
            zenfind_core::autoupdate::maybe_spawn_background_autoupdate();
            std::process::exit(code);
        }
        Mode::Reindex => {
            apply_cli_excludes_env(&opts.excludes).and_then(|()| run_reindex(&opts.roots))
        }
        Mode::Status => run_status(opts.json),
        Mode::Doctor => run_doctor(),
        Mode::AuditAgents { fix } => std::process::exit(agent_audit::run_audit_agents(fix)),
        Mode::UnwireAgents => std::process::exit(agent_audit::run_unwire_agents()),
        Mode::Update(u) => self_update::run_self_update(u),
        Mode::AutoUpdate(ref m) => zenfind_core::autoupdate::set_autoupdate_mode(m)
            .map_err(bad_input)
            .and_then(|msg| write_line_safe(&msg)),
        Mode::Telemetry(ref m) => set_telemetry_mode(m)
            .map_err(bad_input)
            .and_then(|msg| write_line_safe(&msg)),
        Mode::Gain => render_gain_report_since(opts.json, opts.gain_since.as_deref())
            .map_err(bad_input)
            .and_then(|msg| write_line_safe(&msg)),
        Mode::SetWatchLimit(ref spec) => run_set_watch_limit(spec),
        Mode::StartDaemon => apply_cli_excludes_env(&opts.excludes)
            .and_then(|()| start_daemon(&opts.roots, &opts.excludes)),
        Mode::StopDaemon => stop_daemon(),
        Mode::LaunchGui => launch_gui(&compose_cli_query(&opts).0),
        Mode::Bench => run_bench(),
        Mode::Completions(ref sh) => {
            print_shell_completions("zf", sh, ZF_HELP, ZF_EXTRA_FLAGS, ZF_COMPLETION_EXTRAS)
        }
    };
    if let Err(e) = res {
        eprintln!("zf error: {e}");
        std::process::exit(1);
    }
}

fn prepare_grep_opts(grep_args: &[String]) -> CliOpts {
    let mut filtered: Vec<String> = Vec::with_capacity(grep_args.len());
    let (mut fixed_strings, mut files_only_out, mut after_dd) = (false, false, false);
    let mut rest = grep_args.iter().peekable();
    while let Some(arg) = rest.next() {
        if after_dd {
            filtered.push(arg.clone());
            continue;
        }
        match arg.as_str() {
            "--" => after_dd = true,
            "-F" | "--fixed-strings" => {
                fixed_strings = true;
                continue;
            }
            "--files-with-matches" => {
                files_only_out = true;
                continue;
            }
            a if a.strip_prefix("-C").is_some_and(|n| {
                is_digits(n) || n.is_empty() && rest.peek().is_some_and(|nx| is_digits(nx))
            }) =>
            {
                die2::<()>(
                    "`-C` in `zf` enables case-sensitive matching (`--case`), not context lines",
                );
            }
            a if a.starts_with('-') && !a.starts_with("--") && a.len() > 2 => {
                let bytes = a.as_bytes();
                let mut stripped = String::with_capacity(a.len());
                stripped.push('-');
                let mut j = 1usize;
                let mut needs_next = false;
                while j < bytes.len() {
                    let b = bytes[j];
                    if b == b'F' {
                        fixed_strings = true;
                        j += 1;
                        continue;
                    }
                    stripped.push(b as char);
                    if ZfValFlag::from_short(b).is_some() {
                        if j + 1 < bytes.len() {
                            stripped.push_str(&a[j + 1..]);
                        } else {
                            needs_next = true;
                        }
                        break;
                    }
                    j += 1;
                }
                if stripped.len() > 1 {
                    filtered.push(stripped);
                    if needs_next {
                        filtered.extend(rest.next().cloned());
                    }
                }
                continue;
            }
            _ => {}
        }
        filtered.push(arg.clone());
        if zf_flag_takes_next(arg) {
            filtered.extend(rest.next().cloned());
        }
    }
    let mut opts = parse_cli(&filtered, false);
    if let Some(ref w) = opts.gain_since {
        opts.filter_parts
            .push(format!("dm:{}", normalize_changed_within(w)));
        opts.mode = Mode::Search;
    }
    if !matches!(opts.mode, Mode::Search) {
        die2::<()>("non-search mode flag is not valid with `zf grep`");
    }
    let first_pos = opts
        .query_parts
        .first()
        .cloned()
        .unwrap_or_else(|| die2("`zf grep` requires a <PATTERN> argument"));
    if first_pos.is_empty() {
        die2::<()>("`zf grep` requires a non-empty <PATTERN> argument");
    }
    let mut pat = if fixed_strings {
        regex::escape(&first_pos)
    } else {
        first_pos
    };
    // As in `grep`, `-w` is about the text searched for, not the filename terms.
    if std::mem::take(&mut opts.modes.whole_word) {
        pat = format!(r"\b{{start-half}}(?:{pat})\b{{end-half}}");
    }
    opts.query_parts[0] = quoted("content", &pat);
    opts.modes.regex_mode = false;
    opts.files_with_matches = files_only_out || opts.long_fmt;
    opts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_patterns_keep_their_meaning_as_globs() {
        #[cfg(not(windows))]
        let pat_cases = [
            ("*.rs", "*.rs"),
            ("{a,b}", r"\{a,b\}"),
            (r"\{a\*", r"\{a\*"),
            ("a**b", "a*b"),
            (r"\**", r"\**"),
            ("[ab]?", "[ab]?"),
        ];
        #[cfg(windows)]
        let pat_cases = [
            ("*.rs", "*.rs"),
            ("{a,b}", "[{]a,b[}]"),
            (r"\{a\*", r"\[{]a\[*]"),
            ("a**b", "a*b"),
            (r"\**", r"\[*]*"),
            ("[ab]?", "[ab]?"),
        ];
        for (pat, glob) in pat_cases {
            assert_eq!(find_glob(pat), glob, "{pat}");
        }
        #[cfg(not(windows))]
        let path_cases = [
            ("/w/[slug]", "./*", r"/w/\[slug\]/*"),
            ("/w/{a,b}", "x", r"/w/\{a,b\}/x"),
            ("/w", "./foo", "/w/foo"),
            ("/", "./foo", "/foo"),
            ("/w", "*/foo", "*/foo"),
            ("/w", "/w/[ab]", "/w/[ab]"),
        ];
        #[cfg(windows)]
        let path_cases = [
            ("/w/[slug]", "./*", "/w/[[]slug[]]/*"),
            ("/w/{a,b}", "x", "/w/[{]a,b[}]/x"),
            ("/w", "./foo", "/w/foo"),
            ("/", "./foo", "/foo"),
            ("/w", "*/foo", "*/foo"),
            ("/w", "/w/[ab]", "/w/[ab]"),
        ];
        for (dir, pat, glob) in path_cases {
            assert_eq!(find_path_glob(dir, pat), glob, "{dir} {pat}");
        }
    }

    #[test]
    fn zf_grep_accepts_subcommand_names_and_bundled_fixed_string_flags() {
        let opts = prepare_grep_opts(&["update".into()]);
        assert!(matches!(opts.mode, Mode::Search));
        let (q, _) = compose_cli_query(&opts);
        assert!(q.contains(r#"content:"update""#), "unexpected query: {q}");

        let opts_if = prepare_grep_opts(&["-iF".into(), "foo.bar".into()]);
        let (q_if, _) = compose_cli_query(&opts_if);
        assert!(
            q_if.contains(r#"content:"foo\.bar""#),
            "bundled -iF must escape fixed string: {q_if}"
        );

        let opts_w = prepare_grep_opts(&["-Fw".into(), ".env".into()]);
        let (q_w, _) = compose_cli_query(&opts_w);
        assert!(
            q_w.contains(r#"content:"\b{start-half}(?:\.env)\b{end-half}""#),
            "expected half-boundary regex: {q_w}"
        );
    }
}
