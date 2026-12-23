//! `zf` — Sub-millisecond whole-disk Linux file finder CLI with full Everything parity & ZenGrep bridge.

mod agent_audit;

use std::io::{self, BufWriter, IsTerminal, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use zenfind_cli::common::{
    escape_query_quotes, install_sigpipe_ignore, is_broken_pipe, is_trivial_pattern,
    normalize_changed_within, normalize_size_spec, parse_flag_num, require_next, resolve_abs_cwd,
    write_line_safe, write_raw_paths, write_rich_hits,
};
use zenfind_core::index::{MmapIndex, build_and_write_index};
use zenfind_core::paths::{
    find_sibling_binary, is_umbrella_canon_root, preferred_index_path, preferred_socket_path,
    slash_depth, user_index_path,
};
use zenfind_core::protocol::{
    Request, Response, current_rss_kib, query_daemon_or_local, query_raw_paths_or_local,
    send_request, stats_daemon_or_local, tree_daemon_or_local,
};
use zenfind_core::query::{ParsedQuery, QueryModes, SortBy, compose_filtered_query};
use zenfind_core::scanner::scan_roots_logged;
use zenfind_core::search::{SearchOptions, execute_mmap_paths_raw, execute_mmap_search};
use zenfind_core::simd::detect_simd_tier;
use zenfind_core::telemetry::{record_event, render_gain_report, set_telemetry_mode};
use zenfind_core::zengrep::{find_zengrep_binary, search_indexed_contents};
use zenfind_core::{format_bytes, format_count, format_relative_age, format_timestamp};

enum Mode {
    Search,
    Reindex,
    Status,
    Doctor,
    AuditAgents { fix: bool },
    UnwireAgents,
    Telemetry(String),
    Gain,
    StartDaemon,
    StopDaemon,
    LaunchGui,
    Bench,
    Completions(String),
}

struct CliOpts {
    mode: Mode,
    query_parts: Vec<String>,
    filter_parts: Vec<String>,
    roots: Vec<PathBuf>,
    modes: QueryModes,
    limit: usize,
    explicit_limit: bool,
    offset: usize,
    sort: SortBy,
    count_only: bool,
    print0: bool,
    long_fmt: bool,
    csv: bool,
    json: bool,
    jsonl: bool,
    relative: bool,
    summary: bool,
    include_hidden: bool,
    skip_ignored: bool,
    direct_mmap: bool,
}

fn completions_script(shell: &str) -> Option<&'static str> {
    match shell.to_ascii_lowercase().as_str() {
        "bash" => Some(
            r#"_zf_completions() {
  local cur="${COMP_WORDS[COMP_CWORD]}"
  local subcmds="stats du recent tree find"
  local opts="-n --limit -s --sort -C --case -i --ignore-case -p --match-path -w --whole-word -r --regex -f --files-only -d --dirs-only -e --ext --in --within --skip-ignored -l --long -c --count -0 --print0 --rel --csv --json --jsonl --summary --no-hidden --direct --gui --reindex --daemon --stop-daemon --status --doctor --audit-agents --gain --telemetry --bench --completions -h --help -V --version"
  if [[ ${COMP_CWORD} -eq 1 && "${cur}" != -* ]]; then
    COMPREPLY=( $(compgen -W "${subcmds}" -- "${cur}") )
  else
    COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
  fi
}
complete -F _zf_completions zf
"#,
        ),
        "zsh" => Some(
            r#"#compdef zf
_zf() {
  local -a subcmds opts
  subcmds=(
    'stats:Instant directory X-ray and disk usage'
    'du:Alias for stats'
    'recent:Recently modified files'
    'tree:Instant cached directory tree'
    'find:Safe cached find wrapper'
  )
  opts=(
    '-n[Max results]:limit:' '--limit[Max results]:limit:'
    '-s[Sort order]:sort:(rel name -name size +size mtime +mtime path)'
    '-C[Match case]' '-i[Ignore case]' '-p[Match full path]' '-w[Whole word]' '-r[Regex mode]'
    '-f[Files only]' '-d[Directories only]' '-e[Extension]:ext:'
    '--in[Scope directory]:dir:_files -/' '--within[Modified within]:time:'
    '--skip-ignored[Skip VCS and build dirs]' '-l[Long listing]' '-c[Count only]' '-0[NUL-delimited]'
    '--rel[Relative paths]' '--csv[CSV output]' '--json[JSON output]' '--jsonl[JSONL output]'
    '--summary[Show summary on stderr]' '--no-hidden[Skip hidden]' '--direct[Bypass daemon]'
    '--gui[Launch desktop UI]' '--reindex[Rebuild index]' '--daemon[Start daemon]'
    '--stop-daemon[Stop daemon]' '--status[Show status]' '--doctor[Run diagnostics]'
    '--audit-agents[Audit agent shims]' '--gain[Show telemetry savings]'
    '--bench[Run benchmark]' '--completions[Print shell completions]:shell:(bash zsh fish)'
    '-h[Show help]' '-V[Show version]'
  )
  _arguments -C '1: :->cmd' '*::arg:->args' $opts
  case $state in
    cmd) _describe 'subcommand' subcmds ;;
  esac
}
_zf "$@"
"#,
        ),
        "fish" => Some(
            r#"complete -c zf -f -n "__fish_use_subcommand" -a "stats du recent tree find"
complete -c zf -s n -l limit -d "Max results"
complete -c zf -s s -l sort -xa "rel name -name size +size mtime +mtime path" -d "Sort order"
complete -c zf -s C -l case -d "Match case"
complete -c zf -s p -l match-path -d "Match full path"
complete -c zf -s w -l whole-word -d "Whole word"
complete -c zf -s r -l regex -d "Regex mode"
complete -c zf -s f -l files-only -d "Files only"
complete -c zf -s d -l dirs-only -d "Directories only"
complete -c zf -s e -l ext -d "Filter by extension"
complete -c zf -l in -r -d "Scope to directory"
complete -c zf -l within -r -d "Modified within timeframe"
complete -c zf -l skip-ignored -d "Skip .git, node_modules, target, .venv"
complete -c zf -s l -l long -d "Long format"
complete -c zf -s c -l count -d "Count only"
complete -c zf -s 0 -l print0 -d "NUL-terminated output"
complete -c zf -l json -d "JSON output"
complete -c zf -l jsonl -d "JSONL output"
complete -c zf -l status -d "Show index and daemon status"
complete -c zf -l doctor -d "Run system diagnostics"
complete -c zf -l audit-agents -d "Audit coding agent shims"
complete -c zf -l gain -d "Show telemetry savings"
complete -c zf -l reindex -d "Rebuild index"
complete -c zf -l gui -d "Launch desktop GUI"
"#,
        ),
        _ => None,
    }
}

fn print_help() {
    let _ = write_line_safe(
        "zf (ZenFind) — Instant whole-disk Linux file finder (Everything parity + ZenGrep)\n\n\
         USAGE:\n\
           zf [OPTIONS] [QUERY...]\n\
           zf stats [PATH] [-n top] [-a] [-I] [--json]       (instant zero-I/O repo X-ray & disk usage; alias: `zf du`)\n\
           zf recent [PATH] [-n 25] [--within 24h] [-e EXT]  (recently modified files, newest first)\n\
           zf tree [PATH] [-L depth] [-a] [-I] [-d] [--sizes] [-n max]\n\
           zf find [PATH] [-name ...] [-iname ...] [-type f|d|l] [-maxdepth N] ...\n\
           zfd [FD_OPTIONS] [PATTERN] [PATH...]              (fd-compatible cached CLI)\n\n\
         QUERY SYNTAX:\n\
           report 2026             Match both words in filename (case-insensitive)\n\
           *.rs | *.toml           Wildcards and OR\n\
           !target !node_modules   Exclude matching names\n\
           ext:pdf;md              Extension filter (inverted-index accelerated)\n\
           audio: video: pic: doc: zip: code: exe:   Built-in category macros\n\
           size:>100mb / size:huge Size ranges or presets (empty, tiny, small, medium, large, huge, gigantic)\n\
           dm:today / dm:past15m   Modified date (today, week, past15m, past2h, before7d, YYYY-MM-DD)\n\
           file: / folder: / empty: Kind & empty file/folder filter\n\
           in:~/Desktop            Recursive O(1) subtree filter\n\
           parent:~/Desktop        Direct children only (non-recursive)\n\
           path:projects           Full-path match (directory-interval accelerated)\n\
           startwith: / endwith:   Filename prefix / suffix\n\
           ww:word / len:>40       Whole-word match / filename length\n\
           depth:<=3               Folder depth filter (O(1))\n\
           child:Cargo.toml        Folders containing a matching direct child\n\
           childcount:>100         Folders by direct child count\n\
           dupe: / sizedupe:       Duplicate filenames or duplicate non-zero sizes\n\
           regex:^zen.*rs$         Regular expression on filename\n\
           content:AVX512          Narrow by filename first, then search inside with ZenGrep\n\n\
         OPTIONS:\n\
           -n, --limit <N>         Max results (default: 50; 0 = all)\n\
           -s, --sort <KEY>        rel | name | -name | size | +size | mtime | +mtime | path\n\
           -C, --case              Match case\n\
           -i, --ignore-case       Ignore case (default)\n\
           -p, --match-path        Match full path\n\
           -w, --whole-word        Match whole words\n\
           -r, --regex             Treat query terms as regex\n\
           -f, --files-only        Only files\n\
           -d, --dirs-only         Only directories\n\
           -e, --ext <EXT>         Filter by extension (repeatable)\n\
               --in <DIR>          Scope search to directory subtree\n\
               --within <TIME>     Modified within timeframe (e.g. 15m, 2h, 7d, today)\n\
               --skip-ignored      Skip .git, node_modules, target, .venv, etc.\n\
           -l, --long              Show size, modified date, and full path\n\
           -c, --count             Print only total match count\n\
           -0, --print0            NUL-terminated paths (for xargs -0)\n\
               --rel, --relative   Display paths relative to current directory\n\
               --csv               Export results as CSV\n\
               --json              Structured JSON output\n\
               --jsonl             Compact newline-delimited JSON (one hit per line)\n\
               --summary           Print match count & timing summary to stderr\n\
               --no-hidden         Skip dotfiles\n\
               --direct            Query mmap index directly without daemon\n\
               --gui               Open the ZenFind desktop window\n\
               --reindex           Rebuild the index (combine with --root <DIR> to scope)\n\
               --daemon            Start the live background watcher daemon\n\
               --stop-daemon       Stop the background watcher daemon\n\
               --status            Show index stats, mounts, watcher mode, and memory\n\
               --doctor            Check index, daemon, SIMD tier, watcher limits, and ZenGrep\n\
               --audit-agents      Audit PATH shims & coding-agent routing (`--fix` to wire)\n\
               --telemetry <MODE>  Configure opt-in local telemetry (`on` | `off` | `status`)\n\
               --gain              Show local call counts, latency, and estimated time saved\n\
               --bench             Benchmark warm query latency and memory\n\
               --completions <SH>  Print shell completion script (bash | zsh | fish)\n\
           -h, --help              Show this help",
    );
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

fn ensure_existing_dir(raw: &str, abs: &std::path::Path) -> Result<(), String> {
    if !abs.exists() {
        return Err(format!("directory does not exist: '{raw}'"));
    }
    if !abs.is_dir() {
        return Err(format!("path is not a directory: '{raw}'"));
    }
    Ok(())
}

fn parse_cli(args: &[String]) -> CliOpts {
    let mut opts = CliOpts {
        mode: Mode::Search,
        query_parts: Vec::new(),
        filter_parts: Vec::new(),
        roots: Vec::new(),
        modes: QueryModes::default(),
        limit: 50,
        explicit_limit: false,
        offset: 0,
        sort: SortBy::Relevance,
        count_only: false,
        print0: false,
        long_fmt: false,
        csv: false,
        json: false,
        jsonl: false,
        relative: false,
        summary: false,
        include_hidden: true,
        skip_ignored: false,
        direct_mmap: false,
    };

    let mut saw_fix = false;
    let mut cli_exts: Vec<String> = Vec::new();
    let mut i = 0;
    let mut after_ddash = false;
    let take_opt_val =
        |eq_val: Option<&str>, args: &[String], i: &mut usize, flag: &str| -> String {
            if let Some(v) = eq_val {
                v.to_string()
            } else {
                require_next(args, i, "zf", flag).to_string()
            }
        };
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
            let (flag, eq_val) = match a.split_once('=') {
                Some((f, v)) => (f, Some(v)),
                None => (a, None),
            };
            let takes_value = matches!(
                flag,
                "--telemetry"
                    | "--completions"
                    | "--ext"
                    | "--in"
                    | "--within"
                    | "--limit"
                    | "--offset"
                    | "--sort"
                    | "--root"
            );
            if eq_val.is_some() && !takes_value {
                eprintln!("zf error: option '{flag}' does not take a value");
                std::process::exit(2);
            }
            match flag {
                "--help" => {
                    print_help();
                    std::process::exit(0);
                }
                "--version" => {
                    let _ = write_line_safe(&format!("zf {}", env!("CARGO_PKG_VERSION")));
                    std::process::exit(0);
                }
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
                "--telemetry" => {
                    let val = take_opt_val(eq_val, args, &mut i, flag);
                    opts.mode = Mode::Telemetry(val);
                }
                "--gain" => opts.mode = Mode::Gain,
                "--daemon" => opts.mode = Mode::StartDaemon,
                "--stop-daemon" => opts.mode = Mode::StopDaemon,
                "--gui" => opts.mode = Mode::LaunchGui,
                "--bench" => opts.mode = Mode::Bench,
                "--completions" => {
                    let sh = take_opt_val(eq_val, args, &mut i, flag);
                    opts.mode = Mode::Completions(sh);
                }
                "--case" => opts.modes.match_case = true,
                "--ignore-case" => opts.modes.match_case = false,
                "--match-path" => opts.modes.match_path = true,
                "--whole-word" => opts.modes.whole_word = true,
                "--regex" => opts.modes.regex_mode = true,
                "--diacritics" => opts.modes.match_diacritics = true,
                "--skip-ignored" => opts.skip_ignored = true,
                "--files-only" => opts.filter_parts.push("file:".into()),
                "--dirs-only" => opts.filter_parts.push("folder:".into()),
                "--ext" => {
                    let val = take_opt_val(eq_val, args, &mut i, flag);
                    for part in val.split([';', ',']) {
                        let clean = part.trim().trim_start_matches('.').to_ascii_lowercase();
                        if !clean.is_empty() && !cli_exts.contains(&clean) {
                            cli_exts.push(clean);
                        }
                    }
                }
                "--in" => {
                    let val = take_opt_val(eq_val, args, &mut i, flag);
                    let abs = resolve_abs_cwd(&val);
                    if let Err(msg) = ensure_existing_dir(&val, &abs) {
                        eprintln!("zf error: {msg}");
                        std::process::exit(2);
                    }
                    let ds = abs.to_string_lossy();
                    opts.filter_parts
                        .push(format!("in:\"{}\"", escape_query_quotes(&ds)));
                }
                "--within" => {
                    let val = take_opt_val(eq_val, args, &mut i, flag);
                    opts.filter_parts
                        .push(format!("dm:{}", normalize_changed_within(&val)));
                }
                "--count" => opts.count_only = true,
                "--print0" => opts.print0 = true,
                "--long" => opts.long_fmt = true,
                "--csv" => opts.csv = true,
                "--json" => opts.json = true,
                "--jsonl" => opts.jsonl = true,
                "--rel" | "--relative" => opts.relative = true,
                "--summary" => opts.summary = true,
                "--no-hidden" => opts.include_hidden = false,
                "--direct" => opts.direct_mmap = true,
                "--limit" => {
                    let val = take_opt_val(eq_val, args, &mut i, flag);
                    opts.limit = parse_flag_num("zf", flag, &val);
                    opts.explicit_limit = true;
                }
                "--offset" => {
                    let val = take_opt_val(eq_val, args, &mut i, flag);
                    opts.offset = parse_flag_num("zf", flag, &val);
                }
                "--sort" => {
                    let val = take_opt_val(eq_val, args, &mut i, flag);
                    match parse_sort(&val) {
                        Ok(s) => opts.sort = s,
                        Err(msg) => {
                            eprintln!("zf error: {msg}");
                            std::process::exit(2);
                        }
                    }
                }
                "--root" => {
                    let val = take_opt_val(eq_val, args, &mut i, flag);
                    opts.roots.push(PathBuf::from(val));
                }
                _ => {
                    eprintln!(
                        "zf error: unknown option '{a}' (pass '--' before search terms starting with '-')"
                    );
                    std::process::exit(2);
                }
            }
            i += 1;
            continue;
        }
        if a.starts_with('-') && a.len() > 1 {
            let bytes = a.as_bytes();
            let mut j = 1usize;
            while j < bytes.len() {
                match bytes[j] {
                    b'h' => {
                        print_help();
                        std::process::exit(0);
                    }
                    b'V' => {
                        let _ = write_line_safe(&format!("zf {}", env!("CARGO_PKG_VERSION")));
                        std::process::exit(0);
                    }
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
                    b'e' => {
                        let val = if j + 1 < bytes.len() {
                            &a[j + 1..]
                        } else {
                            require_next(args, &mut i, "zf", "-e")
                        };
                        for part in val.trim_start_matches('=').split([';', ',']) {
                            let clean = part.trim().trim_start_matches('.').to_ascii_lowercase();
                            if !clean.is_empty() && !cli_exts.contains(&clean) {
                                cli_exts.push(clean);
                            }
                        }
                        break;
                    }
                    b'n' => {
                        let val = if j + 1 < bytes.len() {
                            a[j + 1..].trim_start_matches('=')
                        } else {
                            require_next(args, &mut i, "zf", "-n")
                        };
                        opts.limit = parse_flag_num("zf", "-n", val);
                        opts.explicit_limit = true;
                        break;
                    }
                    b's' => {
                        let val = if j + 1 < bytes.len() {
                            a[j + 1..].trim_start_matches('=')
                        } else {
                            require_next(args, &mut i, "zf", "-s")
                        };
                        match parse_sort(val) {
                            Ok(s) => opts.sort = s,
                            Err(msg) => {
                                eprintln!("zf error: {msg}");
                                std::process::exit(2);
                            }
                        }
                        break;
                    }
                    _ => {
                        eprintln!(
                            "zf error: unknown option '-{}' in '{a}' (pass '--' before search terms starting with '-')",
                            bytes[j] as char
                        );
                        std::process::exit(2);
                    }
                }
                j += 1;
            }
            i += 1;
            continue;
        }
        opts.query_parts.push(args[i].clone());
        i += 1;
    }
    if saw_fix && !matches!(opts.mode, Mode::AuditAgents { .. }) {
        eprintln!("zf error: '--fix' is only valid together with '--audit-agents'");
        std::process::exit(2);
    }
    if !cli_exts.is_empty() {
        opts.filter_parts
            .push(format!("ext:{}", cli_exts.join(";")));
    }
    opts
}

fn sibling_or_path_bin(name: &str) -> PathBuf {
    find_sibling_binary(name).unwrap_or_else(|| PathBuf::from(name))
}

fn spawn_detached(mut cmd: Command) -> io::Result<u32> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    Ok(cmd.spawn()?.id())
}

fn next_arg<'a>(args: &'a [String], i: &mut usize, cmd: &str) -> (&'a str, &'a str) {
    let flag = args[*i].as_str();
    (flag, require_next(args, i, cmd, flag))
}

fn bad_input(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn write_stdout_bytes(bytes: &[u8]) -> io::Result<()> {
    let stdout = io::stdout();
    match stdout.lock().write_all(bytes) {
        Err(e) if !is_broken_pipe(&e) => Err(e),
        _ => Ok(()),
    }
}

fn write_buffered_stdout(
    f: impl FnOnce(&mut BufWriter<io::StdoutLock<'_>>) -> io::Result<()>,
) -> io::Result<()> {
    let stdout = io::stdout();
    let mut out = BufWriter::with_capacity(64 * 1024, stdout.lock());
    match f(&mut out).and_then(|()| out.flush()) {
        Err(e) if !is_broken_pipe(&e) => Err(e),
        _ => Ok(()),
    }
}

fn run_reindex(roots: &[PathBuf]) -> io::Result<()> {
    #[cfg(target_env = "gnu")]
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 2);
    }

    if std::env::var_os("ZENFIND_INDEX").is_none() {
        let mut abs_roots = Vec::with_capacity(roots.len());
        for r in roots {
            let abs = resolve_abs_cwd(&r.to_string_lossy());
            if !abs.exists() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("root path does not exist: {}", r.display()),
                ));
            }
            if !abs.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("root path is not a directory: {}", r.display()),
                ));
            }
            abs_roots.push(abs.to_string_lossy().into_owned());
        }
        if let Ok(Response::Ack(msg)) = send_request(
            &preferred_socket_path(),
            &Request::Reindex { roots: abs_roots },
            Duration::from_secs(2),
        ) {
            let _ = write_line_safe(&format!("Triggered live daemon reindex: {msg}"));
            let _ = write_line_safe("Run `zf --status` to monitor progress.");
            return Ok(());
        }
    }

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

    write_line_safe(&format!(
        "Indexed {} entries ({} folders) across {} root(s) in {:.2}s scan + {:.2}s build",
        format_count(idx.entry_count() as u64),
        format_count(idx.header.dir_count as u64),
        idx.roots.len(),
        scan_secs,
        build_secs,
    ))?;
    write_line_safe(&format!(
        "Index file: {} ({})",
        idx.path.display(),
        format_bytes(idx.file_size_bytes())
    ))?;
    for r in &idx.roots {
        write_line_safe(&format!(
            "  - {} ({}, backend: {})",
            r.path, r.fstype, r.scan_backend
        ))?;
    }
    Ok(())
}

fn run_status(json: bool) -> io::Result<()> {
    use std::fmt::Write as _;
    let sock = preferred_socket_path();
    if let Ok(Response::Status(st)) = send_request(&sock, &Request::Status, Duration::from_secs(2))
    {
        if json {
            return write_line_safe(&serde_json::to_string_pretty(&st).unwrap());
        }
        let mut s = format!(
            "ZenFind Status (daemon PID {})\n  Index:      {} ({})\n  Entries:    {} total ({} folders, {} live updates)\n  Watcher:    {} ({})\n  Coverage:   {}\n",
            st.pid,
            st.index_path,
            format_bytes(st.index_bytes),
            format_count(st.entry_count),
            format_count(st.dir_count),
            format_count(st.live_events_total),
            st.watcher.mode,
            if st.watcher.active {
                "active"
            } else {
                "inactive"
            },
            st.watcher.coverage(st.dir_count),
        );
        if st.indexing_in_progress {
            s.push_str("  Rescan:     running now\n");
        }
        let _ = writeln!(
            s,
            "  SIMD Tier:  {}\n  Daemon RSS: {}\n  Built:      {}\n  Roots:",
            st.simd_tier,
            format_bytes(st.rss_kib * 1024),
            format_timestamp(st.built_unix_sec),
        );
        for r in &st.roots {
            let _ = writeln!(s, "    - {} ({}, {})", r.path, r.fstype, r.scan_backend);
        }
        return write_line_safe(s.trim_end_matches('\n'));
    }

    let idx_path = preferred_index_path();
    if idx_path.exists() {
        let idx = MmapIndex::open(&idx_path)?;
        let mut s = format!(
            "ZenFind Status (daemon offline — direct mmap mode)\n  Index:     {} ({})\n  Entries:   {} total ({} folders)\n  SIMD Tier: {}\n  Built:     {}\n",
            idx.path.display(),
            format_bytes(idx.file_size_bytes()),
            format_count(idx.entry_count() as u64),
            format_count(idx.header.dir_count as u64),
            detect_simd_tier().name(),
            format_timestamp(idx.header.built_unix_sec),
        );
        for r in &idx.roots {
            let _ = writeln!(s, "    - {} ({}, {})", r.path, r.fstype, r.scan_backend);
        }
        write_line_safe(s.trim_end_matches('\n'))?;
    } else {
        write_line_safe("ZenFind has no index yet. Run `zf --reindex` to build it.")?;
    }
    Ok(())
}

fn run_doctor() -> io::Result<()> {
    let mut s = String::new();
    use std::fmt::Write as _;
    let _ = writeln!(s, "ZenFind Doctor ({})", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(s, "  SIMD tier:       {}", detect_simd_tier().name());
    let sock = preferred_socket_path();
    match send_request(&sock, &Request::Status, Duration::from_secs(2)) {
        Ok(Response::Status(st)) => {
            let _ = writeln!(
                s,
                "  Daemon:          OK (PID {}, RSS {}, watcher: {})",
                st.pid,
                format_bytes(st.rss_kib * 1024),
                st.watcher.mode,
            );
            let _ = writeln!(
                s,
                "  Live coverage:   {}",
                st.watcher.coverage(st.dir_count)
            );
        }
        _ => {
            let _ = writeln!(
                s,
                "  Daemon:          OFFLINE ({} — start with `zf --daemon`)",
                sock.display()
            );
        }
    }
    let idx_path = preferred_index_path();
    match MmapIndex::open(&idx_path) {
        Ok(idx) => {
            let _ = writeln!(
                s,
                "  Index file:      OK ({}, {} entries, {})",
                idx.path.display(),
                format_count(idx.entry_count() as u64),
                format_bytes(idx.file_size_bytes())
            );
        }
        Err(e) => {
            let _ = writeln!(
                s,
                "  Index file:      MISSING/INVALID ({} — {e}; run `zf --reindex`)",
                idx_path.display()
            );
        }
    }
    match find_zengrep_binary() {
        Some((p, label)) => {
            let _ = writeln!(s, "  Content search:  OK ({label} at {})", p.display());
        }
        None => {
            let _ = writeln!(
                s,
                "  Content search:  NOT INSTALLED (install `zrg` / ZenGrep or `rg` / ripgrep for `content:` search)"
            );
        }
    }
    if let Ok(max_w) = std::fs::read_to_string("/proc/sys/fs/inotify/max_user_watches") {
        let _ = writeln!(s, "  inotify limit:   {} max_user_watches", max_w.trim());
    }
    write_line_safe(s.trim_end_matches('\n'))
}

fn start_daemon(roots: &[PathBuf]) -> io::Result<()> {
    let sock = preferred_socket_path();
    if send_request(&sock, &Request::Status, Duration::from_millis(500)).is_ok() {
        return write_line_safe(&format!(
            "zenfindd is already running on {}",
            sock.display()
        ));
    }
    let mut cmd = Command::new(sibling_or_path_bin("zenfindd"));
    for r in roots {
        cmd.arg("--root").arg(r);
    }
    write_line_safe(&format!("Started zenfindd (PID {})", spawn_detached(cmd)?))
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
    let idx_path = preferred_index_path();
    if !idx_path.exists() {
        eprintln!("No index found. Run `zf --reindex` first.");
        std::process::exit(1);
    }
    let idx = MmapIndex::open(&idx_path)?;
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
    let _ = execute_mmap_search(
        &idx,
        &ParsedQuery::parse("cargo"),
        &SearchOptions::default(),
    );

    for (label, q) in queries {
        let parsed = ParsedQuery::parse(q);
        let opts = SearchOptions {
            limit: 50,
            ..Default::default()
        };
        let mut times = Vec::with_capacity(5);
        let mut total_matches = 0;
        for _ in 0..5 {
            let r = execute_mmap_search(&idx, &parsed, &opts);
            times.push(r.elapsed_us);
            total_matches = r.total_matches;
        }
        times.sort_unstable();
        write_line_safe(&format!(
            "  {:<22} {:<28} {:>10} matches   {:>6.2} ms median",
            label,
            format!("`{q}`"),
            format_count(total_matches),
            times[2] as f64 / 1000.0
        ))?;
    }
    write_line_safe(&format!(
        "  Client peak RSS: {}",
        format_bytes(current_rss_kib() * 1024)
    ))
}

fn compose_cli_query(opts: &CliOpts) -> (String, QueryModes) {
    let raw_user_q = opts.query_parts.join(" ");
    let mut eff_modes = opts.modes;
    let user_q = if eff_modes.regex_mode && !opts.filter_parts.is_empty() {
        eff_modes.regex_mode = false;
        let trimmed = raw_user_q.trim();
        if trimmed.is_empty() {
            String::new()
        } else {
            format!("regex:\"{}\"", escape_query_quotes(trimmed))
        }
    } else if eff_modes.regex_mode && raw_user_q.trim().is_empty() {
        eff_modes.regex_mode = false;
        String::new()
    } else {
        raw_user_q
    };
    let filter_refs: Vec<&str> = opts.filter_parts.iter().map(String::as_str).collect();
    (compose_filtered_query(&user_q, &filter_refs), eff_modes)
}

fn run_search(opts: &CliOpts) -> io::Result<()> {
    let (raw_query, eff_modes) = compose_cli_query(opts);
    let parsed = ParsedQuery::parse_with_modes(&raw_query, eff_modes);
    if let Some(ref err) = parsed.error {
        return Err(bad_input(err.clone()));
    }
    let effective_limit = if opts.count_only {
        0
    } else if opts.limit == 0 {
        usize::MAX / 2
    } else {
        opts.limit
    };

    if let Some(ref content_pat) = parsed.content_pattern {
        let unbounded_count = opts.count_only && !opts.explicit_limit;
        let max_hits = if unbounded_count || opts.limit == 0 {
            100_000
        } else {
            opts.limit.max(1)
        };
        let per_file = if unbounded_count || opts.limit == 0 {
            100_000
        } else {
            5
        };
        let sock = preferred_socket_path();
        let candidate_cap = if opts.count_only { 2_000 } else { 1_000 };
        let content_res = if !opts.direct_mmap {
            match send_request(
                &sock,
                &Request::ContentSearch {
                    query: raw_query.clone(),
                    modes: eff_modes,
                    pattern: content_pat.clone(),
                    case_sensitive: parsed.modes.match_case,
                    max_files: candidate_cap,
                    max_hits,
                    max_hits_per_file: Some(per_file),
                    include_hidden: opts.include_hidden,
                    skip_ignored: opts.skip_ignored,
                },
                Duration::from_secs(10),
            ) {
                Ok(Response::Content(c)) => Some(c),
                Err(e) => {
                    if sock.exists()
                        && matches!(
                            e.kind(),
                            io::ErrorKind::TimedOut
                                | io::ErrorKind::WouldBlock
                                | io::ErrorKind::UnexpectedEof
                        )
                    {
                        eprintln!(
                            "zf: zenfindd content request timed out ({e}); falling back to offline index"
                        );
                    }
                    None
                }
                _ => None,
            }
        } else {
            None
        };

        let res = match content_res {
            Some(c) => c,
            None => {
                let idx = MmapIndex::open(&preferred_index_path())?;
                search_indexed_contents(
                    &idx,
                    None,
                    &parsed,
                    content_pat,
                    parsed.modes.match_case,
                    opts.include_hidden,
                    opts.skip_ignored,
                    candidate_cap,
                    per_file,
                    max_hits,
                )?
            }
        };

        if opts.count_only {
            if res.truncated {
                eprintln!(
                    "zf note: content search capped at {} candidate files ({} hits counted); narrow filename or folder filters for exact exhaustive counts",
                    res.searched_files,
                    res.hits.len()
                );
            }
            return write_line_safe(&res.hits.len().to_string());
        }
        if opts.json {
            return write_line_safe(&serde_json::to_string_pretty(&res).unwrap());
        }
        let escape_tty = !opts.print0 && io::stdout().is_terminal();
        write_buffered_stdout(|out| {
            if opts.jsonl {
                for hit in &res.hits {
                    serde_json::to_writer(&mut *out, hit)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    out.write_all(b"\n")?;
                }
            } else if opts.print0 {
                for hit in &res.hits {
                    out.write_all(hit.path.as_bytes())?;
                    out.write_all(b"\0")?;
                }
            } else {
                for hit in &res.hits {
                    let p = if escape_tty {
                        zenfind_core::escape_tty_str(&hit.path)
                    } else {
                        std::borrow::Cow::Borrowed(hit.path.as_str())
                    };
                    let txt = if escape_tty {
                        zenfind_core::escape_tty_str(&hit.line_text)
                    } else {
                        std::borrow::Cow::Borrowed(hit.line_text.as_str())
                    };
                    writeln!(out, "{p}:{}: {txt}", hit.line_number)?;
                }
            }
            Ok(())
        })?;
        let cap_note = if res.truncated {
            " [capped — pass -n N for more matches or narrow filename filters if >1,000 candidate files match]"
        } else {
            ""
        };
        eprintln!(
            "({} content hits across {} searched / {} matched files via {} in {:.2} ms{cap_note})",
            res.hits.len(),
            res.searched_files,
            res.matched_files,
            res.engine,
            res.elapsed_us as f64 / 1000.0
        );
        return Ok(());
    }

    let search_opts = SearchOptions {
        sort: opts.sort,
        limit: effective_limit,
        offset: opts.offset,
        include_hidden: opts.include_hidden,
        skip_ignored: opts.skip_ignored,
    };

    let rel_prefix = if opts.relative {
        std::env::current_dir()
            .ok()
            .and_then(|c| c.canonicalize().ok().or(Some(c)))
            .map(|c| format!("{}/", c.to_string_lossy().trim_end_matches('/')))
    } else {
        None
    };

    let need_rich = opts.json || opts.jsonl || opts.csv || opts.long_fmt;
    if !need_rich {
        let resp = if !opts.direct_mmap {
            query_raw_paths_or_local(&raw_query, eff_modes, &search_opts)?
        } else {
            let idx = MmapIndex::open(&preferred_index_path())?;
            execute_mmap_paths_raw(&idx, &parsed, &search_opts).into()
        };
        record_event("zf", "daemon_paths", resp.elapsed_us, resp.total_matches);
        if opts.count_only {
            return write_line_safe(&resp.total_matches.to_string());
        }
        let completed = write_raw_paths(
            resp.chunks,
            rel_prefix.as_deref().map(str::as_bytes),
            opts.print0,
        )?;
        if completed && opts.summary {
            eprintln!(
                "[zenfind] showing {} of {} matches in {:.2} ms",
                format_count(resp.count as u64),
                format_count(resp.total_matches),
                resp.elapsed_us as f64 / 1000.0
            );
        }
        return Ok(());
    }

    let resp = if !opts.direct_mmap {
        query_daemon_or_local(&raw_query, eff_modes, &search_opts)?
    } else {
        let idx = MmapIndex::open(&preferred_index_path())?;
        execute_mmap_search(&idx, &parsed, &search_opts)
    };
    record_event("zf", "daemon_query", resp.elapsed_us, resp.total_matches);

    if opts.json {
        return write_line_safe(&serde_json::to_string_pretty(&resp).unwrap());
    }

    let completed = write_rich_hits(&resp.hits, rel_prefix.as_deref(), opts.jsonl, opts.csv)?;
    if completed && opts.summary {
        eprintln!(
            "[zenfind] showing {} of {} matches in {:.2} ms",
            format_count(resp.hits.len() as u64),
            format_count(resp.total_matches),
            resp.elapsed_us as f64 / 1000.0
        );
    }
    Ok(())
}

fn run_tree_subcommand(args: &[String]) -> io::Result<()> {
    let mut target = resolve_abs_cwd(".");
    let mut max_depth = 3usize;
    let mut include_hidden = false;
    let mut skip_ignored = true;
    let mut dirs_only = false;
    let mut show_sizes = false;
    let mut max_entries = 500usize;
    let mut allow_root = false;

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
                let (flag, val) = next_arg(args, &mut i, "zf tree");
                max_depth = parse_flag_num::<usize>("zf tree", flag, val).clamp(1, 20);
            }
            "-a" | "--all" => include_hidden = true,
            "-I" | "--no-ignore" => skip_ignored = false,
            "-d" | "--dirs-only" => dirs_only = true,
            "--sizes" => show_sizes = true,
            "--allow-root" => allow_root = true,
            "-n" | "--max-entries" => {
                let (flag, val) = next_arg(args, &mut i, "zf tree");
                max_entries = parse_flag_num::<usize>("zf tree", flag, val).clamp(1, 50_000);
            }
            p if !p.starts_with('-') => {
                let abs = resolve_abs_cwd(p);
                ensure_existing_dir(p, &abs).map_err(bad_input)?;
                target = abs;
            }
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

    let dir_s = target.to_string_lossy().to_string();
    let (rendered, dirs, files, truncated, elapsed_us) = tree_daemon_or_local(
        &dir_s,
        max_depth,
        include_hidden,
        skip_ignored,
        dirs_only,
        show_sizes,
        max_entries,
    )?;

    if io::stdout().is_terminal() {
        let mut safe_tree = String::with_capacity(rendered.len());
        for line in rendered.split_inclusive('\n') {
            if let Some(body) = line.strip_suffix('\n') {
                safe_tree.push_str(&zenfind_core::escape_tty_str(body));
                safe_tree.push('\n');
            } else {
                safe_tree.push_str(&zenfind_core::escape_tty_str(line));
            }
        }
        write_stdout_bytes(safe_tree.as_bytes())?;
    } else {
        write_stdout_bytes(rendered.as_bytes())?;
    }
    if truncated {
        eprintln!(
            "[zenfind tree] capped at {max_entries} entries (pass -n N or -L depth to adjust)"
        );
    }
    let footer = format!(
        "\n{} directories, {} files (cached in {:.2} ms)\n",
        dirs,
        files,
        elapsed_us as f64 / 1000.0
    );
    write_stdout_bytes(footer.as_bytes())
}

fn run_stats_subcommand(args: &[String]) -> io::Result<()> {
    let mut target = resolve_abs_cwd(".");
    let mut include_hidden = false;
    let mut skip_ignored = true;
    let mut top_n = 10usize;
    let mut json = false;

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
            "-n" | "--top" => {
                let flag = args[i].as_str();
                let val = require_next(args, &mut i, "zf stats", flag);
                top_n = parse_flag_num::<usize>("zf stats", flag, val).clamp(1, 100);
            }
            p if !p.starts_with('-') => {
                let abs = resolve_abs_cwd(p);
                ensure_existing_dir(p, &abs).map_err(bad_input)?;
                target = abs;
            }
            other => return Err(bad_input(format!("unknown option: {other}"))),
        }
        i += 1;
    }

    let dir_s = target.to_string_lossy().to_string();
    let st = stats_daemon_or_local(&dir_s, include_hidden, skip_ignored, top_n)?;
    record_event("zf", "daemon_stats", st.elapsed_us, st.total_files);
    if json {
        return write_line_safe(&serde_json::to_string_pretty(&st).unwrap());
    }

    let prefix = format!("{}/", st.path.trim_end_matches('/'));
    let scope_note = if st.skipped_ignored {
        "skipping ignored caches; pass -I for all"
    } else {
        "including ignored caches"
    };
    let mut out = String::with_capacity(2048);
    use std::fmt::Write as _;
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
        for s in &st.top_subdirs {
            let pct = if st.total_bytes > 0 {
                (s.bytes as f64 * 100.0) / (st.total_bytes as f64)
            } else {
                0.0
            };
            let _ = writeln!(
                out,
                "  {:>9} ({:>4.1}%)  {:>8} files  {}/",
                format_bytes(s.bytes),
                pct,
                format_count(s.files),
                s.name
            );
        }
    }

    if !st.top_extensions.is_empty() {
        out.push_str("\nTop Extensions:\n");
        for e in &st.top_extensions {
            let _ = writeln!(
                out,
                "  {:>12}  {:>9} files  {:>9}",
                e.ext,
                format_count(e.files),
                format_bytes(e.bytes)
            );
        }
    }

    if !st.largest_files.is_empty() {
        out.push_str("\nLargest Files:\n");
        for f in st.largest_files.iter().take(5.min(top_n)) {
            let disp = f.path.strip_prefix(&prefix).unwrap_or(&f.path);
            let _ = writeln!(out, "  {:>9}  {}", format_bytes(f.size), disp);
        }
    }

    if !st.newest_files.is_empty() {
        out.push_str("\nRecently Modified:\n");
        for f in st.newest_files.iter().take(5.min(top_n)) {
            let disp = f.path.strip_prefix(&prefix).unwrap_or(&f.path);
            let _ = writeln!(
                out,
                "  {:>8}  {:>9}  {}",
                format_relative_age(f.mtime_sec),
                format_bytes(f.size),
                disp
            );
        }
    }

    if io::stdout().is_terminal() {
        let mut safe_out = String::with_capacity(out.len());
        for line in out.split_inclusive('\n') {
            if let Some(body) = line.strip_suffix('\n') {
                safe_out.push_str(&zenfind_core::escape_tty_str(body));
                safe_out.push('\n');
            } else {
                safe_out.push_str(&zenfind_core::escape_tty_str(line));
            }
        }
        write_stdout_bytes(safe_out.as_bytes())
    } else {
        write_stdout_bytes(out.as_bytes())
    }
}

fn run_recent_subcommand(args: &[String]) -> io::Result<()> {
    let mut target: Option<PathBuf> = None;
    let mut limit = 25usize;
    let mut within = "24h".to_string();
    let mut exts: Vec<String> = Vec::new();
    let mut include_hidden = false;
    let mut skip_ignored = true;
    let mut json = false;
    let mut jsonl = false;
    let mut relative = false;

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
                let (flag, val) = next_arg(args, &mut i, "zf recent");
                limit = parse_flag_num::<usize>("zf recent", flag, val).clamp(1, 50_000);
            }
            "--within" | "-w" => {
                within = next_arg(args, &mut i, "zf recent")
                    .1
                    .trim()
                    .to_ascii_lowercase();
            }
            "-e" | "--ext" => {
                let clean = next_arg(args, &mut i, "zf recent")
                    .1
                    .trim_start_matches('.')
                    .to_ascii_lowercase();
                if !clean.is_empty() {
                    exts.push(clean);
                }
            }
            p if !p.starts_with('-') => {
                let abs = resolve_abs_cwd(p);
                ensure_existing_dir(p, &abs).map_err(bad_input)?;
                target = Some(abs);
            }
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
            terms.push(format!("in:\"{}\"", escape_query_quotes(&ds)));
        }
    }
    if !exts.is_empty() {
        terms.push(format!("ext:{}", exts.join(";")));
    }

    let resp = query_daemon_or_local(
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

    if json {
        return write_line_safe(&serde_json::to_string_pretty(&resp).unwrap());
    }
    let rel_prefix = if relative {
        target
            .or_else(|| std::env::current_dir().ok())
            .map(|c| format!("{}/", c.to_string_lossy().trim_end_matches('/')))
    } else {
        None
    };
    let escape_tty = io::stdout().is_terminal();
    write_buffered_stdout(|out| {
        if jsonl {
            for hit in &resp.hits {
                serde_json::to_writer(&mut *out, hit)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                out.write_all(b"\n")?;
            }
        } else {
            for hit in &resp.hits {
                let raw_disp = match &rel_prefix {
                    Some(pfx) => hit.path.strip_prefix(pfx).unwrap_or(&hit.path),
                    None => hit.path.as_str(),
                };
                let disp = if escape_tty {
                    zenfind_core::escape_tty_str(raw_disp)
                } else {
                    std::borrow::Cow::Borrowed(raw_disp)
                };
                writeln!(
                    out,
                    "{:>8}  {:>9}  {}",
                    format_relative_age(hit.mtime_sec),
                    format_bytes(hit.size),
                    disp
                )?;
            }
        }
        Ok(())
    })
}

fn parse_num_or_err<T: std::str::FromStr>(flag: &str, s: &str) -> io::Result<T> {
    s.parse()
        .map_err(|_| bad_input(format!("invalid {flag} '{s}'")))
}

fn run_find_subcommand(args: &[String]) -> io::Result<()> {
    let mut target = resolve_abs_cwd(".");
    let mut terms: Vec<String> = Vec::new();
    let modes = QueryModes::default();
    let mut skip_ignored = true;
    let mut include_hidden = true;
    let mut print0 = false;
    let mut allow_root = false;
    let mut max_results: Option<usize> = None;
    let mut has_narrowing = false;

    let mut i = 0;
    if i < args.len() && !args[i].starts_with('-') {
        let abs = resolve_abs_cwd(&args[i]);
        ensure_existing_dir(&args[i], &abs).map_err(bad_input)?;
        target = abs;
        i += 1;
    }

    let target_str = target.to_string_lossy().to_string();
    let base_depth = slash_depth(&target_str);

    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                return write_line_safe(
                    "zf find [PATH] [-name PAT] [-iname PAT] [-path PAT] [-type f|d|l] [-maxdepth N] [-mindepth N] [-size SPEC] [-mtime N] [-empty] [-print0] [--no-ignore] [--allow-root]\n\n\
                     Safe cached `find` wrapper backed by ZenFind's sub-millisecond whole-disk index.",
                );
            }
            "-name" | "-iname" | "-path" | "-ipath" | "-wholename" | "-iwholename" => {
                let flag = args[i].as_str();
                let val = require_next(args, &mut i, "zf find", flag);
                if !is_trivial_pattern(val) {
                    has_narrowing = true;
                }
                let pfx = if flag.starts_with("-i") {
                    "nocase:"
                } else {
                    "case:"
                };
                let is_path = flag.ends_with("path") || flag.ends_with("wholename");
                if is_path {
                    // Normalize `./foo` against the resolved target root so `zf find -path './src/*'` matches!
                    let normalized = if let Some(rest) = val.strip_prefix("./") {
                        if target_str == "/" {
                            format!("/{rest}")
                        } else {
                            format!("{}/{rest}", target_str.trim_end_matches('/'))
                        }
                    } else {
                        val.to_string()
                    };
                    terms.push(format!(
                        "{pfx}path:\"{}\"",
                        escape_query_quotes(&normalized)
                    ));
                } else {
                    terms.push(format!("{pfx}glob:\"{}\"", escape_query_quotes(val)));
                }
            }
            "-type" => match require_next(args, &mut i, "zf find", "-type") {
                "f" => terms.push("regular:".into()),
                "d" => terms.push("folder:".into()),
                "l" => terms.push("symlink:".into()),
                other => {
                    return Err(bad_input(format!(
                        "unsupported -type '{other}' (use f, d, or l)"
                    )));
                }
            },
            "-maxdepth" | "-mindepth" => {
                let flag = args[i].as_str();
                let d: usize = parse_num_or_err(flag, require_next(args, &mut i, "zf find", flag))?;
                if flag == "-maxdepth" {
                    has_narrowing = true;
                }
                let op = if flag == "-maxdepth" { "<=" } else { ">=" };
                terms.push(format!(
                    "depth:{op}{}",
                    base_depth.saturating_add(d).min(255)
                ));
            }
            "-size" => {
                let val = require_next(args, &mut i, "zf find", "-size");
                has_narrowing = true;
                terms.push(format!("size:{}", normalize_size_spec(val)));
            }
            "-mtime" => {
                let val = require_next(args, &mut i, "zf find", "-mtime");
                has_narrowing = true;
                if let Some(d_str) = val.strip_prefix('-') {
                    let d: u64 = parse_num_or_err("-mtime", d_str)?;
                    terms.push(format!("dm:past{d}d"));
                } else if let Some(d_str) = val.strip_prefix('+') {
                    let d: u64 = parse_num_or_err("-mtime", d_str)?;
                    terms.push(format!("dm:before{}d", d.saturating_add(1)));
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
                let flag = args[i].as_str();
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

    let dir_s = target.to_string_lossy().to_string();
    let is_broad = is_umbrella_canon_root(&target);
    if is_broad && !allow_root && max_results == Some(0) && !has_narrowing {
        return Err(bad_input(format!(
            "[zenfind guard] refusing uncapped `-n 0` dump on umbrella root `{dir_s}` (narrow query or pass --allow-root)"
        )));
    }
    let limit = if let Some(n) = max_results {
        if n == 0 { usize::MAX / 2 } else { n }
    } else if is_broad && !allow_root {
        eprintln!(
            "[zenfind guard] capped broad `zf find` on `{dir_s}` at 500 cached results (pass --allow-root or -n N to override)"
        );
        500
    } else {
        5_000
    };

    if dir_s != "/" {
        terms.insert(0, format!("in:\"{}\"", escape_query_quotes(&dir_s)));
    }
    let query = terms.join(" ");
    let resp = query_raw_paths_or_local(
        &query,
        modes,
        &SearchOptions {
            sort: SortBy::PathAsc,
            limit,
            offset: 0,
            include_hidden,
            skip_ignored,
        },
    )?;

    let completed = write_raw_paths(resp.chunks, None, print0)?;
    if completed && max_results.is_none() && resp.total_matches > resp.count as u64 {
        eprintln!(
            "[zenfind find] showing {} of {} matches (pass -n N or narrow query)",
            format_count(resp.count as u64),
            format_count(resp.total_matches)
        );
    }
    Ok(())
}

fn main() {
    install_sigpipe_ignore();
    let mut raw_args = Vec::new();
    for os in std::env::args_os().skip(1) {
        match os.into_string() {
            Ok(s) => raw_args.push(s),
            Err(_) => {
                eprintln!("zf error: invalid UTF-8 in command-line argument");
                std::process::exit(2);
            }
        }
    }
    if let Some(first) = raw_args.first().map(|s| s.as_str()) {
        let sub_res = match first {
            "tree" => Some(("zf tree", run_tree_subcommand(&raw_args[1..]))),
            "find" => Some(("zf find", run_find_subcommand(&raw_args[1..]))),
            "stats" | "du" => Some(("zf stats", run_stats_subcommand(&raw_args[1..]))),
            "recent" => Some(("zf recent", run_recent_subcommand(&raw_args[1..]))),
            "gain" => {
                let json = raw_args[1..].iter().any(|a| a == "--json");
                Some(("zf gain", write_line_safe(&render_gain_report(json))))
            }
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

    let opts = parse_cli(&raw_args);
    let res = match opts.mode {
        Mode::Search => run_search(&opts),
        Mode::Reindex => run_reindex(&opts.roots),
        Mode::Status => run_status(opts.json),
        Mode::Doctor => run_doctor(),
        Mode::AuditAgents { fix } => std::process::exit(agent_audit::run_audit_agents(fix)),
        Mode::UnwireAgents => std::process::exit(agent_audit::run_unwire_agents()),
        Mode::Telemetry(ref m) => set_telemetry_mode(m)
            .map_err(bad_input)
            .and_then(|msg| write_line_safe(&msg)),
        Mode::Gain => write_line_safe(&render_gain_report(opts.json)),
        Mode::StartDaemon => start_daemon(&opts.roots),
        Mode::StopDaemon => stop_daemon(),
        Mode::LaunchGui => launch_gui(&compose_cli_query(&opts).0),
        Mode::Bench => run_bench(),
        Mode::Completions(ref sh) => completions_script(sh)
            .ok_or_else(|| bad_input(format!("unsupported shell '{sh}' (use bash, zsh, or fish)")))
            .and_then(write_line_safe),
    };
    if let Err(e) = res {
        eprintln!("zf error: {e}");
        std::process::exit(1);
    }
}
