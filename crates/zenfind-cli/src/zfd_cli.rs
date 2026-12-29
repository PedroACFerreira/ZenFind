//! `zfd` — Drop-in cached `fd` replacement powered by ZenFind's sub-millisecond whole-disk index.

use std::ffi::OsString;

use crate::common::{install_sigpipe_ignore, print_shell_completions, write_line_safe};
use crate::fd_engine::{is_fd_exec_reason, plan_zfd, run_standalone_zfd};

const ZFD_HELP: &str = "\
zfd (ZenFind fd-compatible CLI) — Sub-millisecond cached file finder with hang protection

USAGE:
  zfd [OPTIONS] [PATTERN] [PATH...]

OPTIONS:
  -H, --hidden              Include hidden files and directories
  -I, --no-ignore           Include built-in ignored directories (.git, node_modules, target, .venv, ...)
  -u, --unrestricted        Equivalent to -HI
  -s, --case-sensitive      Case-sensitive search
  -i, --ignore-case         Case-insensitive search (smart-case is default)
  -g, --glob                Glob pattern matching
  -F, --fixed-strings       Treat pattern as literal substring
  -p, --full-path           Match pattern against full path
  -e, --extension <EXT>     Filter by file extension (repeatable)
  -t, --type <TYPE>         Filter by type: f (regular file), d (directory), l (symlink), e (empty)
  -d, --max-depth <N>       Maximum directory depth relative to search root
      --min-depth <N>       Minimum directory depth relative to search root
      --exact-depth <N>     Exact directory depth relative to search root
  -E, --exclude <PATTERN>   Exclude matching names/paths (repeatable)
  -S, --size <SPEC>         Filter by file size (e.g. +10m, -100k, >1mb)
      --changed-within <T>  Modified within timeframe (e.g. 15m, 3h, 7d, 2w, today, week)
      --changed-before <T>  Modified before timeframe or date (e.g. 7d, 2026-12-01)
      --search-path <DIR>   Add search root directory (repeatable)
      --base-directory <D>  Change working directory before searching
  -a, --absolute-path       Show absolute paths
  -l, --list-details        Show file size, modified time, and path
  -0, --print0              Separate results with NUL byte
  -q, --quiet               Exit 0 if any match exists, 1 otherwise (no output)
  -1                        Limit output to first single result
  -n, --max-results <N>     Limit output to N results (default: 5000; 0 = unlimited)
  -c, --count               Print only total match count
      --json                Structured JSON output
      --jsonl               Compact newline-delimited JSON (one hit per line)
      --allow-root          Allow uncapped listings on umbrella root directories
      --gen-completions <S> Print shell completion script (bash | zsh | fish)
  -V, --version             Print version
  -h, --help                Show this help

NOTE:
  zfd queries ZenFind's cached index (smart-case, skips .git/node_modules/target/.venv by default;
  for exact .gitignore evaluation use `fd` via `zf-shim`).";

/// Run as `zfd`.
pub fn zfd_main() {
    install_sigpipe_ignore();
    let raw_args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let code = match plan_zfd(&raw_args) {
        Ok(plan) => match &plan.flags.gen_completions {
            Some(sh) => match print_shell_completions("zfd", sh, ZFD_HELP, &[], "") {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("zfd: {e}");
                    2
                }
            },
            None => run_standalone_zfd(&plan),
        },
        Err("help") => {
            let _ = write_line_safe(ZFD_HELP);
            0
        }
        Err("version") => {
            let _ = write_line_safe(&format!("zfd {}", env!("CARGO_PKG_VERSION")));
            0
        }
        Err(r) if is_fd_exec_reason(r) => {
            eprintln!(
                "zfd: `-x`/`-X` is intentionally not built into zfd — pipe cleanly via `zfd -0 ... | xargs -0 <cmd>`"
            );
            2
        }
        Err(reason) => {
            eprintln!("zfd: invalid arguments ({reason}; run `zfd --help`)");
            2
        }
    };
    std::process::exit(code);
}
