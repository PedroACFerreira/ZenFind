//! `zfd` — Drop-in cached `fd` replacement powered by ZenFind's sub-millisecond whole-disk index.

use std::ffi::OsString;

use zenfind_cli::common::{install_sigpipe_ignore, write_line_safe};
use zenfind_cli::fd_engine::{plan_zfd, run_standalone_zfd};

fn print_help() {
    let _ = write_line_safe(
        "zfd (ZenFind fd-compatible CLI) — Sub-millisecond cached file finder with hang protection\n\n\
         USAGE:\n\
           zfd [OPTIONS] [PATTERN] [PATH...]\n\n\
         OPTIONS:\n\
           -H, --hidden              Include hidden files and directories\n\
           -I, --no-ignore           Include built-in ignored directories (.git, node_modules, target, .venv, ...)\n\
           -u, --unrestricted        Equivalent to -HI\n\
           -s, --case-sensitive      Case-sensitive search\n\
           -i, --ignore-case         Case-insensitive search (smart-case is default)\n\
           -g, --glob                Glob pattern matching\n\
           -F, --fixed-strings       Treat pattern as literal substring\n\
           -p, --full-path           Match pattern against full path\n\
           -e, --extension <EXT>     Filter by file extension (repeatable)\n\
           -t, --type <TYPE>         Filter by type: f (regular file), d (directory), l (symlink), e (empty)\n\
           -d, --max-depth <N>       Maximum directory depth relative to search root\n\
               --min-depth <N>       Minimum directory depth relative to search root\n\
               --exact-depth <N>     Exact directory depth relative to search root\n\
           -E, --exclude <PATTERN>   Exclude matching names/paths (repeatable)\n\
           -S, --size <SPEC>         Filter by file size (e.g. +10m, -100k, >1mb)\n\
               --changed-within <T>  Modified within timeframe (e.g. 15m, 3h, 7d, 2w, today, week)\n\
               --changed-before <T>  Modified before timeframe or date (e.g. 7d, 2026-12-01)\n\
               --search-path <DIR>   Add search root directory (repeatable)\n\
               --base-directory <D>  Change working directory before searching\n\
           -a, --absolute-path       Show absolute paths\n\
           -l, --list-details        Show file size, modified time, and path\n\
           -0, --print0              Separate results with NUL byte\n\
           -q, --quiet               Exit 0 if any match exists, 1 otherwise (no output)\n\
           -1                        Limit output to first single result\n\
           -n, --max-results <N>     Limit output to N results (default: 5000; 0 = unlimited)\n\
           -c, --count               Print only total match count\n\
               --json                Structured JSON output\n\
               --jsonl               Compact newline-delimited JSON (one hit per line)\n\
               --allow-root          Allow uncapped listings on umbrella root directories\n\
               --gen-completions <S> Print shell completion script (bash | zsh | fish)\n\
           -V, --version             Print version\n\
           -h, --help                Show this help\n\n\
         NOTE:\n\
           zfd queries ZenFind's cached index (smart-case, skips .git/node_modules/target/.venv by default;\n\
           for exact .gitignore evaluation use `fd` via `zf-shim`).",
    );
}

fn zfd_completions_script(shell: &str) -> Option<&'static str> {
    match shell {
        "bash" => Some(
            "complete -W \"-H --hidden -I --no-ignore -u --unrestricted -s --case-sensitive -i --ignore-case -g --glob -F --fixed-strings -p --full-path -e --extension -t --type -d --max-depth --min-depth --exact-depth -E --exclude -S --size --changed-within --changed-before --search-path --base-directory -a --absolute-path -l --list-details -0 --print0 -q --quiet -1 -n --max-results -c --count --json --jsonl --allow-root --gen-completions -V --version -h --help\" zfd",
        ),
        "zsh" => Some(
            "#compdef zfd\n_arguments '*:pattern:' '-H[Include hidden]' '-I[Include ignored]' '-u[Unrestricted]' '-s[Case sensitive]' '-i[Ignore case]' '-g[Glob]' '-F[Fixed strings]' '-p[Full path]' '-e[Extension]:ext:' '-t[Type]:type:(f d l e)' '-d[Max depth]:depth:' '-E[Exclude]:pattern:' '-S[Size]:size:' '-a[Absolute path]' '-l[List details]' '-0[NUL-separated]' '-q[Quiet]' '-n[Max results]:count:' '-c[Count only]' '--json[JSON]' '--jsonl[JSONL]' '--gen-completions[Completions]:shell:(bash zsh fish)' '-h[Help]' '-V[Version]'",
        ),
        "fish" => Some(
            "complete -c zfd -s H -l hidden -d 'Include hidden'\ncomplete -c zfd -s I -l no-ignore -d 'Include ignored'\ncomplete -c zfd -s g -l glob -d 'Glob pattern'\ncomplete -c zfd -s F -l fixed-strings -d 'Fixed strings'\ncomplete -c zfd -s e -l extension -r -d 'Filter extension'\ncomplete -c zfd -s t -l type -r -a 'f d l e' -d 'Filter type'\ncomplete -c zfd -s d -l max-depth -r -d 'Max depth'\ncomplete -c zfd -s q -l quiet -d 'Quiet exit status'\ncomplete -c zfd -s n -l max-results -r -d 'Max results'\ncomplete -c zfd -s c -l count -d 'Count only'\ncomplete -c zfd -l json -d 'JSON output'\ncomplete -c zfd -l gen-completions -r -a 'bash zsh fish' -d 'Shell completions'",
        ),
        _ => None,
    }
}

fn main() {
    install_sigpipe_ignore();
    let raw_args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match plan_zfd(&raw_args) {
        Ok(plan) => {
            if let Some(ref sh) = plan.flags.gen_completions {
                match zfd_completions_script(sh) {
                    Some(s) => {
                        let _ = write_line_safe(s);
                        std::process::exit(0);
                    }
                    None => {
                        eprintln!("zfd: unsupported shell '{sh}' (use bash, zsh, or fish)");
                        std::process::exit(2);
                    }
                }
            }
            std::process::exit(run_standalone_zfd(&plan))
        }
        Err("help") => print_help(),
        Err("version") => {
            let _ = write_line_safe(&format!("zfd {}", env!("CARGO_PKG_VERSION")));
        }
        Err("exec_flag") => {
            eprintln!(
                "zfd: `-x`/`-X` is intentionally not built into zfd — pipe cleanly via `zfd -0 ... | xargs -0 <cmd>`"
            );
            std::process::exit(2);
        }
        Err(reason) => {
            eprintln!("zfd: invalid arguments ({reason}; run `zfd --help`)");
            std::process::exit(2);
        }
    }
}
