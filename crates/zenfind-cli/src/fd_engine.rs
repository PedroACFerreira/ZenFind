//! `fd`-style command line shared by `zfd` and `zf-shim`, and the search behind `zfd`.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use crate::common::{
    escape_query_quotes, is_trivial_pattern, normalize_changed_before, normalize_changed_within,
    normalize_size_spec, resolve_abs_from, write_line_safe, write_raw_paths, write_rich_hits,
};
use zenfind_core::format_count;
use zenfind_core::index::MmapIndex;
use zenfind_core::paths::{
    bytes_is_under_root, is_umbrella_canon_root, preferred_index_path, preferred_socket_path,
    slash_depth,
};
use zenfind_core::protocol::{
    Request, Response, query_daemon_or_local, query_raw_paths_or_local, send_request,
};
use zenfind_core::query::{QueryModes, SortBy};
use zenfind_core::search::SearchOptions;
use zenfind_core::telemetry::record_event;

pub const TYPE_FILE: u8 = 1 << 0;
pub const TYPE_DIR: u8 = 1 << 1;
pub const TYPE_SYMLINK: u8 = 1 << 2;
const TYPE_EMPTY: u8 = 1 << 3;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FdMode {
    /// Standalone `zfd` CLI (supports `--json`, `--jsonl`, `-l`, `-c/--count`, `--allow-root`, offline mmap fallback).
    StandaloneZfd,
    /// Transparent `zf-shim` (`fd` / `fdfind`): only flags it can answer exactly as `fd` would;
    /// `Err(reason)` leaves the call to the real binary.
    StrictShim,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum FdPatKind {
    #[default]
    Auto,
    Regex,
    Glob,
    Fixed,
}

/// Command line of `zfd` or `fd`, before either decides what it means for the search.
#[derive(Default)]
pub struct FdFlags {
    pub pat_kind: FdPatKind,
    pub case_sensitive: Option<bool>,
    pub full_path: bool,
    pub include_hidden: bool,
    pub skip_ignored: bool,
    pub absolute_path: bool,
    pub list_details: bool,
    pub json: bool,
    pub jsonl: bool,
    pub count_only: bool,
    pub allow_root: bool,
    pub print0: bool,
    pub quiet: bool,
    pub color: String,
    pub gen_completions: Option<String>,
    pub max_results: Option<usize>,
    pub max_depth: Option<usize>,
    pub min_depth: Option<usize>,
    pub size_spec: Option<String>,
    pub changed_within: Option<String>,
    pub changed_before: Option<String>,
    pub base_dir: Option<String>,
    pub exts: Vec<String>,
    pub type_mask: u8,
    pub excludes: Vec<String>,
    pub search_paths: Vec<String>,
    pub positionals: Vec<String>,
}

/// A `zfd` search.
pub struct FdPlan {
    pub flags: FdFlags,
    pub pattern: Option<String>,
    pub dirs: Vec<PathBuf>,
    pub explicit_dirs: bool,
    pub strip_prefix: Option<String>,
}

fn parse_type_token(val: &str, mode: FdMode, mask: &mut u8) -> Result<(), &'static str> {
    match val {
        "f" | "file" => *mask |= TYPE_FILE,
        "d" | "dir" | "directory" => *mask |= TYPE_DIR,
        "l" | "symlink" => *mask |= TYPE_SYMLINK,
        "e" | "empty" if mode == FdMode::StandaloneZfd => *mask |= TYPE_EMPTY,
        _ => return Err("unsupported_fd_type"),
    }
    Ok(())
}

fn take_short_val<'a>(
    cur: &'a str,
    byte_idx: usize,
    args: &'a [&'a str],
    i: &mut usize,
) -> Result<&'a str, &'static str> {
    let tail = &cur[byte_idx + 1..];
    if !tail.is_empty() {
        Ok(if let Some(stripped) = tail.strip_prefix('=') {
            stripped
        } else {
            tail
        })
    } else {
        *i += 1;
        args.get(*i).copied().ok_or("missing_opt_val")
    }
}

/// `fd` rejects an unknown value even when a later flag overrides it.
fn strict_color(val: &str, mode: FdMode) -> Result<&str, &'static str> {
    let known = matches!(val, "auto" | "always" | "never");
    (known || mode == FdMode::StandaloneZfd)
        .then_some(val)
        .ok_or("bad_color")
}

pub fn parse_fd_flags(raw_args: &[OsString], mode: FdMode) -> Result<FdFlags, &'static str> {
    let args: Vec<&str> = raw_args
        .iter()
        .map(|os| os.to_str().ok_or("non_utf8"))
        .collect::<Result<_, _>>()?;
    let standalone = mode == FdMode::StandaloneZfd;
    let mut f = FdFlags {
        pat_kind: if standalone {
            FdPatKind::Auto
        } else {
            FdPatKind::Regex
        },
        case_sensitive: None,
        skip_ignored: true,
        color: "auto".into(),
        ..Default::default()
    };
    let (mut globbed, mut fixed) = (false, false);
    let (mut exact_depth, mut ranged) = (false, false);
    let parse_depth = |v: &str| v.parse::<usize>().map_err(|_| "bad_depth");

    let mut i = 0usize;
    let mut pos_only = false;
    while i < args.len() {
        let a = args[i];
        if !pos_only && a == "--" {
            pos_only = true;
            i += 1;
            continue;
        }
        if !pos_only && a.starts_with("--") {
            let (flag, eq_val) = match a.split_once('=') {
                Some((fl, v)) => (fl, Some(v)),
                None => (a, None),
            };
            if eq_val.is_none() {
                let mut matched = true;
                match flag {
                    "--help" => return Err("help"),
                    "--version" => return Err("version"),
                    "--exec" | "--exec-batch" => return Err("exec_flag"),
                    "--hidden" => f.include_hidden = true,
                    "--no-ignore" => f.skip_ignored = false,
                    "--no-ignore-vcs" | "--no-ignore-parent" if standalone => {
                        f.skip_ignored = false
                    }
                    "--unrestricted" => (f.include_hidden, f.skip_ignored) = (true, false),
                    "--case-sensitive" => f.case_sensitive = Some(true),
                    "--ignore-case" => f.case_sensitive = Some(false),
                    "--glob" => (f.pat_kind, globbed) = (FdPatKind::Glob, true),
                    "--fixed-strings" | "--literal" => {
                        (f.pat_kind, fixed) = (FdPatKind::Fixed, true)
                    }
                    "--regex" if standalone => f.pat_kind = FdPatKind::Regex,
                    "--absolute-path" => f.absolute_path = true,
                    "--full-path" if standalone => f.full_path = true,
                    "--print0" => f.print0 = true,
                    "--quiet" | "--has-results" => f.quiet = true,
                    "--list-details" if standalone => f.list_details = true,
                    "--count" if standalone => f.count_only = true,
                    "--json" if standalone => f.json = true,
                    "--jsonl" if standalone => f.jsonl = true,
                    "--allow-root" if standalone => f.allow_root = true,
                    "--strip-cwd-prefix" | "--show-errors" if standalone => {}
                    _ => matched = false,
                }
                if matched {
                    i += 1;
                    continue;
                }
            }
            let known_val = matches!(
                flag,
                "--color"
                    | "--max-depth"
                    | "--min-depth"
                    | "--exact-depth"
                    | "--max-results"
                    | "--extension"
                    | "--type"
                    | "--exclude"
                    | "--search-path"
            ) || (standalone
                && matches!(
                    flag,
                    "--limit"
                        | "--base-directory"
                        | "--size"
                        | "--changed-within"
                        | "--changed-before"
                        | "--gen-completions"
                        | "--completions"
                ));
            if !known_val {
                return Err("unsupported_long");
            }
            let val = match eq_val {
                Some(v) => v,
                None => {
                    i += 1;
                    args.get(i).copied().ok_or("missing_opt_val")?
                }
            };
            match flag {
                "--color" => f.color = strict_color(val, mode)?.to_string(),
                "--max-depth" => (f.max_depth, ranged) = (Some(parse_depth(val)?), true),
                "--min-depth" => (f.min_depth, ranged) = (Some(parse_depth(val)?), true),
                "--exact-depth" => {
                    let d = parse_depth(val)?;
                    (f.max_depth, f.min_depth, exact_depth) = (Some(d), Some(d), true);
                }
                "--max-results" | "--limit" => {
                    f.max_results = Some(val.parse().map_err(|_| "bad_limit")?)
                }
                "--extension" => {
                    let e = val.trim_start_matches('.').to_ascii_lowercase();
                    if !e.is_empty() || !standalone {
                        f.exts.push(e);
                    }
                }
                "--type" => parse_type_token(val, mode, &mut f.type_mask)?,
                "--exclude" => f.excludes.push(val.to_string()),
                "--size" => f.size_spec = Some(normalize_size_spec(val)),
                "--changed-within" => f.changed_within = Some(normalize_changed_within(val)),
                "--changed-before" => f.changed_before = Some(normalize_changed_before(val)),
                "--search-path" => f.search_paths.push(val.to_string()),
                "--base-directory" => f.base_dir = Some(val.to_string()),
                "--gen-completions" | "--completions" => f.gen_completions = Some(val.to_string()),
                _ => unreachable!(),
            }
            i += 1;
            continue;
        }
        if !pos_only && a.starts_with('-') && a.len() > 1 {
            let bytes = a.as_bytes();
            let mut j = 1usize;
            while j < bytes.len() {
                match bytes[j] {
                    b'h' => return Err("help"),
                    b'V' => return Err("version"),
                    b'x' | b'X' => return Err("exec_flag"),
                    b'H' => f.include_hidden = true,
                    b'I' => f.skip_ignored = false,
                    b'u' => (f.include_hidden, f.skip_ignored) = (true, false),
                    b's' => f.case_sensitive = Some(true),
                    b'i' => f.case_sensitive = Some(false),
                    b'g' => (f.pat_kind, globbed) = (FdPatKind::Glob, true),
                    b'F' => (f.pat_kind, fixed) = (FdPatKind::Fixed, true),
                    b'a' => f.absolute_path = true,
                    b'p' if standalone => f.full_path = true,
                    b'0' => f.print0 = true,
                    b'q' => f.quiet = true,
                    b'1' => f.max_results = Some(1),
                    b'l' if standalone => f.list_details = true,
                    b'c' if standalone => f.count_only = true,
                    b'c' => {
                        f.color = strict_color(take_short_val(a, j, &args, &mut i)?, mode)?.into();
                        break;
                    }
                    b'd' => {
                        (f.max_depth, ranged) = (
                            Some(parse_depth(take_short_val(a, j, &args, &mut i)?)?),
                            true,
                        );
                        break;
                    }
                    b'n' if standalone => {
                        f.max_results = Some(
                            take_short_val(a, j, &args, &mut i)?
                                .parse()
                                .map_err(|_| "bad_limit")?,
                        );
                        break;
                    }
                    b'e' => {
                        let v = take_short_val(a, j, &args, &mut i)?
                            .trim_start_matches('.')
                            .to_ascii_lowercase();
                        if !v.is_empty() || !standalone {
                            f.exts.push(v);
                        }
                        break;
                    }
                    b't' => {
                        parse_type_token(
                            take_short_val(a, j, &args, &mut i)?,
                            mode,
                            &mut f.type_mask,
                        )?;
                        break;
                    }
                    b'E' => {
                        f.excludes
                            .push(take_short_val(a, j, &args, &mut i)?.to_string());
                        break;
                    }
                    b'S' if standalone => {
                        f.size_spec =
                            Some(normalize_size_spec(take_short_val(a, j, &args, &mut i)?));
                        break;
                    }
                    _ => return Err("unsupported_short"),
                }
                j += 1;
            }
            i += 1;
            continue;
        }
        f.positionals.push(a.to_string());
        i += 1;
    }

    let conflict = globbed && fixed || exact_depth && ranged || f.quiet && f.max_results.is_some();
    if !standalone && conflict {
        return Err("conflicting_flags");
    }
    Ok(f)
}

pub fn plan_zfd(raw_args: &[OsString]) -> Result<FdPlan, &'static str> {
    let flags = parse_fd_flags(raw_args, FdMode::StandaloneZfd)?;
    let raw_cwd = env::current_dir().map_err(|_| "no_cwd")?;
    let cwd = match &flags.base_dir {
        Some(bd) => resolve_abs_from(&raw_cwd, bd),
        None => fs::canonicalize(&raw_cwd).unwrap_or_else(|_| raw_cwd.clone()),
    };

    let dot_is_text = matches!(flags.pat_kind, FdPatKind::Fixed | FdPatKind::Glob);
    let try_explicit_dir = |p: &str| -> Option<PathBuf> {
        if !dot_is_text && (p == "." || p == ".." || p.starts_with('/') || p.starts_with("./")) {
            let resolved = resolve_abs_from(&cwd, p);
            resolved.is_dir().then_some(resolved)
        } else {
            None
        }
    };
    let resolve_all =
        |v: &[String]| -> Vec<PathBuf> { v.iter().map(|s| resolve_abs_from(&cwd, s)).collect() };

    let args = &flags.positionals;
    let mut explicit_dirs = !flags.search_paths.is_empty();
    let (pattern, mut dirs): (Option<String>, Vec<PathBuf>) = if !flags.search_paths.is_empty() {
        let pat = args.first().filter(|p| dot_is_text || *p != ".");
        (pat.cloned(), resolve_all(&flags.search_paths))
    } else {
        match args.as_slice() {
            [] => (None, vec![cwd.clone()]),
            [one] => match try_explicit_dir(one) {
                Some(dir) => {
                    explicit_dirs = true;
                    (None, vec![dir])
                }
                None if !dot_is_text && (one.starts_with('/') || one.starts_with("./")) => {
                    // Explicit path-shaped positional that does not exist
                    explicit_dirs = true;
                    (None, vec![resolve_abs_from(&cwd, one)])
                }
                None => (Some(one.clone()), vec![cwd.clone()]),
            },
            [dot, rest @ ..] if dot == "." && !dot_is_text => {
                explicit_dirs = true;
                (None, resolve_all(rest))
            }
            [first, rest @ ..] => {
                explicit_dirs = true;
                match args.iter().map(|s| try_explicit_dir(s)).collect() {
                    Some(all_dirs) => (None, all_dirs),
                    None => (Some(first.clone()), resolve_all(rest)),
                }
            }
        }
    };
    if dirs.is_empty() {
        dirs.push(cwd.clone());
    }
    let any_cli_abs = flags
        .search_paths
        .iter()
        .chain(args)
        .any(|s| s.starts_with('/'));
    let strip_prefix =
        (!flags.absolute_path && !any_cli_abs && dirs.iter().all(|d| d.starts_with(&cwd)))
            .then(|| format!("{}/", cwd.to_string_lossy().trim_end_matches('/')));
    Ok(FdPlan {
        flags,
        pattern,
        dirs,
        explicit_dirs,
        strip_prefix,
    })
}

fn is_auto_regex(pat: &str) -> bool {
    pat.bytes()
        .any(|b| matches!(b, b'^' | b'$' | b'[' | b'(' | b'\\' | b'|' | b'+'))
}

fn build_branch_query(plan: &FdPlan, search_dir: &Path) -> String {
    let flags = &plan.flags;
    let mut terms: Vec<String> = Vec::with_capacity(10);
    let dir_str = search_dir.to_string_lossy();
    if dir_str != "/" {
        terms.push(format!("in:\"{}\"", escape_query_quotes(&dir_str)));
    }
    if let Some(ref pat) = plan.pattern {
        let esc = escape_query_quotes(pat);
        if flags.full_path {
            match flags.pat_kind {
                FdPatKind::Fixed | FdPatKind::Glob => terms.push(format!("path:\"{esc}\"")),
                FdPatKind::Auto if !is_auto_regex(pat) => terms.push(format!("path:\"{esc}\"")),
                // `QueryModes.match_path` makes this look at whole paths.
                FdPatKind::Regex | FdPatKind::Auto => terms.push(format!("regex:\"{esc}\"")),
            }
        } else {
            match flags.pat_kind {
                FdPatKind::Fixed => terms.push(format!("lit:\"{esc}\"")),
                FdPatKind::Glob => terms.push(format!("glob:\"{esc}\"")),
                FdPatKind::Regex => terms.push(format!("regex:\"{esc}\"")),
                FdPatKind::Auto => {
                    if is_auto_regex(pat) {
                        terms.push(format!("regex:\"{esc}\""));
                    } else if pat.contains('*') || pat.contains('?') {
                        terms.push(format!("glob:\"{esc}\""));
                    } else {
                        terms.push(format!("lit:\"{esc}\""));
                    }
                }
            }
        }
    }
    if !flags.exts.is_empty() {
        terms.push(format!(
            "ext:\"{}\"",
            escape_query_quotes(&flags.exts.join(";"))
        ));
    }
    let mut type_alts: Vec<&'static str> = Vec::with_capacity(4);
    if (flags.type_mask & TYPE_FILE) != 0 {
        type_alts.push("regular:");
    }
    if (flags.type_mask & TYPE_DIR) != 0 {
        type_alts.push("folder:");
    }
    if (flags.type_mask & TYPE_SYMLINK) != 0 {
        type_alts.push("symlink:");
    }
    if type_alts.len() == 1 {
        terms.push(type_alts[0].into());
    } else if type_alts.len() > 1 {
        terms.push(format!("<{}>", type_alts.join(" | ")));
    }
    // In `fd`, `-t e` (`--type empty`) intersects with `-t f` / `-t d` rather than OR-ing with them!
    if (flags.type_mask & TYPE_EMPTY) != 0 {
        terms.push("empty:".into());
    }
    if let Some(ref sz) = flags.size_spec {
        terms.push(format!("size:\"{}\"", escape_query_quotes(sz)));
    }
    if let Some(ref cw) = flags.changed_within {
        terms.push(format!("dm:\"{}\"", escape_query_quotes(cw)));
    }
    if let Some(ref cb) = flags.changed_before {
        terms.push(format!("dm:\"{}\"", escape_query_quotes(cb)));
    }
    let base_depth = slash_depth(&dir_str);
    if let Some(md) = flags.max_depth {
        terms.push(format!(
            "depth:<={}",
            base_depth.saturating_add(md).min(255)
        ));
    }
    if let Some(mn) = flags.min_depth {
        terms.push(format!(
            "depth:>={}",
            base_depth.saturating_add(mn).min(255)
        ));
    }

    let root_trim = dir_str.trim_end_matches('/');
    for ex in &flags.excludes {
        let trimmed = ex.trim_end_matches('/').trim_start_matches("./");
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains('/') {
            let full_pat = if trimmed.starts_with('/') || trimmed.starts_with('*') {
                trimmed.to_string()
            } else if root_trim.is_empty() {
                format!("/{trimmed}")
            } else {
                format!("{root_trim}/{trimmed}")
            };
            let esc = escape_query_quotes(&full_pat);
            terms.push(format!("!glob:\"{esc}\""));
            if !full_pat.ends_with('*') {
                terms.push(format!("!glob:\"{esc}/*\""));
            }
        } else {
            let esc = escape_query_quotes(trimmed);
            terms.push(format!("!glob:\"*/{esc}\""));
            terms.push(format!("!glob:\"*/{esc}/*\""));
        }
    }

    terms.join(" ")
}

fn warn_if_unindexed(dirs: &[PathBuf]) -> bool {
    let roots: Vec<String> = {
        let sock = preferred_socket_path();
        if let Ok(Response::Status(st)) =
            send_request(&sock, &Request::Status, std::time::Duration::from_secs(1))
        {
            st.roots.into_iter().map(|r| r.path).collect()
        } else if let Ok(idx) = MmapIndex::open(&preferred_index_path()) {
            idx.roots.into_iter().map(|r| r.path).collect()
        } else {
            return false;
        }
    };
    if roots.is_empty() {
        return false;
    }
    let mut any_unindexed = false;
    for dir in dirs {
        let ds = dir.to_string_lossy();
        let db = ds.trim_end_matches('/').as_bytes();
        let db = if db.is_empty() { b"/" as &[u8] } else { db };
        let covered = roots.iter().any(|r| {
            let rb = r.trim_end_matches('/').as_bytes();
            let rb = if rb.is_empty() { b"/" as &[u8] } else { rb };
            bytes_is_under_root(db, rb) || bytes_is_under_root(rb, db)
        });
        if !covered {
            eprintln!(
                "zfd: warning: directory '{}' is not covered by ZenFind's index (run `zf --reindex --root \"{}\"` or check `zf --status`)",
                dir.display(),
                dir.display()
            );
            any_unindexed = true;
        }
    }
    any_unindexed
}

/// Run the standalone `zfd` CLI execution path.
pub fn run_standalone_zfd(plan: &FdPlan) -> i32 {
    let flags = &plan.flags;
    if plan.explicit_dirs {
        for d in &plan.dirs {
            if !d.exists() {
                eprintln!("zfd: Search path '{}' does not exist", d.display());
                return 1;
            }
            if !d.is_dir() {
                eprintln!("zfd: Search path '{}' is not a directory", d.display());
                return 1;
            }
        }
    }

    let modes = QueryModes {
        match_case: flags.case_sensitive.unwrap_or_else(|| {
            plan.pattern
                .as_deref()
                .is_some_and(|p| p.chars().any(char::is_uppercase))
        }),
        match_path: flags.full_path,
        // `build_branch_query` already wraps regex patterns in explicit `regex:"..."` tokens!
        regex_mode: false,
        ..QueryModes::default()
    };

    let umbrella_dir = plan.dirs.iter().find(|d| is_umbrella_canon_root(d));
    let has_narrowing = plan
        .pattern
        .as_deref()
        .is_some_and(|p| !is_trivial_pattern(p))
        || !flags.exts.is_empty()
        || flags.size_spec.is_some()
        || flags.changed_within.is_some()
        || flags.changed_before.is_some()
        || flags.max_depth.is_some();

    if let Some(u) = umbrella_dir
        && !flags.allow_root
        && !has_narrowing
        && !flags.quiet
        && (flags.count_only || flags.max_results == Some(0))
    {
        eprintln!(
            "[zenfind guard] refusing unconstrained full-root sweep on `{}` (pass a pattern, -e EXT, or --allow-root)",
            u.display()
        );
        return 2;
    }

    let effective_limit = if flags.quiet {
        1
    } else if flags.count_only {
        0
    } else if let Some(n) = flags.max_results {
        if n == 0 { usize::MAX / 2 } else { n }
    } else if let Some(u) = umbrella_dir
        && !flags.allow_root
    {
        let cap = if has_narrowing { 2_000 } else { 500 };
        eprintln!(
            "[zenfind guard] capped broad query on `{}` at {cap} cached results (pass --allow-root or -n N to override)",
            u.display()
        );
        cap
    } else {
        5_000
    };

    let branches: Vec<String> = plan
        .dirs
        .iter()
        .map(|d| build_branch_query(plan, d))
        .collect();
    let query = branches.join(" | ");
    let opts = SearchOptions {
        sort: SortBy::PathAsc,
        limit: effective_limit,
        offset: 0,
        include_hidden: flags.include_hidden,
        skip_ignored: flags.skip_ignored,
    };

    if flags.quiet || (!flags.json && !flags.jsonl && !flags.list_details) {
        let resp = match query_raw_paths_or_local(&query, modes, &opts) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("zfd: cannot query index: {e}");
                return 1;
            }
        };
        record_event("zfd", "daemon_paths", resp.elapsed_us, resp.total_matches);
        if resp.total_matches == 0 && warn_if_unindexed(&plan.dirs) {
            return 1;
        }
        if flags.quiet {
            return if resp.total_matches > 0 { 0 } else { 1 };
        }
        if flags.count_only {
            let _ = write_line_safe(&resp.total_matches.to_string());
            return 0;
        }
        let completed = match write_raw_paths(
            resp.chunks,
            plan.strip_prefix.as_deref().map(str::as_bytes),
            flags.print0,
        ) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("zfd: write error: {e}");
                return 1;
            }
        };
        if completed && flags.max_results.is_none() && resp.total_matches > resp.count as u64 {
            eprintln!(
                "[zenfind] showing {} of {} matches (pass -n N or narrow query)",
                format_count(resp.count as u64),
                format_count(resp.total_matches)
            );
        }
        return 0;
    }

    let resp = match query_daemon_or_local(&query, modes, &opts) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("zfd: cannot open index: {e} (run `zf --reindex`)");
            return 1;
        }
    };
    if resp.total_matches == 0 && warn_if_unindexed(&plan.dirs) {
        return 1;
    }
    if flags.json {
        let _ = write_line_safe(&serde_json::to_string_pretty(&resp).unwrap());
        return 0;
    }
    let completed =
        match write_rich_hits(&resp.hits, plan.strip_prefix.as_deref(), flags.jsonl, false) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("zfd: write error: {e}");
                return 1;
            }
        };
    if completed && flags.max_results.is_none() && resp.total_matches > resp.hits.len() as u64 {
        eprintln!(
            "[zenfind] showing {} of {} matches (pass -n N or narrow query)",
            format_count(resp.hits.len() as u64),
            format_count(resp.total_matches)
        );
    }
    0
}
