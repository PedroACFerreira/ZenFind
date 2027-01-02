//! `fd`-style command line shared by `zfd` and `zf-shim`, and the search behind `zfd`.

use std::env;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::common::{
    check_existing_dir, depth_term, dir_slash_prefix, exact_depth_term, is_trivial_pattern,
    next_str, normalize_changed_before, normalize_changed_within, normalize_fd_size_spec,
    note_capped, one_of, os_args_to_str, quoted, resolve_abs_from, resolve_guarded_limit,
    take_short_str, warn_if_unindexed, write_line_safe, write_raw_paths, write_rich_hits,
};
use zenfind_core::paths::{is_umbrella_canon_root, slash_depth};
use zenfind_core::protocol::{query_raw_hits_or_local, query_raw_paths_or_local};
use zenfind_core::query::{QueryModes, SortBy, expand_brace_globs, has_brace_alternation};
use zenfind_core::search::SearchOptions;
use zenfind_core::telemetry::record_event;

pub const TYPE_FILE: u8 = 1 << 0;
pub const TYPE_DIR: u8 = 1 << 1;
pub const TYPE_SYMLINK: u8 = 1 << 2;
pub const TYPE_FIFO: u8 = 1 << 3;
pub const TYPE_SOCK: u8 = 1 << 4;
pub const TYPE_BLK: u8 = 1 << 5;
pub const TYPE_CHR: u8 = 1 << 6;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdSizeLimit {
    Min(u64),
    Max(u64),
    Exact(u64),
}

impl FdSizeLimit {
    pub fn matches(self, len: u64) -> bool {
        match self {
            Self::Min(n) => len >= n,
            Self::Max(n) => len <= n,
            Self::Exact(n) => len == n,
        }
    }
}

pub fn parse_strict_fd_size(raw: &str) -> Result<FdSizeLimit, &'static str> {
    let (sign, rest) = if let Some(r) = raw.strip_prefix('+') {
        (1i8, r)
    } else if let Some(r) = raw.strip_prefix('-') {
        (-1i8, r)
    } else {
        (0i8, raw)
    };
    let digits_end = rest
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(rest.len());
    if digits_end == 0 {
        return Err("bad_size");
    }
    let n = rest[..digits_end].parse::<u64>().map_err(|_| "bad_size")?;
    let mult: u64 = match rest[digits_end..].to_ascii_lowercase().as_str() {
        "b" => 1,
        "k" | "kb" => 1_000,
        "ki" | "kib" => 1_024,
        "m" | "mb" => 1_000_000,
        "mi" | "mib" => 1_048_576,
        "g" | "gb" => 1_000_000_000,
        "gi" | "gib" => 1_073_741_824,
        "t" | "tb" => 1_000_000_000_000,
        "ti" | "tib" => 1_099_511_627_776,
        _ => return Err("bad_size"),
    };
    let bytes = n.checked_mul(mult).ok_or("bad_size")?;
    Ok(match sign {
        1 => FdSizeLimit::Min(bytes),
        -1 => FdSizeLimit::Max(bytes),
        _ => FdSizeLimit::Exact(bytes),
    })
}

/// The query terms for the file types in `mask`.
pub fn type_terms(mask: u8) -> Vec<&'static str> {
    [
        (TYPE_FILE, "regular:"),
        (TYPE_DIR, "folder:"),
        (TYPE_SYMLINK, "symlink:"),
    ]
    .into_iter()
    .filter_map(|(bit, term)| (mask & bit != 0).then_some(term))
    .collect()
}

/// `$pfx` plus the first name of the alternative `$flag` is in, or plus `other`.
macro_rules! flag_reason {
    ($pfx:literal, $flag:expr, $($name:literal $(| $alias:literal)*),+ $(,)?) => {
        match $flag {
            $($name $(| $alias)* => concat!($pfx, $name),)+
            _ => concat!($pfx, "other"),
        }
    };
}
pub(crate) use flag_reason;

/// Command line of `zfd` or `fd`, before either decides what it means for the search.
#[derive(Default)]
pub struct FdFlags {
    pub pat_kind: FdPatKind,
    pub case_sensitive: Option<bool>,
    pub full_path: bool,
    pub strip_cwd_prefix: Option<bool>,
    pub include_hidden: bool,
    pub skip_ignored: bool,
    pub ignore_parent: bool,
    pub ignore_vcs: bool,
    pub require_git: bool,
    pub absolute_path: bool,
    pub list_details: bool,
    pub json: bool,
    pub jsonl: bool,
    pub count_only: bool,
    pub allow_root: bool,
    pub print0: bool,
    pub quiet: bool,
    pub prune: bool,
    pub want_empty: bool,
    pub want_executable: bool,
    pub color: String,
    pub hyperlink: String,
    pub gen_completions: Option<String>,
    pub max_results: Option<usize>,
    pub max_depth: Option<usize>,
    pub min_depth: Option<usize>,
    pub one_file_system: bool,
    pub size_specs: Vec<String>,
    pub size_limits: Vec<FdSizeLimit>,
    pub changed_within: Option<String>,
    pub changed_before: Option<String>,
    pub raw_changed_within: Option<String>,
    pub raw_changed_before: Option<String>,
    pub base_dir: Option<String>,
    pub owner_spec: Option<String>,
    pub and_patterns: Vec<String>,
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

fn parse_type_token(val: &str, mode: FdMode, flags: &mut FdFlags) -> Result<(), &'static str> {
    let standalone = mode == FdMode::StandaloneZfd;
    for part in val.split(',').filter(|s| !s.is_empty()) {
        match part {
            "f" | "file" => flags.type_mask |= TYPE_FILE,
            "d" | "dir" | "directory" => flags.type_mask |= TYPE_DIR,
            "l" | "symlink" => flags.type_mask |= TYPE_SYMLINK,
            "e" | "empty" => flags.want_empty = true,
            "x" | "executable" if !standalone => flags.want_executable = true,
            "p" | "pipe" if !standalone => flags.type_mask |= TYPE_FIFO,
            "s" | "socket" if !standalone => flags.type_mask |= TYPE_SOCK,
            "b" | "block-device" if !standalone => flags.type_mask |= TYPE_BLK,
            "c" | "char-device" if !standalone => flags.type_mask |= TYPE_CHR,
            _ => return Err("unsupported_fd_type"),
        }
    }
    if val.is_empty() {
        return Err("unsupported_fd_type");
    }
    Ok(())
}

/// `fd` rejects an unknown value even when a later flag overrides it.
fn strict_color(val: &str, mode: FdMode) -> Result<&str, &'static str> {
    (matches!(val, "auto" | "always" | "never") || mode == FdMode::StandaloneZfd)
        .then_some(val)
        .ok_or("bad_color")
}

/// `1M` reads as a month but would be lowercased to one minute; `fd` rejects it too. `zf` keeps its
/// case-insensitive units.
fn reject_upper_m_unit(spec: &str) -> Result<&str, &'static str> {
    let b = spec.as_bytes();
    let ambiguous = (1..b.len()).any(|i| {
        b[i] == b'M'
            && b[..i]
                .trim_ascii_end()
                .last()
                .is_some_and(u8::is_ascii_digit)
            && !b.get(i + 1).is_some_and(u8::is_ascii_alphabetic)
    });
    if ambiguous {
        Err("time unit `M` is ambiguous: use `min` or `month`")
    } else {
        Ok(spec)
    }
}

/// True when `reason` came from `-x`, `-X`, `--exec`, or `--exec-batch`.
pub fn is_fd_exec_reason(reason: &str) -> bool {
    matches!(
        reason,
        "exec_flag"
            | "unsupported_short:-x"
            | "unsupported_short:-X"
            | "unsupported_long:--exec"
            | "unsupported_long:--exec-batch"
    )
}

fn unsupported_fd_short_reason(ch: u8) -> &'static str {
    match ch {
        b'x' => "unsupported_short:-x",
        b'X' => "unsupported_short:-X",
        b'l' => "unsupported_short:-l",
        b'L' => "unsupported_short:-L",
        b'o' => "unsupported_short:-o",
        b'C' => "unsupported_short:-C",
        b'n' => "unsupported_short:-n",
        _ => "unsupported_short:other",
    }
}

#[rustfmt::skip]
fn unsupported_fd_long_reason(flag: &str) -> &'static str {
    flag_reason!(
        "unsupported_long:", flag,
        "--exec", "--exec-batch", "--batch-size", "--exact", "--and", "--relative-path",
        "--list-details", "--prune", "--size", "--owner", "--format", "--ignore-file", "--hyperlink",
        "--ignore-contain", "--show-errors", "--path-separator", "--strip-cwd-prefix",
        "--gen-completions",
        "--no-ignore-vcs" | "--ignore-vcs",
        "--no-require-git" | "--require-git",
        "--no-ignore-parent" | "--ignore-parent",
        "--no-hidden" | "--ignore",
        "--follow" | "--no-follow",
        "--changed-within" | "--change-newer-than" | "--newer" | "--changed-after",
        "--changed-before" | "--change-older-than" | "--older",
        "--one-file-system" | "--mount" | "--xdev",
    )
}

pub fn parse_fd_flags(raw_args: &[OsString], mode: FdMode) -> Result<FdFlags, &'static str> {
    let args = os_args_to_str(raw_args)?;
    let standalone = mode == FdMode::StandaloneZfd;
    let mut f = FdFlags {
        pat_kind: if standalone {
            FdPatKind::Auto
        } else {
            FdPatKind::Regex
        },
        skip_ignored: true,
        ignore_parent: true,
        ignore_vcs: true,
        require_git: true,
        color: "auto".into(),
        hyperlink: "never".into(),
        ..Default::default()
    };
    let (mut globbed, mut fixed, mut exact_depth, mut ranged) = (false, false, false, false);
    let mut follow_err: Option<&'static str> = None;
    let parse_depth = |v: &str| v.parse::<usize>().map_err(|_| "bad_depth");
    let parse_lim = |v: &str| v.parse::<usize>().map_err(|_| "bad_limit");
    let push_ext = |exts: &mut Vec<String>, v: &str| {
        let e = v.trim_start_matches('.').to_ascii_lowercase();
        if !e.is_empty() || !standalone {
            exts.push(e);
        }
    };

    let (mut i, mut pos_only) = (0usize, false);
    while i < args.len() {
        let a = args[i];
        if !pos_only && a == "--" {
            pos_only = true;
            i += 1;
            continue;
        }
        if !pos_only && a.starts_with("--") {
            let (flag, eq_val) = a.split_once('=').map_or((a, None), |(fl, v)| (fl, Some(v)));
            match (flag, eq_val) {
                ("--help", None) => return Err("help"),
                ("--version", None) => return Err("version"),
                ("--exec" | "--exec-batch", _) => return Err(unsupported_fd_long_reason(flag)),
                ("--hidden", None) => f.include_hidden = true,
                ("--no-hidden", None) => f.include_hidden = false,
                ("--no-ignore", None) => f.skip_ignored = false,
                ("--ignore", None) => f.skip_ignored = true,
                ("--no-ignore-vcs", None) if standalone => f.skip_ignored = false,
                ("--no-ignore-vcs", None) => f.ignore_vcs = false,
                ("--ignore-vcs", None) if !standalone => f.ignore_vcs = true,
                ("--no-ignore-parent", None) if !standalone => f.ignore_parent = false,
                ("--ignore-parent", None) if !standalone => f.ignore_parent = true,
                ("--no-require-git", None) if !standalone => f.require_git = false,
                ("--require-git", None) if !standalone => f.require_git = true,
                ("--unrestricted", None) => (f.include_hidden, f.skip_ignored) = (true, false),
                ("--follow", None) if !standalone => follow_err = Some("unsupported_long:--follow"),
                ("--no-follow", None) if !standalone => follow_err = None,
                ("--one-file-system" | "--mount" | "--xdev", None) if !standalone => {
                    f.one_file_system = true;
                }
                ("--case-sensitive", None) => f.case_sensitive = Some(true),
                ("--ignore-case", None) => f.case_sensitive = Some(false),
                ("--glob", None) => (f.pat_kind, globbed) = (FdPatKind::Glob, true),
                ("--fixed-strings" | "--literal", None) => {
                    (f.pat_kind, fixed) = (FdPatKind::Fixed, true);
                }
                // Undoes an earlier `--glob`, but not `--fixed-strings`.
                ("--regex", None) if !fixed => (f.pat_kind, globbed) = (FdPatKind::Regex, false),
                ("--regex", None) => (f.pat_kind, globbed) = (FdPatKind::Fixed, false),
                ("--absolute-path", None) => f.absolute_path = true,
                ("--full-path", None) => f.full_path = true,
                ("--print0", None) => f.print0 = true,
                ("--quiet" | "--has-results", None) => f.quiet = true,
                ("--list-details", None) if standalone => f.list_details = true,
                ("--count", None) if standalone => f.count_only = true,
                ("--json", None) if standalone => f.json = true,
                ("--jsonl", None) if standalone => f.jsonl = true,
                ("--allow-root", None) if standalone => f.allow_root = true,
                ("--prune", None) if !standalone => f.prune = true,
                ("--strip-cwd-prefix", None | Some("always")) => f.strip_cwd_prefix = Some(true),
                ("--strip-cwd-prefix", Some("never")) => f.strip_cwd_prefix = Some(false),
                ("--strip-cwd-prefix", Some("auto")) => f.strip_cwd_prefix = None,
                ("--strip-cwd-prefix", Some(_)) => return Err("bad_strip_cwd_prefix"),
                ("--hyperlink", None | Some("auto")) if !standalone => f.hyperlink = "auto".into(),
                ("--hyperlink", Some("never")) if !standalone => f.hyperlink = "never".into(),
                ("--hyperlink", Some("always")) if !standalone => f.hyperlink = "always".into(),
                ("--hyperlink", Some(_)) if !standalone => return Err("bad_hyperlink"),
                ("--show-errors", None) => {}
                _ => {
                    let mut val =
                        || eq_val.map_or_else(|| next_str(&args, &mut i, "missing_opt_val"), Ok);
                    match flag {
                        "--color" => f.color = strict_color(val()?, mode)?.into(),
                        "--max-depth" => (f.max_depth, ranged) = (Some(parse_depth(val()?)?), true),
                        "--min-depth" => (f.min_depth, ranged) = (Some(parse_depth(val()?)?), true),
                        "--exact-depth" => {
                            let d = parse_depth(val()?)?;
                            (f.max_depth, f.min_depth, exact_depth) = (Some(d), Some(d), true);
                        }
                        "--max-results" => f.max_results = Some(parse_lim(val()?)?),
                        "--limit" if standalone => f.max_results = Some(parse_lim(val()?)?),
                        "--threads" => {
                            val()?
                                .parse::<std::num::NonZeroUsize>()
                                .map_err(|_| "bad_threads")?;
                        }
                        "--extension" => push_ext(&mut f.exts, val()?),
                        "--type" => parse_type_token(val()?, mode, &mut f)?,
                        "--exclude" => f.excludes.push(val()?.into()),
                        "--search-path" => f.search_paths.push(val()?.into()),
                        "--and" if !standalone => f.and_patterns.push(val()?.into()),
                        "--owner" if !standalone => f.owner_spec = Some(val()?.into()),
                        "--path-separator" if !standalone => {
                            if val()? != "/" {
                                return Err(unsupported_fd_long_reason(flag));
                            }
                        }
                        "--size" => {
                            let v = val()?;
                            if standalone {
                                f.size_specs.push(normalize_fd_size_spec(v));
                            } else {
                                f.size_limits.push(parse_strict_fd_size(v)?);
                            }
                        }
                        "--changed-within"
                        | "--change-newer-than"
                        | "--newer"
                        | "--changed-after" => {
                            let v = val()?;
                            if standalone {
                                f.changed_within =
                                    Some(normalize_changed_within(reject_upper_m_unit(v)?));
                            } else {
                                reject_upper_m_unit(v).map_err(|_| "bad_time_filter")?;
                                f.raw_changed_within = Some(v.into());
                            }
                        }
                        "--changed-before" | "--change-older-than" | "--older" => {
                            let v = val()?;
                            if standalone {
                                f.changed_before =
                                    Some(normalize_changed_before(reject_upper_m_unit(v)?));
                            } else {
                                reject_upper_m_unit(v).map_err(|_| "bad_time_filter")?;
                                f.raw_changed_before = Some(v.into());
                            }
                        }
                        "--base-directory" => f.base_dir = Some(val()?.into()),
                        "--gen-completions" | "--completions" if standalone => {
                            f.gen_completions = Some(val()?.into());
                        }
                        _ => return Err(unsupported_fd_long_reason(flag)),
                    }
                }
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
                    b'x' | b'X' => return Err(unsupported_fd_short_reason(bytes[j])),
                    b'H' => f.include_hidden = true,
                    b'I' => f.skip_ignored = false,
                    b'u' => (f.include_hidden, f.skip_ignored) = (true, false),
                    b's' => f.case_sensitive = Some(true),
                    b'i' => f.case_sensitive = Some(false),
                    b'g' => (f.pat_kind, globbed) = (FdPatKind::Glob, true),
                    b'F' => (f.pat_kind, fixed) = (FdPatKind::Fixed, true),
                    b'a' => f.absolute_path = true,
                    b'p' => f.full_path = true,
                    b'0' => f.print0 = true,
                    b'q' => f.quiet = true,
                    b'1' => f.max_results = Some(1),
                    b'L' if !standalone => follow_err = Some("unsupported_short:-L"),
                    b'l' if standalone => f.list_details = true,
                    b'c' if standalone => f.count_only = true,
                    b'c' | b'd' | b'e' | b't' | b'E' | b'j' | b'n' | b'S' | b'C' | b'o'
                        if standalone || bytes[j] != b'n' =>
                    {
                        let v = take_short_str(a, j, &args, &mut i, true, "missing_opt_val")?;
                        match bytes[j] {
                            b'c' => f.color = strict_color(v, mode)?.into(),
                            b'd' => (f.max_depth, ranged) = (Some(parse_depth(v)?), true),
                            b'e' => push_ext(&mut f.exts, v),
                            b't' => parse_type_token(v, mode, &mut f)?,
                            b'E' => f.excludes.push(v.into()),
                            b'C' => f.base_dir = Some(v.into()),
                            b'o' if !standalone => f.owner_spec = Some(v.into()),
                            b'o' => return Err(unsupported_fd_short_reason(b'o')),
                            b'j' => {
                                v.parse::<std::num::NonZeroUsize>()
                                    .map_err(|_| "bad_threads")?;
                            }
                            b'n' => f.max_results = Some(parse_lim(v)?),
                            b'S' => {
                                if standalone {
                                    f.size_specs.push(normalize_fd_size_spec(v));
                                } else {
                                    f.size_limits.push(parse_strict_fd_size(v)?);
                                }
                            }
                            _ => unreachable!(),
                        }
                        break;
                    }
                    _ => return Err(unsupported_fd_short_reason(bytes[j])),
                }
                j += 1;
            }
            i += 1;
            continue;
        }
        f.positionals.push(a.into());
        i += 1;
    }

    if let Some(err) = follow_err {
        return Err(err);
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
        None => zenfind_core::paths::canonicalize(&raw_cwd).unwrap_or_else(|_| raw_cwd.clone()),
    };

    let dot_is_text = matches!(flags.pat_kind, FdPatKind::Fixed | FdPatKind::Glob);
    let try_explicit_dir = |p: &str| -> Option<PathBuf> {
        (!dot_is_text && (p == "." || p == ".." || p.starts_with('/') || p.starts_with("./")))
            .then(|| resolve_abs_from(&cwd, p))
            .filter(|r| r.is_dir())
    };
    let resolve_all =
        |v: &[String]| -> Vec<PathBuf> { v.iter().map(|s| resolve_abs_from(&cwd, s)).collect() };

    let args = &flags.positionals;
    let mut explicit_dirs = !flags.search_paths.is_empty();
    let (pattern, mut dirs) = if !flags.search_paths.is_empty() {
        let pat = args.first().filter(|p| dot_is_text || *p != ".").cloned();
        (pat, resolve_all(&flags.search_paths))
    } else {
        match args.as_slice() {
            [] => (None, vec![cwd.clone()]),
            [one]
                if try_explicit_dir(one).is_some()
                    || (!dot_is_text && (one.starts_with('/') || one.starts_with("./"))) =>
            {
                explicit_dirs = true;
                (None, vec![resolve_abs_from(&cwd, one)])
            }
            [one] => (Some(one.clone()), vec![cwd.clone()]),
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
        .any(|s| Path::new(s).is_absolute() || zenfind_core::paths::is_abs_bytes(s.as_bytes()));
    let strip_prefix =
        (!flags.absolute_path && !any_cli_abs && dirs.iter().all(|d| d.starts_with(&cwd)))
            .then(|| dir_slash_prefix(&cwd));
    Ok(FdPlan {
        flags,
        pattern,
        dirs,
        explicit_dirs,
        strip_prefix,
    })
}

fn has_regex_meta(pat: &str) -> bool {
    pat.bytes().any(|b| b".^$*+?()[]{}\\|".contains(&b))
}

fn build_branch_query(plan: &FdPlan, search_dir: &Path) -> String {
    let flags = &plan.flags;
    let mut terms: Vec<String> = Vec::with_capacity(10);
    let dir_str = search_dir.to_string_lossy();
    if dir_str != "/" {
        terms.push(quoted("in", &dir_str));
    }
    let root_px = regex::escape(dir_str.trim_end_matches('/'));
    if let Some(ref pat) = plan.pattern {
        let eff_kind = match flags.pat_kind {
            FdPatKind::Auto if !has_regex_meta(pat) => FdPatKind::Fixed,
            FdPatKind::Auto
                if regex::bytes::Regex::new(pat).is_err()
                    && (pat.contains(['*', '?']) || has_brace_alternation(pat)) =>
            {
                FdPatKind::Glob
            }
            FdPatKind::Auto => FdPatKind::Regex,
            other => other,
        };
        let pfx = match (flags.full_path, eff_kind) {
            (true, FdPatKind::Fixed) => "path:lit",
            (false, FdPatKind::Fixed) => "lit",
            (_, FdPatKind::Regex) => "regex",
            (_, FdPatKind::Glob) => "glob",
            (_, FdPatKind::Auto) => unreachable!(),
        };
        let alts = match eff_kind {
            FdPatKind::Glob => expand_brace_globs(pat, 64),
            _ => Vec::new(),
        };
        terms.push(if flags.full_path && eff_kind == FdPatKind::Glob {
            let full_re_parts: Vec<String> = alts
                .iter()
                .map(|raw_a| {
                    let norm_a: std::borrow::Cow<'_, str> = if cfg!(windows) && raw_a.contains('\\')
                    {
                        std::borrow::Cow::Owned(raw_a.replace('\\', "/"))
                    } else {
                        std::borrow::Cow::Borrowed(raw_a.as_str())
                    };
                    let a = norm_a.strip_prefix("./").unwrap_or(&norm_a);
                    if a == "**" {
                        format!("^{root_px}/.*$")
                    } else if let Some(rest) = a.strip_prefix("**/") {
                        format!("^{root_px}/(?:.+/)?{}$", fd_glob_to_regex(rest))
                    } else if zenfind_core::paths::is_abs_bytes(a.as_bytes()) {
                        format!("^{}$", fd_glob_to_regex(a))
                    } else if a.starts_with('*') {
                        format!("^(?:{root_px}/)?{}$", fd_glob_to_regex(a))
                    } else {
                        format!("^{root_px}/{}$", fd_glob_to_regex(a))
                    }
                })
                .collect();
            let combined = if full_re_parts.len() == 1 {
                full_re_parts.into_iter().next().unwrap()
            } else {
                format!("(?:{})", full_re_parts.join("|"))
            };
            quoted("pathregex", &combined)
        } else if alts.len() > 1 {
            one_of(&alts.iter().map(|a| quoted("glob", a)).collect::<Vec<_>>())
        } else {
            quoted(pfx, pat)
        });
    }
    if !flags.exts.is_empty() {
        terms.push(quoted("ext", &flags.exts.join(";")));
    }
    let types = type_terms(flags.type_mask);
    if !types.is_empty() {
        terms.push(one_of(&types));
    } else if !flags.size_specs.is_empty() {
        terms.push("regular:".into());
    }
    // In `fd`, `-t e` (`--type empty`) intersects with `-t f` / `-t d` rather than OR-ing with them!
    if flags.want_empty {
        terms.push("empty:".into());
    }
    terms.extend(flags.size_specs.iter().map(|sp| quoted("size", sp)));
    let times = [&flags.changed_within, &flags.changed_before];
    terms.extend(times.into_iter().flatten().map(|t| quoted("dm", t)));
    let base_depth = slash_depth(&dir_str);
    for (op, opt) in [("<=", flags.max_depth), (">=", flags.min_depth)] {
        if let Some(d) = opt {
            if let Some(exact) = exact_depth_term(op, base_depth, d) {
                terms.push(exact);
            } else {
                terms.push(depth_term(op, base_depth, d));
                if (1..=512).contains(&d) {
                    let quant = if op == "<=" {
                        format!("1,{d}")
                    } else {
                        format!("{d},")
                    };
                    terms.push(quoted(
                        "pathregex",
                        &format!("^{root_px}(?:/[^/]+){{{quant}}}$"),
                    ));
                }
            }
        }
    }

    for ex in &flags.excludes {
        let ex_norm: std::borrow::Cow<'_, str> = if cfg!(windows) && ex.contains('\\') {
            std::borrow::Cow::Owned(ex.replace('\\', "/"))
        } else {
            std::borrow::Cow::Borrowed(ex.as_str())
        };
        let dir_only = ex_norm.ends_with('/');
        let raw_trimmed = ex_norm.trim_end_matches('/').trim_start_matches("./");
        let mut base_res: Vec<String> = Vec::new();
        for trimmed in expand_brace_globs(raw_trimmed, 64) {
            let (up, rest) = if let Some(rest) = trimmed.strip_prefix("**/") {
                ("(?:.+/)?", rest)
            } else if !trimmed.contains('/') {
                ("(?:.+/)?", &trimmed[..])
            } else {
                ("", trimmed.strip_prefix('/').unwrap_or(&trimmed))
            };
            if rest.is_empty() {
                continue;
            }
            // Fast O(1) indexed subtree pushdown when `rest` is a literal single component
            // (`-E target`, `-E node_modules`, `-E .git`) not appearing in `dir_str` itself!
            let unanchored_single = !up.is_empty()
                && !rest.contains(['*', '?', '[', ']', '{', '}', '!', '\\', '/'])
                && !dir_str.split('/').any(|seg| seg == rest);
            if unanchored_single {
                terms.push(quoted("!case:indir", rest));
                if dir_only {
                    terms.push(quoted("!folder:case:glob", rest));
                } else {
                    terms.push(quoted("!case:glob", rest));
                }
                continue;
            }
            base_res.push(format!("{root_px}/{up}{}", fd_glob_to_regex(rest)));
        }
        if !base_res.is_empty() {
            // Real `fd` evaluates `-E` / `--exclude` globs case-sensitively regardless of `-i`!
            let base_re = if base_res.len() == 1 {
                format!("(?-i)^{}", base_res[0])
            } else {
                format!("(?-i)^(?:{})", base_res.join("|"))
            };
            if dir_only {
                terms.push(format!(
                    "!{}",
                    quoted("pathregex", &format!("{base_re}/.+$"))
                ));
                let itself = quoted("pathregex", &format!("{base_re}$"));
                terms.push(format!("!<folder: {itself}>"));
            } else {
                let itself_or_below = format!("{base_re}(?:/.*)?$");
                terms.push(format!("!{}", quoted("pathregex", &itself_or_below)));
            }
        }
    }

    terms.join(" ")
}

fn unescape_globset_utf8_hex(body: &str) -> Option<String> {
    if !body.contains(r"\x") {
        return Some(body.to_owned());
    }
    let b = body.as_bytes();
    let mut out = String::with_capacity(body.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\\' && b.get(i + 1) == Some(&b'\\') {
            out.push_str(r"\\");
            i += 2;
            continue;
        }
        if b[i] == b'\\'
            && b.get(i + 1) == Some(&b'x')
            && i + 4 <= b.len()
            && let Ok(hi_str) = std::str::from_utf8(&b[i + 2..i + 4])
            && let Ok(first_byte) = u8::from_str_radix(hi_str, 16)
            && first_byte >= 0x80
        {
            let mut raw_utf8 = vec![first_byte];
            i += 4;
            while i + 4 <= b.len()
                && b[i] == b'\\'
                && b[i + 1] == b'x'
                && let Ok(hs) = std::str::from_utf8(&b[i + 2..i + 4])
                && let Ok(nb) = u8::from_str_radix(hs, 16)
                && nb >= 0x80
            {
                raw_utf8.push(nb);
                i += 4;
            }
            let decoded = std::str::from_utf8(&raw_utf8).ok()?;
            out.push_str(&regex::escape(decoded));
            continue;
        }
        let ch = body[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    Some(out)
}

/// Convert an `fd` glob (`literal_separator = true`) into a Rust regex fragment using `globset::GlobBuilder`
/// (the exact same glob compiler `fd` uses!) so `*` and `?` never cross `/`, `**` works in every position,
/// and edge-case bracket classes (`[_-]`, `[!-a]`, `[!]a]`) always produce valid `regex::bytes::Regex` syntax.
fn fd_glob_to_regex(glob: &str) -> String {
    if let Ok(compiled) = globset::GlobBuilder::new(glob)
        .literal_separator(true)
        .build()
    {
        let raw = compiled.regex();
        let body = raw
            .strip_prefix("(?-u)")
            .unwrap_or(raw)
            .strip_prefix('^')
            .and_then(|s| s.strip_suffix('$'))
            .unwrap_or(raw);
        match unescape_globset_utf8_hex(body) {
            Some(uni) => format!("(?:{uni})"),
            None => format!("(?-u:{body})"),
        }
    } else {
        regex::escape(glob)
    }
}

fn has_smartcase_uppercase(pat: &str, is_regex: bool) -> bool {
    if !is_regex {
        return pat.chars().any(char::is_uppercase);
    }
    let mut escaped = false;
    for ch in pat.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch.is_uppercase() {
            return true;
        }
    }
    false
}

/// Run the standalone `zfd` CLI execution path.
pub fn run_standalone_zfd(plan: &FdPlan) -> i32 {
    search(plan).unwrap_or_else(|msg| {
        eprintln!("zfd: {msg}");
        1
    })
}

fn search(plan: &FdPlan) -> Result<i32, String> {
    let flags = &plan.flags;
    if plan.explicit_dirs {
        for d in &plan.dirs {
            if let Err(not_dir) = check_existing_dir(d) {
                let reason = if not_dir {
                    "is not a directory"
                } else {
                    "does not exist"
                };
                return Err(format!("Search path '{}' {reason}", d.display()));
            }
        }
    }

    if flags.pat_kind == FdPatKind::Glob
        && let Some(pat) = &plan.pattern
    {
        globset::GlobBuilder::new(pat)
            .literal_separator(true)
            .build()
            .map_err(|e| e.to_string())?;
    }

    let is_regex_pat = match flags.pat_kind {
        FdPatKind::Regex => true,
        FdPatKind::Glob | FdPatKind::Fixed => false,
        FdPatKind::Auto => plan
            .pattern
            .as_deref()
            .is_some_and(|p| regex::bytes::Regex::new(p).is_ok()),
    };
    let modes = QueryModes {
        match_case: flags.case_sensitive.unwrap_or_else(|| {
            plan.pattern
                .as_deref()
                .is_some_and(|p| has_smartcase_uppercase(p, is_regex_pat))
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
        || !flags.size_specs.is_empty()
        || flags.changed_within.is_some()
        || flags.changed_before.is_some()
        || flags.max_depth.is_some();

    let effective_limit = if flags.quiet {
        1
    } else {
        match resolve_guarded_limit(
            umbrella_dir.map(PathBuf::as_path),
            flags.allow_root,
            has_narrowing,
            flags.max_results,
            flags.count_only,
            2_000,
        ) {
            Ok(lim) => lim,
            Err(msg) => {
                eprintln!("{msg}");
                return Ok(2);
            }
        }
    };

    let query = plan
        .dirs
        .iter()
        .map(|d| build_branch_query(plan, d))
        .collect::<Vec<_>>()
        .join(" | ");
    let opts = SearchOptions {
        sort: SortBy::PathAsc,
        limit: effective_limit,
        offset: 0,
        include_hidden: flags.include_hidden,
        skip_ignored: flags.skip_ignored,
    };

    let index_err = |e| format!("cannot query index: {e}");
    let write_err = |e| format!("write error: {e}");
    let finish = |completed: bool, shown: u64, total: u64| {
        if completed && flags.max_results.is_none() {
            note_capped("zenfind", shown, total);
        }
        Ok(0)
    };

    if flags.quiet || (!flags.json && !flags.jsonl && !flags.list_details) {
        let client_t0 = std::time::Instant::now();
        let resp = query_raw_paths_or_local(&query, modes, &opts).map_err(index_err)?;
        let tag = resp.mode("daemon_paths", "offline_paths");
        let record_done = |daemon_us: u64, total_matches: u64| {
            let wall_us = (client_t0.elapsed().as_micros() as u64).max(daemon_us);
            record_event("zfd", tag, wall_us, total_matches);
        };
        if resp.total_matches == 0 && warn_if_unindexed("zfd", &plan.dirs) {
            record_done(resp.elapsed_us, resp.total_matches);
            return Ok(1);
        }
        if flags.quiet {
            record_done(resp.elapsed_us, resp.total_matches);
            return Ok(i32::from(resp.total_matches == 0));
        }
        if flags.count_only {
            write_line_safe(&resp.total_matches.to_string()).map_err(write_err)?;
            record_done(resp.elapsed_us, resp.total_matches);
            return Ok(0);
        }
        let strip = plan.strip_prefix.as_deref().map(str::as_bytes);
        let done = write_raw_paths(resp.chunks, strip, flags.print0).map_err(write_err)?;
        record_done(resp.elapsed_us, resp.total_matches);
        return finish(done, resp.count as u64, resp.total_matches);
    }

    let client_t0 = std::time::Instant::now();
    let resp = query_raw_hits_or_local(&query, modes, &opts)
        .map_err(|e| format!("cannot open index: {e} (run `zf --reindex`)"))?;
    let total = resp.total_matches;
    let daemon_us = resp.elapsed_us;
    let tag = resp.mode("daemon_query", "offline_query");
    if total == 0 && warn_if_unindexed("zfd", &plan.dirs) {
        let wall_us = (client_t0.elapsed().as_micros() as u64).max(daemon_us);
        record_event("zfd", tag, wall_us, total);
        return Ok(1);
    }
    if flags.json {
        crate::common::write_streaming_json(resp).map_err(write_err)?;
        let wall_us = (client_t0.elapsed().as_micros() as u64).max(daemon_us);
        record_event("zfd", tag, wall_us, total);
        return Ok(0);
    }
    let (shown, strip) = (resp.count as u64, plan.strip_prefix.as_deref());
    let ok = write_rich_hits(resp.chunks, strip, flags.jsonl, false).map_err(write_err)?;
    let wall_us = (client_t0.elapsed().as_micros() as u64).max(daemon_us);
    record_event("zfd", tag, wall_us, total);
    finish(ok, shown, total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_full_path_glob_chars_use_literal_path_prefix() {
        let cwd = std::env::current_dir().unwrap();
        let flags = FdFlags {
            full_path: true,
            pat_kind: FdPatKind::Fixed,
            ..Default::default()
        };
        let plan = FdPlan {
            flags,
            pattern: Some("a*b".to_string()),
            dirs: vec![cwd.clone()],
            explicit_dirs: false,
            strip_prefix: None,
        };
        let q = build_branch_query(&plan, &cwd);
        assert!(q.contains("path:lit:\"a*b\""), "unexpected query: {q}");
        let parsed = zenfind_core::query::ParsedQuery::parse(&q);
        assert_eq!(parsed.branches.len(), 1);
        assert_eq!(parsed.branches[0].path_must.len(), 1);
        assert!(parsed.branches[0].name_must.is_empty());
    }
}
