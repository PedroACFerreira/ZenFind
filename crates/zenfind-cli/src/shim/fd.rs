//! `fd` / `fdfind` accelerator for `zf-shim`.

use std::cell::RefCell;
use std::collections::HashSet;
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, IsTerminal};
#[cfg(unix)]
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
use std::path::{Path, PathBuf};

use crate::common::{one_of, quoted};
use crate::fd_engine::{
    FdFlags, FdMode, FdPatKind, TYPE_DIR, TYPE_FILE, TYPE_SYMLINK, parse_fd_flags,
};
use crate::fd_rules::{FdRules, RULE_NAMES};
use zenfind_core::paths::{canonicalize, is_same_path, lexical_clean_abs, str_is_under_dir};
use zenfind_core::query::extract_regex_required_literals_min;
use zenfind_core::search::IGNORED_DIR_NAMES;

use super::listing::{
    ALL_TYPES, DevTracker, Listing, SPECIAL_TYPES, Target, Verdict, below, charge_stat,
    has_overlap, has_umbrella, is_broken_or_loop_link_err, is_closed, logical_cwd,
    lookup_gid_by_name_or_num, lookup_uid_by_name_or_num, may_access_bytes, parse_iso_datetime_ns,
    resolve_target, type_of, with_slash,
};
#[cfg(not(unix))]
use super::portable::{MetadataExt, OsStrExt, X_OK};
use super::{Sink, Stop, any_of, base_name, compile_bytes_regex, longest_literal, superset_glob};
#[cfg(unix)]
use libc::X_OK;

#[derive(Clone, Copy)]
struct OwnerCheck {
    uid: Option<(u32, bool)>,
    gid: Option<(u32, bool)>,
}

impl OwnerCheck {
    fn parse(spec: &str) -> Option<Self> {
        let mut parts = spec.split(':');
        let raw_u = parts.next()?;
        let raw_g = parts.next();
        if parts.next().is_some() {
            return None;
        }
        let parse_side = |s: &str, f: fn(&str) -> Option<u32>| -> Option<Option<(u32, bool)>> {
            if s.is_empty() {
                return Some(None);
            }
            let (neg, rest) = match s.strip_prefix('!') {
                Some(r) => (true, r),
                None => (false, s),
            };
            if rest.is_empty() {
                return None;
            }
            Some(Some((f(rest)?, neg)))
        };
        let uid = parse_side(raw_u, lookup_uid_by_name_or_num)?;
        let gid = match raw_g {
            Some(g) => parse_side(g, lookup_gid_by_name_or_num)?,
            None => None,
        };
        if uid.is_none() && gid.is_none() {
            return None;
        }
        Some(Self { uid, gid })
    }

    fn matches(self, m: &fs::Metadata) -> bool {
        self.uid.is_none_or(|(u, neg)| (m.uid() == u) != neg)
            && self.gid.is_none_or(|(g, neg)| (m.gid() == g) != neg)
    }
}

pub(super) struct FdPlan {
    pub(super) flags: FdFlags,
    changed_within_ns: Option<i128>,
    changed_before_ns: Option<i128>,
    owner: Option<OwnerCheck>,
    matcher: Option<regex::bytes::Regex>,
    and_matchers: Vec<regex::bytes::Regex>,
    pattern_targets_hidden: bool,
    narrow: String,
    pub(super) targets: Vec<Target>,
    rules: Vec<FdRules>,
}

impl FdPlan {
    pub(super) fn has_stat_or_xdev(&self) -> bool {
        self.flags.one_file_system
            || self.flags.want_empty
            || self.flags.want_executable
            || (self.flags.type_mask & SPECIAL_TYPES) != 0
            || self.owner.is_some()
            || !self.flags.size_limits.is_empty()
            || self.changed_within_ns.is_some()
            || self.changed_before_ns.is_some()
    }

    pub(super) fn needs_hold_flush(&self) -> bool {
        self.targets.len() > 1 || self.flags.skip_ignored || self.has_stat_or_xdev()
    }
}

/// The regex `fd` matches names (or, with `-p`, absolute paths) against, and a query for a superset.
fn fd_regex(
    pat: &str,
    kind: FdPatKind,
    match_case: bool,
    full_path: bool,
) -> Option<(String, String)> {
    if pat.contains('/') && !full_path {
        return None;
    }
    let field = if full_path { "path:lit" } else { "lit" };
    let term = |lit: &String| quoted(field, lit) + " ";
    let literals = |rx: &str| -> String {
        extract_regex_required_literals_min(rx, match_case, 2)
            .iter()
            .map(term)
            .collect()
    };
    match kind {
        FdPatKind::Fixed => {
            let rx = regex::escape(pat);
            let narrow = literals(&rx);
            Some((rx, narrow))
        }
        FdPatKind::Glob => {
            if pat.is_empty() || !pat.is_ascii() {
                return None;
            }
            let glob = globset::GlobBuilder::new(pat)
                .literal_separator(true)
                .build()
                .ok()?;
            let superset = match (pat.find('{'), pat.rfind('}')) {
                (None, _) => superset_glob(pat),
                (Some(a), Some(b)) if a < b => {
                    superset_glob(&pat[..a]) + "*" + &superset_glob(&pat[b + 1..])
                }
                _ => return None,
            };
            let narrow = if full_path {
                let lit = Some(longest_literal(&superset)).filter(|l| l.len() >= 2);
                lit.as_ref().map_or_else(String::new, term)
            } else {
                any_of(&[superset])
            };
            Some((glob.regex().to_string(), narrow))
        }
        FdPatKind::Regex | FdPatKind::Auto => {
            let class_escape = pat.as_bytes().windows(2).any(|w| {
                w[0] == b'\\' && (w[1].is_ascii_uppercase() || matches!(w[1], b'p' | b'x' | b'u'))
            });
            (!class_escape && !pat.contains("(?")).then(|| (pat.to_string(), literals(pat)))
        }
    }
}

fn gitconfig_has_custom_excludes(path: &Path) -> bool {
    let Ok(f) = fs::File::open(path) else {
        return false;
    };
    let mut buf = Vec::with_capacity(4096);
    if io::Read::read_to_end(&mut io::Read::take(f, 64 * 1024), &mut buf).is_err() {
        return true;
    }
    if buf.len() >= 64 * 1024 {
        return true;
    }
    zenfind_core::simd::CaseFoldNeedle::new("excludesfile").matches(&buf)
        || zenfind_core::simd::CaseFoldNeedle::new("[include").matches(&buf)
}

fn git_config_env_has_custom_excludes() -> bool {
    if let Some(params) = env::var_os("GIT_CONFIG_PARAMETERS")
        && !params.is_empty()
    {
        let bytes = params.as_encoded_bytes();
        if zenfind_core::simd::CaseFoldNeedle::new("excludesfile").matches(bytes)
            || zenfind_core::simd::CaseFoldNeedle::new("include").matches(bytes)
        {
            return true;
        }
    }
    let Some(raw) = env::var_os("GIT_CONFIG_COUNT") else {
        return false;
    };
    let Some(count) = raw.to_str().and_then(|s| s.parse::<usize>().ok()) else {
        return true;
    };
    if count > 64 {
        return true;
    }
    for i in 0..count {
        let Some(raw_key) = env::var_os(format!("GIT_CONFIG_KEY_{i}")) else {
            return true;
        };
        let Some(key) = raw_key.to_str() else {
            return true;
        };
        let Some((section, rest)) = key.split_once('.') else {
            return true;
        };
        if (section.eq_ignore_ascii_case("core") && rest.eq_ignore_ascii_case("excludesfile"))
            || section.eq_ignore_ascii_case("include")
            || section.eq_ignore_ascii_case("includeif")
        {
            return true;
        }
    }
    false
}

pub(super) fn ignore_file_has_active_rules(path: &Path) -> bool {
    let Ok(md) = fs::metadata(path) else {
        return false;
    };
    if !md.is_file() || md.len() > 65_536 {
        return true;
    }
    let Ok(buf) = fs::read(path) else {
        return true;
    };
    buf.split(|&b| b == b'\n').any(|raw| {
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        !line.trim_ascii().is_empty() && !line.starts_with(b"#")
    })
}

fn has_unusual_fd_config(ignore_vcs: bool) -> bool {
    #[cfg(target_os = "macos")]
    const SYS_GITCONFIGS: &[&str] = &[
        "/etc/gitconfig",
        "/opt/homebrew/etc/gitconfig",
        "/usr/local/etc/gitconfig",
    ];
    #[cfg(not(target_os = "macos"))]
    const SYS_GITCONFIGS: &[&str] = &["/etc/gitconfig", "/usr/local/etc/gitconfig"];

    let set = |k: &str| env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    let home = set("HOME").or_else(super::listing::passwd_home_dir);
    let config = set("XDG_CONFIG_HOME").or_else(|| Some(home.as_ref()?.join(".config")));
    let apple_fd = cfg!(target_os = "macos")
        && set("XDG_CONFIG_HOME").is_none()
        && home.as_ref().is_some_and(|h| {
            ignore_file_has_active_rules(&h.join("Library/Application Support/fd/ignore"))
        });
    let fd_unusual = config
        .as_ref()
        .is_none_or(|c| ignore_file_has_active_rules(&c.join("fd/ignore")))
        || apple_fd;
    if fd_unusual || !ignore_vcs {
        return fd_unusual;
    }
    let global_git_unusual = match set("GIT_CONFIG_GLOBAL") {
        Some(p) => gitconfig_has_custom_excludes(&p),
        None => {
            home.as_ref()
                .is_some_and(|h| gitconfig_has_custom_excludes(&h.join(".gitconfig")))
                || config
                    .as_ref()
                    .is_some_and(|c| gitconfig_has_custom_excludes(&c.join("git/config")))
        }
    } || config
        .as_ref()
        .is_some_and(|c| ignore_file_has_active_rules(&c.join("git/ignore")));
    let no_sys = env::var_os("GIT_CONFIG_NOSYSTEM")
        .is_some_and(|v| matches!(v.to_str(), Some("1" | "true" | "yes")));
    let sys_git_unusual = !no_sys
        && (set("GIT_CONFIG_SYSTEM").is_some_and(|p| gitconfig_has_custom_excludes(&p))
            || SYS_GITCONFIGS
                .iter()
                .any(|p| gitconfig_has_custom_excludes(Path::new(p))));
    git_config_env_has_custom_excludes() || global_git_unusual || sys_git_unusual
}

fn ancestors_have_fd_or_ignore(start: Option<&Path>) -> bool {
    let mut cur = start;
    while let Some(dir) = cur {
        if ignore_file_has_active_rules(&dir.join(".fdignore"))
            || ignore_file_has_active_rules(&dir.join(".ignore"))
        {
            return true;
        }
        cur = dir.parent();
    }
    false
}

fn parse_fd_time_cutoff_ns(spec: &str, start_ns: i128) -> Option<i128> {
    if spec.is_empty() || spec.trim_ascii() != spec {
        return None;
    }
    if let Some(epoch) = spec.strip_prefix('@') {
        if epoch.is_empty() || !epoch.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let secs = epoch.parse::<u64>().ok()?;
        return (secs <= i64::MAX as u64).then(|| i128::from(secs) * 1_000_000_000);
    }
    if let Some(ns) = parse_iso_datetime_ns(spec) {
        return Some(ns);
    }
    let mut rest = spec;
    let mut months: u64 = 0;
    let mut days: u64 = 0;
    let mut subday_ns: i128 = 0;
    while !rest.is_empty() {
        let d_end = rest
            .bytes()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(rest.len());
        if d_end == 0 {
            return None;
        }
        let n = rest[..d_end].parse::<u64>().ok()?;
        if n > 100_000_000 {
            return None;
        }
        rest = &rest[d_end..];
        let frac_ns = if let Some(after_dot) = rest.strip_prefix('.') {
            let f_end = after_dot
                .bytes()
                .position(|b| !b.is_ascii_digit())
                .unwrap_or(after_dot.len());
            let f_val = super::listing::parse_frac_ns(&after_dot[..f_end])?;
            rest = &after_dot[f_end..];
            Some(f_val)
        } else {
            None
        };
        rest = rest.trim_start_matches(' ');
        let u_end = rest
            .char_indices()
            .find(|&(_, c)| !c.is_alphabetic())
            .map_or(rest.len(), |(i, _)| i);
        if u_end == 0 {
            return None;
        }
        let unit = &rest[..u_end];
        rest = rest[u_end..].trim_start_matches(' ');
        if unit == "M" {
            return None;
        }
        let unit_ns = match unit.to_lowercase().as_str() {
            "ns" | "nsec" | "nsecs" | "nanosecond" | "nanoseconds" => Some(1i128),
            "us" | "µs" | "μs" | "usec" | "usecs" | "microsecond" | "microseconds" => {
                Some(1_000i128)
            }
            "ms" | "msec" | "msecs" | "millisecond" | "milliseconds" => Some(1_000_000i128),
            "s" | "sec" | "secs" | "second" | "seconds" => Some(1_000_000_000i128),
            "m" | "min" | "mins" | "minute" | "minutes" => Some(60_000_000_000i128),
            "h" | "hr" | "hrs" | "hour" | "hours" => Some(3_600_000_000_000i128),
            "d" | "day" | "days" if frac_ns.is_none() => {
                days = days.checked_add(n)?;
                None
            }
            "w" | "week" | "weeks" if frac_ns.is_none() => {
                days = days.checked_add(n.checked_mul(7)?)?;
                None
            }
            "mo" | "mos" | "month" | "months" if frac_ns.is_none() => {
                months = months.checked_add(n)?;
                None
            }
            "y" | "yr" | "yrs" | "year" | "years" if frac_ns.is_none() => {
                months = months.checked_add(n.checked_mul(12)?)?;
                None
            }
            _ => return None,
        };
        if let Some(scale) = unit_ns {
            let whole = i128::from(n).checked_mul(scale)?;
            let extra = frac_ns.map_or(0, |f| (f * scale) / 1_000_000_000);
            subday_ns = subday_ns.checked_add(whole)?.checked_add(extra)?;
        }
    }
    let base = if months > 0 || days > 0 {
        super::listing::subtract_local_months_days_ns(start_ns, months, days, false)?
    } else {
        start_ns
    };
    base.checked_sub(subday_ns)
}

pub(super) fn parse_fd_args(raw_args: &[OsString], start_ns: i128) -> Result<FdPlan, &'static str> {
    let mut flags = parse_fd_flags(raw_args, FdMode::StrictShim)?;
    let changed_within_ns = match &flags.raw_changed_within {
        Some(s) => Some(parse_fd_time_cutoff_ns(s, start_ns).ok_or("bad_time_filter")?),
        None => None,
    };
    let changed_before_ns = match &flags.raw_changed_before {
        Some(s) => Some(parse_fd_time_cutoff_ns(s, start_ns).ok_or("bad_time_filter")?),
        None => None,
    };
    let owner = match &flags.owner_spec {
        Some(spec) => Some(OwnerCheck::parse(spec).ok_or("bad_owner")?),
        None => None,
    };
    match flags.color.as_str() {
        "never" => {}
        "auto" if flags.quiet || !io::stdout().is_terminal() => {}
        _ => return Err("tty_color"),
    }
    match flags.hyperlink.as_str() {
        "never" => {}
        "auto" if flags.quiet || flags.color == "never" || !io::stdout().is_terminal() => {}
        _ => return Err("tty_hyperlink"),
    }
    flags.max_results = flags.max_results.filter(|&n| n != 0);
    let mut positionals = std::mem::take(&mut flags.positionals).into_iter();
    let pattern = positionals.next();
    let explicit: Vec<String> = if flags.search_paths.is_empty() {
        positionals.collect()
    } else if positionals.next().is_some() {
        return Err("pattern_and_paths");
    } else {
        std::mem::take(&mut flags.search_paths)
    };
    let is_regex = flags.pat_kind == FdPatKind::Regex;
    let pattern = pattern.filter(|p| !p.is_empty() && !(p == "." && is_regex));

    let mut cwd = logical_cwd()?;
    if let Some(dir) = &flags.base_dir {
        let dir = cwd.join(dir);
        // Looking up `.` in it takes the same permission as changing into it.
        if flags.base_dir.as_deref() == Some("") || fs::metadata(dir.join(".")).is_err() {
            return Err("bad_base_directory");
        }
        cwd = canonicalize(&dir).map_err(|_| "bad_base_directory")?;
    }
    let resolve_fd_root = |raw: &str| -> Result<Target, &'static str> {
        let t = resolve_target(raw, &cwd, true)?;
        let lex_abs = lexical_clean_abs(&cwd.join(raw), &cwd);
        if !is_same_path(Path::new(&t.canon), &lex_abs) {
            if flags.full_path {
                return Err("symlink_in_root");
            }
            if flags.skip_ignored {
                let canon_path = Path::new(&t.canon);
                if (flags.ignore_vcs && flags.require_git && !canon_path.join(".git").exists())
                    || (flags.ignore_parent
                        && (ancestors_have_fd_or_ignore(lex_abs.parent())
                            || ancestors_have_fd_or_ignore(canon_path.parent())))
                {
                    return Err("symlink_in_root");
                }
            }
        }
        Ok(t)
    };
    let mut targets = Vec::new();
    if explicit.is_empty() {
        let mut t = resolve_fd_root(".")?;
        if flags.absolute_path {
            t.prefix = with_slash(&t.canon);
        } else if flags.strip_cwd_prefix == Some(false) {
            t.prefix = b"./".to_vec();
        } else if !flags.print0 || flags.strip_cwd_prefix == Some(true) {
            t.prefix.clear();
        }
        targets.push(t);
    } else {
        if flags.strip_cwd_prefix.is_some() {
            return Err("conflicting_flags");
        }
        for raw in &explicit {
            let mut t = resolve_fd_root(raw)?;
            // `-p` matches the folder as typed (`a/../b`, `a//b`), which the index does not know.
            let typed = raw.strip_suffix('/').unwrap_or(raw);
            let typed = typed.trim_start_matches("./");
            if flags.full_path
                && typed != "."
                && raw != "/"
                && cwd.join(typed).as_os_str() != t.canon.as_str()
            {
                return Err("complex_full_path");
            }
            if flags.absolute_path {
                if raw.split('/').any(|c| c == "..") {
                    return Err("dotdot_absolute");
                }
                t.prefix = with_slash(&t.canon);
            } else if raw.starts_with('.') && raw.split('/').all(|c| c.is_empty() || c == ".") {
                t.prefix = b"./".to_vec();
            }
            targets.push(t);
        }
    }

    let (mut matcher, mut narrow) = (None, String::new());
    if let Some(pat) = &pattern {
        let after_anchor = pat.trim_start_matches(['(', '^']);
        let only_hidden = match flags.pat_kind {
            FdPatKind::Fixed => false,
            FdPatKind::Glob => pat.starts_with(['.', '\\', '{']) || pat.starts_with("[."),
            _ => {
                pat[..pat.len() - after_anchor.len()].contains('^')
                    && after_anchor.starts_with(['\\', '['])
                    && after_anchor.get(1..2) == Some(".")
            }
        };
        if only_hidden && !flags.include_hidden {
            return Err("hidden_only_pattern");
        }
        let match_case = flags
            .case_sensitive
            .unwrap_or_else(|| pat.chars().any(char::is_uppercase));
        let (rx, query) =
            fd_regex(pat, flags.pat_kind, match_case, flags.full_path).ok_or("complex_pattern")?;
        matcher = Some(compile_bytes_regex(&rx, !match_case, true, None)?);
        narrow = query;
    }
    let mut and_matchers = Vec::with_capacity(flags.and_patterns.len());
    for ap in &flags.and_patterns {
        let match_case = flags
            .case_sensitive
            .unwrap_or_else(|| ap.chars().any(char::is_uppercase));
        let (rx, q) =
            fd_regex(ap, flags.pat_kind, match_case, flags.full_path).ok_or("complex_pattern")?;
        and_matchers.push(compile_bytes_regex(&rx, !match_case, true, None)?);
        if !q.trim().is_empty() {
            narrow = format!("{narrow} {q}");
        }
    }
    if flags.exts.iter().any(|e| !e.is_ascii() || e.contains('/')) {
        return Err("complex_extension");
    }
    let ext_globs: Vec<_> = flags
        .exts
        .iter()
        .map(|e| superset_glob(&format!("*.{e}")))
        .collect();
    narrow = format!("{narrow} {}", any_of(&ext_globs));

    let has_narrow = !narrow.trim().is_empty() || flags.max_depth.is_some_and(|d| d <= 2);
    if !has_narrow && has_umbrella(&targets) {
        return Err("umbrella_dir");
    }
    if has_overlap(&targets) {
        return Err("overlapping_targets");
    }
    if flags
        .excludes
        .iter()
        .any(|e| e.is_empty() || targets.len() > 1 && e.contains('/'))
    {
        return Err("complex_exclude");
    }
    if flags.skip_ignored && has_unusual_fd_config(flags.ignore_vcs) {
        return Err("fd_config");
    }
    let rules = targets
        .iter()
        .map(|t| {
            FdRules::new(
                &t.canon,
                &cwd,
                &flags.excludes,
                crate::fd_rules::FdIgnoreOpts {
                    read_ignore_files: flags.skip_ignored,
                    ignore_parent: flags.ignore_parent,
                    ignore_vcs: flags.ignore_vcs,
                    require_git: flags.require_git,
                    show_hidden: flags.include_hidden,
                },
            )
        })
        .collect::<Result<Vec<_>, _>>()?;

    let pattern_targets_hidden = pattern
        .iter()
        .chain(&flags.and_patterns)
        .any(|p| p.starts_with('.') || p.contains("/.") || p.contains("\\."));

    Ok(FdPlan {
        flags,
        changed_within_ns,
        changed_before_ns,
        owner,
        matcher,
        and_matchers,
        pattern_targets_hidden,
        narrow,
        targets,
        rules,
    })
}

/// `fd -e ext` looks for the regex `.\.ext$`, whose first `.` takes one whole character: not a line
/// break, and not a byte that is no valid UTF-8. The rest of the name may hold anything.
fn has_fd_extension(name: &[u8], ext: &str) -> bool {
    let Some((stem, tail)) = name.split_at_checked(name.len().wrapping_sub(ext.len() + 1)) else {
        return false;
    };
    tail[0] == b'.'
        && tail[1..].eq_ignore_ascii_case(ext.as_bytes())
        && match stem.last() {
            Some(b) if b.is_ascii() => *b != b'\n',
            _ => stem
                .utf8_chunks()
                .last()
                .is_some_and(|c| c.invalid().is_empty()),
        }
}

/// Whether the pattern and extensions admit `name`; under `-p` the pattern waits for the whole path.
fn fd_name_matches(plan: &FdPlan, name: &[u8]) -> bool {
    let exts = &plan.flags.exts;
    (plan.flags.full_path
        || (plan.matcher.as_ref().is_none_or(|m| m.is_match(name))
            && plan.and_matchers.iter().all(|m| m.is_match(name))))
        && (exts.is_empty() || exts.iter().any(|e| has_fd_extension(name, e)))
}

fn effective_fd_type_mask(flags: &FdFlags) -> u8 {
    let mut mask = flags.type_mask;
    if flags.want_executable {
        mask |= TYPE_FILE;
    }
    if mask == 0 && flags.want_empty {
        mask = TYPE_FILE | TYPE_DIR;
    }
    if mask == 0 && !flags.size_limits.is_empty() {
        mask = TYPE_FILE | TYPE_SYMLINK;
    }
    if mask == 0 { ALL_TYPES } else { mask }
}

/// Whether `fd` can prune hidden `.*` directories before descending during `direct_walk`.
pub(super) fn should_prune_hidden_dirs(plan: &FdPlan, rules: &[FdRules]) -> bool {
    !plan.flags.include_hidden
        && !plan.pattern_targets_hidden
        && !plan.flags.excludes.iter().any(|e| e.starts_with('!'))
        && !rules.iter().any(FdRules::has_whitelists)
}

pub(super) fn run_fd(plan: &mut FdPlan, sink: &mut Sink) -> Result<i32, Stop> {
    if plan.flags.max_depth == Some(0) {
        return Ok(i32::from(plan.flags.quiet));
    }
    const SORT_UP_TO: usize = 1_000;
    let mut rules = std::mem::take(&mut plan.rules);
    let plan = &*plan;
    let flags = &plan.flags;
    let stat_calls = std::cell::Cell::new(0usize);
    let devs = DevTracker::new(&stat_calls);
    let index_of = |t: &Target| plan.targets.iter().position(|x| std::ptr::eq(x, t));
    let judge = |rules: &mut [FdRules], canon: &str, closed: bool| {
        let is_target = plan.targets.iter().any(|t| t.canon == canon);
        if flags.one_file_system && !is_target {
            let mut opened = false;
            for t in plan.targets.iter() {
                if let Some(rel) = below(t, canon) {
                    opened |= devs.on_target_dev(t, rel.as_bytes())?;
                }
            }
            if !opened {
                return Ok(Verdict::Skipped(canon.to_string()));
            }
        }
        if closed {
            return if is_closed(canon) && !is_target {
                Ok(Verdict::Skipped(canon.to_string()))
            } else {
                Err("unreadable_folder")
            };
        }
        let dir = plan
            .targets
            .iter()
            .zip(rules)
            .filter(|(t, _)| below(t, canon).is_some())
            .find_map(|(_, r)| r.first_skipped(canon.as_bytes()));
        Ok(match dir.map(String::from_utf8) {
            Some(Ok(dir)) => Verdict::Skipped(dir),
            _ => Verdict::Walk(canon.to_string()),
        })
    };
    let rule_files = one_of(&RULE_NAMES.map(|n| quoted("glob", n)));
    let wanted_fd = effective_fd_type_mask(flags);
    let is_rule_file = |name: &[u8]| RULE_NAMES.iter().any(|r| r.as_bytes() == name);
    let walk_keep_fd = |name: &[u8], kind: u8| -> bool {
        // Folders too: `.git` and `.jj` mark where one repository's ignore rules end.
        (flags.skip_ignored && is_rule_file(name))
            || (kind & wanted_fd != 0 && fd_name_matches(plan, name))
    };
    let prune_hidden_dirs = should_prune_hidden_dirs(plan, &rules);
    let ignore_bang_cache: std::sync::Mutex<std::collections::HashMap<Vec<u8>, bool>> =
        std::sync::Mutex::new(std::collections::HashMap::new());
    let dir_has_bang_or_unsure = |dir: &Path| -> bool {
        let key = dir.as_os_str().as_bytes();
        if let Ok(g) = ignore_bang_cache.lock()
            && let Some(&cached) = g.get(key)
        {
            return cached;
        }
        let mut hit = false;
        for rf in [".fdignore", ".ignore", ".gitignore"] {
            let mut unsure = false;
            if let Some(bytes) = crate::fd_rules::read_safe_ignore_bytes(&dir.join(rf), &mut unsure)
                && bytes.contains(&b'!')
            {
                hit = true;
                break;
            }
            if unsure {
                hit = true;
                break;
            }
        }
        if let Ok(mut g) = ignore_bang_cache.lock() {
            g.insert(key.to_vec(), hit);
        }
        hit
    };
    let walk_pruned_fd = |full_path: &[u8], name: &[u8], depth: usize| -> bool {
        if !(depth > 0
            && name.starts_with(b".")
            && name != b"."
            && name != b".."
            && !plan.targets.iter().any(|o| {
                let oc = o.canon.as_bytes();
                oc == full_path
                    || (oc.starts_with(full_path) && oc.get(full_path.len()) == Some(&b'/'))
            }))
        {
            return false;
        }
        if name == b".git" || !flags.skip_ignored {
            return true;
        }
        // Guard against `.ignore` / `.fdignore` / `.gitignore` files at or below `target`
        // whitelisting a hidden directory (`!.hidden`), using non-blocking regular-file reads
        // so symlinked or FIFO ignore files never hang the walk.
        let Some(slash) = full_path.iter().rposition(|&b| b == b'/') else {
            return true;
        };
        let parent_bytes = if slash == 0 {
            &b"/"[..]
        } else {
            &full_path[..slash]
        };
        #[cfg(unix)]
        let parent =
            Path::new(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(parent_bytes));
        #[cfg(not(unix))]
        let Ok(parent) = std::str::from_utf8(parent_bytes).map(Path::new) else {
            return false;
        };
        let target_root = plan
            .targets
            .iter()
            .map(|o| Path::new(o.canon.as_str()))
            .filter(|tp| parent.starts_with(tp))
            .max_by_key(|tp| tp.as_os_str().len());
        let mut cur = Some(parent);
        while let Some(dir) = cur {
            if dir_has_bang_or_unsure(dir) {
                return false;
            }
            if target_root.is_none_or(|tp| dir == tp) {
                break;
            }
            cur = dir.parent();
        }
        true
    };
    let mut listing = Listing::for_targets(&plan.targets, &walk_keep_fd);
    if prune_hidden_dirs {
        listing.walk_pruned = Some(&walk_pruned_fd);
    }
    listing.max_depth = flags.max_depth;
    listing.xdev = flags.one_file_system;
    let needs_entry_stat = !flags.size_limits.is_empty()
        || flags.want_empty
        || flags.want_executable
        || (flags.type_mask & SPECIAL_TYPES) != 0
        || plan.owner.is_some()
        || plan.changed_within_ns.is_some()
        || plan.changed_before_ns.is_some();
    if needs_entry_stat
        && !flags.skip_ignored
        && plan.matcher.is_none()
        && plan.and_matchers.is_empty()
        && flags.exts.is_empty()
        && flags.excludes.is_empty()
        && !flags.quiet
        && flags.max_results.is_none()
    {
        listing.stat_calls = Some(&stat_calls);
    }
    for (t, r) in plan.targets.iter().zip(&rules) {
        let base = t.canon.trim_end_matches('/');
        for &ign in IGNORED_DIR_NAMES {
            let Ok(name_str) = std::str::from_utf8(ign) else {
                continue;
            };
            if !r.skips_top_dir(&t.canon, name_str) {
                continue;
            }
            let cand = format!("{base}/{name_str}");
            let holds_target = |o: &Target| str_is_under_dir(&o.canon, &cand);
            if !plan.targets.iter().any(holds_target) {
                listing.pruned.push(cand);
            }
        }
    }
    listing.pruned.sort_unstable();
    listing.pruned.dedup();
    if flags.skip_ignored {
        if flags.max_depth == Some(1) {
            for r in &mut rules {
                r.only_in(HashSet::new());
            }
        } else if plan.narrow.trim().is_empty() {
            let mut found: Vec<HashSet<Vec<u8>>> = vec![HashSet::new(); plan.targets.len()];
            listing.narrow = &rule_files;
            listing.run(
                |canon, closed| judge(&mut rules, canon, closed),
                |_| Ok(true),
                |t, rel, _, _| {
                    let name = base_name(rel);
                    if is_rule_file(name)
                        && let Some(i) = index_of(t)
                    {
                        if flags.one_file_system
                            && let Some(slash) = memchr::memrchr(b'/', rel)
                            && !devs.parent_on_dev(t, &rel[..slash])?
                        {
                            return Ok(true);
                        }
                        let dir = &rel[..rel.len() - name.len()];
                        let full = [t.canon.trim_end_matches('/').as_bytes(), b"/", dir].concat();
                        found[i].insert(full[..full.len() - 1].to_vec());
                    }
                    Ok(true)
                },
            )?;
            for (r, dirs) in rules.iter_mut().zip(found) {
                r.only_in(dirs);
            }
        }
    }
    let lazy_pruned = listing.pruned.clone();
    let lazy_fetch_rule_dirs = |t: &Target| -> Option<HashSet<Vec<u8>>> {
        let guard = zenfind_core::protocol::WatchedGuard {
            dirs: vec![t.canon.clone()],
            pruned: lazy_pruned.clone(),
            target_dirs: if t.canon == "/" {
                Vec::new()
            } else {
                vec![t.canon.clone()]
            },
            skip_dirs: lazy_pruned.clone(),
            dir_trailing_slash: true,
            max_depth: flags.max_depth,
            collapse_ignored: false,
            ..Default::default()
        };
        let resp = zenfind_core::protocol::query_live_shim_paths_with_timeout(
            &rule_files,
            zenfind_core::query::QueryModes::default(),
            &super::listing::shim_search_opts(usize::MAX / 2),
            guard,
            std::time::Duration::from_millis(200),
        )
        .ok()?;
        if resp.offline {
            return None;
        }
        let strip = with_slash(&t.canon);
        let mut dirs = HashSet::new();
        let _ = super::each_path(resp.chunks, |raw| {
            let raw = raw.strip_suffix(b"/").unwrap_or(raw);
            if let Some(rel) = raw.strip_prefix(&strip[..]) {
                let name = base_name(rel);
                if is_rule_file(name) {
                    let dir = &rel[..rel.len() - name.len()];
                    let full = [t.canon.trim_end_matches('/').as_bytes(), b"/", dir].concat();
                    dirs.insert(full[..full.len() - 1].to_vec());
                }
            }
            Ok(true)
        })
        .ok()?;
        Some(dirs)
    };
    listing.type_mask = wanted_fd;
    listing.narrow = &plan.narrow;
    listing.min_depth = flags.min_depth;

    let bare = plan.targets[0].prefix.is_empty();
    let dot = |line: &[u8]| -> &'static [u8] {
        if bare && line.starts_with(b"-") {
            b"./"
        } else {
            b""
        }
    };
    let mut sorted: Vec<Vec<u8>> = Vec::new();
    let mut pruned_prefixes: Vec<Vec<u8>> = Vec::new();
    let mut found = 0usize;
    let max = flags.max_results.unwrap_or(usize::MAX);
    let mut path: Vec<u8> = Vec::with_capacity(512);
    let shared = RefCell::new(rules);
    listing.run(
        |canon, closed| {
            let mut g = shared.borrow_mut();
            let v = judge(&mut g, canon, closed)?;
            if g.iter().any(|r| r.unsure) {
                return Err("unusual_ignore_file");
            }
            Ok(v)
        },
        |_| Ok(true),
        |t, rel, is_dir, _| {
            t.write_canon(rel, &mut path);
            if flags.prune
                && pruned_prefixes
                    .iter()
                    .any(|px| path.starts_with(px) && path.get(px.len()) == Some(&b'/'))
            {
                return Ok(true);
            }
            if is_dir && !flags.size_limits.is_empty() {
                return Ok(true);
            }
            if !fd_name_matches(plan, base_name(rel)) {
                return Ok(true);
            }
            if flags.one_file_system
                && let Some(slash) = memchr::memrchr(b'/', rel)
                && !devs.parent_on_dev(t, &rel[..slash])?
            {
                return Ok(true);
            }
            if flags.full_path
                && (plan.matcher.as_ref().is_some_and(|m| !m.is_match(&path))
                    || plan.and_matchers.iter().any(|m| !m.is_match(&path)))
            {
                return Ok(true);
            }
            let rules = &mut shared.borrow_mut()[index_of(t).unwrap_or(0)];
            if rules.should_lazy_fetch_rules(48)
                && let Some(dirs) = lazy_fetch_rule_dirs(t)
            {
                rules.set_rule_dirs_preserving(dirs);
            }
            let admitted = rules.admits(&path, is_dir);
            if rules.unsure {
                return Err(Stop::Source("unusual_ignore_file"));
            }
            if !admitted {
                return Ok(true);
            }
            if needs_entry_stat {
                charge_stat(&stat_calls).map_err(Stop::Source)?;
                let p = Path::new(OsStr::from_bytes(&path));
                let lmeta = match fs::symlink_metadata(p) {
                    Ok(m) => m,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(true),
                    Err(_) => return Err(Stop::Source("lstat_error")),
                };
                let exact = type_of(lmeta.file_type());
                if (exact & wanted_fd) == 0 {
                    return Ok(true);
                }
                if flags.want_executable && exact == TYPE_FILE && !may_access_bytes(&path, X_OK) {
                    return Ok(true);
                }
                if flags.want_empty {
                    if exact == TYPE_FILE {
                        if lmeta.len() != 0 {
                            return Ok(true);
                        }
                    } else if exact == TYPE_DIR {
                        charge_stat(&stat_calls).map_err(Stop::Source)?;
                        match fs::read_dir(p) {
                            Ok(mut rd) => match rd.next() {
                                None => {}
                                Some(Ok(_)) => return Ok(true),
                                Some(Err(_)) => return Err(Stop::Source("readdir_error")),
                            },
                            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(true),
                            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                                return Ok(true);
                            }
                            Err(_) => return Err(Stop::Source("readdir_error")),
                        }
                    } else {
                        return Ok(true);
                    }
                }
                if let Some(ow) = plan.owner
                    && !ow.matches(&lmeta)
                {
                    return Ok(true);
                }
                if let Some(cutoff) = plan.changed_within_ns {
                    let mtime_ns =
                        i128::from(lmeta.mtime()) * 1_000_000_000 + i128::from(lmeta.mtime_nsec());
                    if mtime_ns <= cutoff {
                        return Ok(true);
                    }
                }
                if let Some(cutoff) = plan.changed_before_ns {
                    let mtime_ns =
                        i128::from(lmeta.mtime()) * 1_000_000_000 + i128::from(lmeta.mtime_nsec());
                    if mtime_ns >= cutoff {
                        return Ok(true);
                    }
                }
                if !flags.size_limits.is_empty() {
                    let ft = lmeta.file_type();
                    if ft.is_symlink() {
                        if !flags.size_limits.iter().all(|lim| lim.matches(lmeta.len())) {
                            return Ok(true);
                        }
                        charge_stat(&stat_calls).map_err(Stop::Source)?;
                        match fs::metadata(p) {
                            Ok(target_meta) if target_meta.is_file() => {}
                            Ok(_) => return Ok(true),
                            Err(e) if is_broken_or_loop_link_err(&e) => return Ok(true),
                            Err(_) => return Err(Stop::Source("lstat_error")),
                        }
                    } else if ft.is_file() {
                        if !flags.size_limits.iter().all(|lim| lim.matches(lmeta.len())) {
                            return Ok(true);
                        }
                    } else {
                        return Ok(true);
                    }
                }
            }
            if flags.prune && is_dir {
                pruned_prefixes.push(path.clone());
            }
            found += 1;
            if flags.quiet {
                return Ok(false);
            }
            let slash: &[u8] = if is_dir { b"/" } else { b"" };
            if found <= SORT_UP_TO {
                sorted.push([&t.prefix[..], rel, slash].concat());
            } else {
                for line in sorted.drain(..) {
                    sink.line(&[dot(&line), &line])?;
                }
                sink.line(&[dot(rel), &t.prefix, rel, slash])?;
            }
            Ok(found < max)
        },
    )?;
    if listing.any_direct_walked() {
        sink.telem_mode = "direct_walk";
    } else if listing.any_settled_walk() {
        sink.telem_mode = "daemon_settled_walk";
    }
    sorted.sort_by(|a, b| Path::new(OsStr::from_bytes(a)).cmp(Path::new(OsStr::from_bytes(b))));
    for line in &sorted {
        sink.line(&[dot(line), line])?;
    }
    Ok(i32::from(flags.quiet && found == 0))
}
