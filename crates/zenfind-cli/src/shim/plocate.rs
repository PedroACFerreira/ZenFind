//! `plocate` / `locate` accelerator for `zf-shim`.

use std::ffi::{OsStr, OsString};
use std::fs;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::common::{next_str, os_args_to_str, quoted, take_short_str};
use zenfind_core::protocol::query_live_plocate_paths;
use zenfind_core::query::{QueryModes, extract_regex_required_literals_min};

use super::listing::shim_search_opts;
#[cfg(not(unix))]
use super::portable::OsStrExt;
use super::{
    Sink, Stop, base_name, compile_bytes_regex, each_path, has_glob_meta, is_supported_glob,
    longest_literal, match_posix_glob,
};

pub(super) enum PlocateMatcher {
    Glob(String),
    Literal(Box<memchr::memmem::Finder<'static>>),
    CaseFold(zenfind_core::simd::CaseFoldNeedle),
    Regex(regex::bytes::Regex),
}

#[derive(Default)]
pub(super) struct PlocatePlan {
    pub(super) basename_only: bool,
    pub(super) count_only: bool,
    pub(super) ignore_case: bool,
    pub(super) print0: bool,
    pub(super) literal_names: bool,
    pub(super) existing_only: bool,
    pub(super) regex_mode: Option<bool>,
    pub(super) has_locale_regex: bool,
    pub(super) matchers: Vec<PlocateMatcher>,
    pub(super) limit: Option<usize>,
    pub(super) patterns: Vec<String>,
}

/// Convert a clean POSIX BRE (`is_bre = true`) or ERE (`is_bre = false`) into a Rust regex.
pub(super) fn posix_to_rust_regex(pat: &str, is_bre: bool) -> Option<String> {
    posix_to_rust_regex_with_locale(pat, is_bre).map(|(s, _)| s)
}

fn posix_to_rust_regex_with_locale(pat: &str, is_bre: bool) -> Option<(String, bool)> {
    if !is_bre && pat.contains("(?") {
        return None;
    }
    let bytes = pat.as_bytes();
    let mut out = String::with_capacity(pat.len() + 8);
    let (mut i, mut in_bracket, mut saw_locale) = (0usize, false, false);
    while i < bytes.len() {
        let ch = pat[i..].chars().next()?;
        let clen = ch.len_utf8();
        if in_bracket {
            if bytes.get(i..i + 2) == Some(b"--") || bytes.get(i..i + 2) == Some(b"[=") {
                return None;
            }
            if bytes.get(i..i + 2) == Some(b"[.") {
                if bytes.get(i + 3..i + 5) == Some(b".]") && bytes[i + 2].is_ascii() {
                    let sym = bytes[i + 2] as char;
                    if matches!(sym, '\\' | '[' | ']' | '-' | '^' | '&' | '~') {
                        out.push('\\');
                    }
                    out.push(sym);
                    i += 5;
                    continue;
                }
                return None;
            }
            if bytes.get(i..i + 2) == Some(b"[:") {
                let rel = pat[i + 2..].find(":]")?;
                let cls = &pat[i + 2..i + 2 + rel];
                if !matches!(
                    cls,
                    "alnum"
                        | "alpha"
                        | "ascii"
                        | "blank"
                        | "cntrl"
                        | "digit"
                        | "graph"
                        | "lower"
                        | "print"
                        | "punct"
                        | "space"
                        | "upper"
                        | "word"
                        | "xdigit"
                ) {
                    return None;
                }
                saw_locale = true;
                out.push_str(&pat[i..i + 4 + rel]);
                i += 4 + rel;
                continue;
            }
            if matches!(ch, '\\' | '[' | '&' | '~') {
                out.push('\\');
            }
            in_bracket = ch != ']';
            out.push(ch);
            i += clen;
            continue;
        }
        if ch == '[' {
            in_bracket = true;
            out.push('[');
            i += 1;
            if i < bytes.len() && bytes[i] == b'^' {
                out.push('^');
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b']' {
                out.push_str("\\]");
                i += 1;
            }
            continue;
        }
        if ch == '\\' {
            i += 1;
            let next = pat.get(i..)?.chars().next()?;
            match next {
                '1'..='9' => return None,
                '`' => out.push_str("\\A"),
                '\'' => out.push_str("\\z"),
                '<' => {
                    saw_locale = true;
                    out.push_str("\\b{start}");
                }
                '>' => {
                    saw_locale = true;
                    out.push_str("\\b{end}");
                }
                'b' => {
                    saw_locale = true;
                    out.push_str("\\b");
                }
                'B' => {
                    saw_locale = true;
                    out.push_str("\\B");
                }
                'w' => {
                    saw_locale = true;
                    out.push_str("[0-9A-Za-z_]");
                }
                'W' => {
                    saw_locale = true;
                    out.push_str("[^0-9A-Za-z_]");
                }
                's' => {
                    saw_locale = true;
                    out.push_str("[\\t\\n\\x0B\\x0C\\r ]");
                }
                'S' => {
                    saw_locale = true;
                    out.push_str("[^\\t\\n\\x0B\\x0C\\r ]");
                }
                '(' | ')' | '{' | '}' | '+' | '?' | '|' if is_bre => {
                    if next == '?' && out.ends_with(['*', '+', '?', '}']) {
                        return None;
                    }
                    out.push(next);
                }
                '(' | ')' | '{' | '}' | '+' | '?' | '|' | '.' | '*' | '^' | '$' | '[' | ']'
                | '\\' => {
                    out.push('\\');
                    out.push(next);
                }
                c if c.is_ascii_punctuation() || c == ' ' => {
                    out.push('\\');
                    out.push(c);
                }
                _ => return None,
            }
            i += next.len_utf8();
            continue;
        }
        if is_bre {
            if ch == '^' && !out.is_empty() && !out.ends_with(['(', '|']) {
                out.push_str("\\^");
                i += 1;
                continue;
            }
            if ch == '$'
                && i + 1 < bytes.len()
                && bytes.get(i + 1..i + 3) != Some(b"\\)")
                && bytes.get(i + 1..i + 3) != Some(b"\\|")
            {
                out.push_str("\\$");
                i += 1;
                continue;
            }
            if ch == '*' && (out.is_empty() || out.ends_with(['^', '(', '|'])) {
                out.push_str("\\*");
                i += 1;
                continue;
            }
        }
        if !is_bre && ch == '?' && out.ends_with(['*', '+', '?', '}']) {
            return None;
        }
        if is_bre && matches!(ch, '(' | ')' | '{' | '}' | '+' | '?' | '|') {
            out.push('\\');
        }
        out.push(ch);
        i += clen;
    }
    (!in_bracket && !out.contains("(?")).then_some((out, saw_locale))
}

fn apply_plocate_flag(plan: &mut PlocatePlan, ch: u8) -> Result<(), &'static str> {
    match ch {
        b'A' => {}
        b'b' => plan.basename_only = true,
        b'w' => plan.basename_only = false,
        b'c' => plan.count_only = true,
        b'i' => plan.ignore_case = true,
        b'0' => plan.print0 = true,
        b'N' => plan.literal_names = true,
        b'e' => plan.existing_only = true,
        // `--regex` stays in force whether `-r` comes before or after it.
        b'r' => plan.regex_mode = plan.regex_mode.or(Some(true)),
        b'E' => plan.regex_mode = Some(false),
        b'h' | b'V' => return Err("help_or_version"),
        _ => return Err("unsupported_flag"),
    }
    Ok(())
}

pub(super) fn parse_plocate_args(raw_args: &[OsString]) -> Result<PlocatePlan, &'static str> {
    if std::env::var_os("LOCATE_PATH").is_some_and(|v| !v.is_empty()) {
        return Err("custom_db");
    }
    let args = os_args_to_str(raw_args)?;
    let parse_lim = |v: &str| match v.parse::<usize>() {
        Ok(0) => Err("zero_limit"),
        Ok(n) => Ok(Some(n)),
        Err(_) => Err("bad_limit"),
    };
    let mut plan = PlocatePlan::default();
    let (mut i, mut positional_only) = (0usize, false);
    while i < args.len() {
        let a = args[i];
        if !positional_only && a == "--" {
            positional_only = true;
            i += 1;
            continue;
        }
        if !positional_only && a.starts_with("--") {
            let (flag, eq_val) = a.split_once('=').map_or((a, None), |(f, v)| (f, Some(v)));
            match (flag, eq_val) {
                ("--limit", Some(v)) => plan.limit = parse_lim(v)?,
                ("--limit", None) => {
                    plan.limit = parse_lim(next_str(&args, &mut i, "missing_limit")?)?
                }
                (_, Some(_)) => return Err("unsupported_flag"),
                (fl, None) => {
                    let ch = match fl {
                        "--all" => b'A',
                        "--basename" => b'b',
                        "--wholename" => b'w',
                        "--count" => b'c',
                        "--ignore-case" => b'i',
                        "--null" => b'0',
                        "--literal" => b'N',
                        "--existing" => b'e',
                        "--regexp" => b'r',
                        "--regex" => b'E',
                        "--help" | "--version" => b'h',
                        _ => return Err("unsupported_flag"),
                    };
                    apply_plocate_flag(&mut plan, ch)?;
                }
            }
            i += 1;
            continue;
        }
        if !positional_only && a.starts_with('-') && a.len() > 1 {
            let bytes = a.as_bytes();
            let mut j = 1usize;
            while j < bytes.len() {
                if matches!(bytes[j], b'l' | b'n') {
                    let v = take_short_str(a, j, &args, &mut i, false, "missing_limit")?;
                    plan.limit = parse_lim(v)?;
                    break;
                }
                apply_plocate_flag(&mut plan, bytes[j])?;
                j += 1;
            }
            i += 1;
            continue;
        }
        plan.patterns.push(a.to_string());
        i += 1;
    }
    if plan.patterns.is_empty() || plan.patterns.iter().any(String::is_empty) {
        return Err("empty_pattern");
    }
    if plan.regex_mode.is_none()
        && plan.patterns.iter().any(|p| {
            !is_supported_glob(p, plan.ignore_case) || (plan.basename_only && p.contains('/'))
        })
    {
        return Err("complex_glob");
    }
    if plan.ignore_case && plan.patterns.iter().any(|p| !p.is_ascii()) {
        return Err("unicode_fold");
    }
    let utf8_loc = super::is_utf8_locale();
    for pat in &plan.patterns {
        let m = if let Some(is_bre) = plan.regex_mode {
            let (rust_re, saw_loc) =
                posix_to_rust_regex_with_locale(pat, is_bre).ok_or("posix_regex")?;
            plan.has_locale_regex |= utf8_loc && saw_loc;
            PlocateMatcher::Regex(compile_bytes_regex(
                &rust_re,
                plan.ignore_case,
                utf8_loc,
                Some(4 * 1024 * 1024),
            )?)
        } else if has_glob_meta(pat) || (plan.ignore_case && !pat.is_ascii()) {
            PlocateMatcher::Glob(pat.clone())
        } else if plan.ignore_case {
            PlocateMatcher::CaseFold(zenfind_core::simd::CaseFoldNeedle::new(pat))
        } else {
            PlocateMatcher::Literal(Box::new(
                memchr::memmem::Finder::new(pat.as_bytes()).into_owned(),
            ))
        };
        plan.matchers.push(m);
    }
    Ok(plan)
}

fn plocate_matches_entry(plan: &PlocatePlan, full_path: &[u8]) -> bool {
    let target = if plan.basename_only {
        base_name(full_path)
    } else {
        full_path
    };
    plan.matchers.iter().all(|m| match m {
        PlocateMatcher::Regex(rx) => rx.is_match(target),
        PlocateMatcher::Glob(pat) => match_posix_glob(pat, target, !plan.ignore_case),
        PlocateMatcher::CaseFold(needle) => needle.matches(target),
        PlocateMatcher::Literal(finder) => finder.find(target).is_some(),
    }) && (!plan.existing_only
        || fs::symlink_metadata(Path::new(OsStr::from_bytes(full_path))).is_ok())
}

pub(super) fn run_plocate(plan: &PlocatePlan, sink: &mut Sink) -> Result<i32, Stop> {
    if plan.literal_names {
        sink.disable_tty_guard();
    }
    let field = if plan.basename_only {
        "lit"
    } else {
        "path:lit"
    };
    let mut exact = !plan.existing_only && plan.regex_mode.is_none();
    let mut literals: Vec<String> = Vec::new();
    for pat in &plan.patterns {
        if let Some(is_bre) = plan.regex_mode {
            let rx = posix_to_rust_regex(pat, is_bre).unwrap_or_default();
            literals.extend(extract_regex_required_literals_min(
                &rx,
                !plan.ignore_case,
                2,
            ));
        } else if has_glob_meta(pat) {
            exact = false;
            literals.push(longest_literal(pat));
        } else {
            literals.push(pat.clone());
        }
    }
    literals.retain(|l| !l.is_empty());
    if literals.is_empty() {
        return Err(Stop::Source("broad_glob"));
    }
    let query = literals
        .iter()
        .map(|l| quoted(field, l))
        .collect::<Vec<_>>()
        .join(" ");
    let limit = plan.limit.unwrap_or(usize::MAX / 2);
    let fetch_lim = match (exact, plan.count_only) {
        (true, true) => 0,
        (true, false) => limit,
        _ => usize::MAX / 2,
    };
    let modes = QueryModes {
        match_case: !plan.ignore_case,
        match_diacritics: true,
        ..QueryModes::default()
    };
    let resp = query_live_plocate_paths(&query, modes, &shim_search_opts(fetch_lim))
        .map_err(|_| Stop::Source("index_unavailable"))?;

    let mut matched = 0u64;
    if exact && plan.count_only {
        matched = resp.total_matches.min(limit as u64);
    } else {
        each_path(resp.chunks, |path| {
            if plan.has_locale_regex {
                let target = if plan.basename_only {
                    base_name(path)
                } else {
                    path
                };
                if !target.is_ascii() {
                    return Err(Stop::Source("unicode_regex_class"));
                }
            }
            if !exact && !plocate_matches_entry(plan, path) {
                return Ok(true);
            }
            matched += 1;
            if !plan.count_only {
                sink.line(&[path])?;
            }
            Ok(matched < limit as u64)
        })?;
    }
    if plan.count_only {
        sink.end = b'\n';
        sink.line(&[matched.to_string().as_bytes()])?;
        sink.lines = matched;
    }
    Ok(i32::from(matched == 0))
}

#[cfg(test)]
mod tests {
    use super::posix_to_rust_regex_with_locale;

    #[test]
    fn posix_regex_rejects_non_posix_alpha_escapes_and_escapes_punctuation() {
        assert!(posix_to_rust_regex_with_locale(r"lib\d", true).is_none());
        assert!(posix_to_rust_regex_with_locale(r"foo\x41bar", false).is_none());
        assert!(posix_to_rust_regex_with_locale(r"foo\nbar", false).is_none());
        let (re, _) = posix_to_rust_regex_with_locale(r"foo\-bar\/baz", false).unwrap();
        assert_eq!(re, r"foo\-bar\/baz");
    }
}
