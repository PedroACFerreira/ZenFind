//! Pre-expanded brace globs, compiled `GlobMatcher`s, and stack-safe iterative globstar matching.

use rustc_hash::FxHashSet;

use crate::index::compute_ascii_query_sig;
use crate::simd::{
    CaseFoldNeedle, eq_ascii_casefold, extract_ranked_trigrams, starts_with_ascii_casefold,
};

use super::{NameMatcher, with_folded_diacritics};

/// Maximum `(pattern.len() + 1) * (text.len() + 1)` state grid using a dense `u64` bitmap (`32 KiB`);
/// larger adversarial inputs switch to a bounded `FxHashSet` capped at `MAX_GLOBSTAR_VISITED`.
const DENSE_GLOBSTAR_STATES: usize = 262_144;
const MAX_GLOBSTAR_VISITED: usize = 262_144;

/// Compiled single-choice glob matcher (no unexpanded `{a,b}` braces).
#[derive(Clone, Debug)]
pub enum GlobMatcher {
    Substring {
        raw: String,
        needle: CaseFoldNeedle,
        case_sensitive: bool,
    },
    Prefix {
        raw: String,
        lower: Vec<u8>,
        case_sensitive: bool,
    },
    Suffix {
        raw: String,
        lower: Vec<u8>,
        case_sensitive: bool,
    },
    Exact {
        raw: String,
        lower: Vec<u8>,
        case_sensitive: bool,
    },
    Wildcard {
        raw: String,
        lower_pattern: Vec<u8>,
        case_sensitive: bool,
        has_globstar: bool,
        literal_runs: Vec<String>,
        best_needle: Option<(usize, CaseFoldNeedle)>,
    },
}

impl GlobMatcher {
    /// Compile a single concrete glob choice (already brace-expanded).
    pub fn compile_choice(pat: &str, match_case: bool) -> Self {
        if !pat.is_empty() && pat.bytes().all(|b| b == b'*') {
            return Self::Prefix {
                raw: String::new(),
                lower: Vec::new(),
                case_sensitive: match_case,
            };
        }
        if !pat.contains(['*', '?', '[', '\\']) {
            return Self::Exact {
                raw: pat.to_string(),
                lower: pat.bytes().map(|c| c.to_ascii_lowercase()).collect(),
                case_sensitive: match_case,
            };
        }
        let trimmed_both = pat.trim_start_matches('*').trim_end_matches('*');
        if !trimmed_both.is_empty() && !trimmed_both.contains(['*', '?', '[', '\\']) {
            let (lead_star, trail_star) = (pat.starts_with('*'), pat.ends_with('*'));
            if lead_star && trail_star {
                return Self::Substring {
                    raw: trimmed_both.to_string(),
                    needle: CaseFoldNeedle::new(trimmed_both),
                    case_sensitive: match_case,
                };
            }
            let lower = || {
                trimmed_both
                    .bytes()
                    .map(|c| c.to_ascii_lowercase())
                    .collect()
            };
            if trail_star && !lead_star {
                return Self::Prefix {
                    raw: trimmed_both.to_string(),
                    lower: lower(),
                    case_sensitive: match_case,
                };
            }
            if lead_star && !trail_star {
                return Self::Suffix {
                    raw: trimmed_both.to_string(),
                    lower: lower(),
                    case_sensitive: match_case,
                };
            }
        }
        let lower_pattern: Vec<u8> = pat.bytes().map(|c| c.to_ascii_lowercase()).collect();
        let has_globstar = lower_pattern.windows(3).any(|w| w == b"**/");
        let literal_runs = split_glob_literals(pat);
        let best_needle = literal_runs
            .iter()
            .max_by_key(|s| s.len())
            .map(|best| (best.len(), CaseFoldNeedle::new(best)));
        Self::Wildcard {
            raw: pat.to_string(),
            lower_pattern,
            case_sensitive: match_case,
            has_globstar,
            literal_runs,
            best_needle,
        }
    }

    #[inline]
    pub fn matches_raw(&self, text: &[u8]) -> bool {
        match self {
            Self::Substring {
                raw,
                needle,
                case_sensitive,
            } => {
                if *case_sensitive {
                    memchr::memmem::find(text, raw.as_bytes()).is_some()
                } else {
                    needle.matches(text)
                }
            }
            Self::Prefix {
                raw,
                lower,
                case_sensitive,
            } => {
                if *case_sensitive {
                    text.starts_with(raw.as_bytes())
                } else {
                    starts_with_ascii_casefold(text, lower)
                }
            }
            Self::Suffix {
                raw,
                lower,
                case_sensitive,
            } => {
                if *case_sensitive {
                    text.ends_with(raw.as_bytes())
                } else {
                    text.len() >= lower.len()
                        && eq_ascii_casefold(&text[text.len() - lower.len()..], lower)
                }
            }
            Self::Exact {
                raw,
                lower,
                case_sensitive,
            } => {
                if *case_sensitive {
                    text == raw.as_bytes()
                } else {
                    text.len() == lower.len() && eq_ascii_casefold(text, lower)
                }
            }
            Self::Wildcard {
                raw,
                lower_pattern,
                case_sensitive,
                has_globstar,
                best_needle,
                ..
            } => {
                if !*has_globstar
                    && let Some((_, needle)) = best_needle
                    && !needle.matches(text)
                {
                    return false;
                }
                let pat = if *case_sensitive {
                    raw.as_bytes()
                } else {
                    lower_pattern.as_slice()
                };
                if *has_globstar {
                    glob_match_globstar(pat, text, *case_sensitive)
                } else {
                    glob_match_fnmatch(pat, text, *case_sensitive)
                }
            }
        }
    }

    /// True when `matches_arena_span` can soundly reject 64-name arena slices in bulk.
    #[inline]
    pub(crate) fn can_reject_arena_span(&self) -> bool {
        match self {
            Self::Substring { raw, .. } => !raw.is_empty(),
            Self::Wildcard {
                best_needle: Some(_),
                ..
            } => true,
            _ => false,
        }
    }

    /// Fast SIMD span check over a concatenated 64-name arena slice: returns `false` ONLY when
    /// no individual filename inside `span` could possibly match `self`.
    #[inline]
    pub(crate) fn matches_arena_span(&self, span: &[u8], match_diacritics: bool) -> bool {
        let check_raw_or_folded = |raw_fn: &dyn Fn(&[u8]) -> bool| -> bool {
            raw_fn(span)
                || (!match_diacritics
                    && !span.is_ascii()
                    && with_folded_diacritics(span, raw_fn).unwrap_or(false))
        };
        match self {
            Self::Substring {
                raw,
                needle,
                case_sensitive,
            } => {
                if raw.is_empty() {
                    return true;
                }
                check_raw_or_folded(&|s| {
                    if *case_sensitive {
                        memchr::memmem::find(s, raw.as_bytes()).is_some()
                    } else {
                        needle.matches(s)
                    }
                })
            }
            Self::Wildcard {
                best_needle: Some((_, needle)),
                ..
            } => check_raw_or_folded(&|s| needle.matches(s)),
            _ => true,
        }
    }

    pub fn highlight_range(&self, name: &str) -> Option<(usize, usize)> {
        if !self.matches_raw(name.as_bytes()) {
            return None;
        }
        match self {
            Self::Substring {
                raw,
                needle,
                case_sensitive,
            } => {
                if raw.is_empty() {
                    return None;
                }
                let pos = if *case_sensitive {
                    memchr::memmem::find(name.as_bytes(), raw.as_bytes())
                } else {
                    needle.find(name.as_bytes())
                }?;
                Some((pos, (pos + raw.len()).min(name.len())))
            }
            Self::Prefix { raw, .. } => Some((0, raw.len().min(name.len()))),
            Self::Suffix { raw, .. } => Some((name.len().saturating_sub(raw.len()), name.len())),
            Self::Exact { .. } => Some((0, name.len())),
            Self::Wildcard {
                best_needle,
                case_sensitive,
                literal_runs,
                ..
            } => {
                let (len, needle) = best_needle.as_ref()?;
                let pos = if *case_sensitive {
                    let best = literal_runs.iter().max_by_key(|s| s.len())?;
                    memchr::memmem::find(name.as_bytes(), best.as_bytes())?
                } else {
                    needle.find(name.as_bytes())?
                };
                Some((pos, (pos + len).min(name.len())))
            }
        }
    }

    pub fn trigrams(&self) -> Vec<u32> {
        match self {
            Self::Substring { raw, .. }
            | Self::Prefix { raw, .. }
            | Self::Suffix { raw, .. }
            | Self::Exact { raw, .. } => extract_ranked_trigrams(raw.as_bytes()),
            Self::Wildcard { literal_runs, .. } => {
                let mut all = Vec::new();
                for run in literal_runs {
                    for tri in extract_ranked_trigrams(run.as_bytes()) {
                        if !all.contains(&tri) {
                            all.push(tri);
                        }
                    }
                }
                all
            }
        }
    }

    #[inline]
    pub(crate) fn ascii_sig(&self) -> u64 {
        match self {
            Self::Substring { raw, .. } => compute_ascii_query_sig(raw.as_bytes()),
            Self::Prefix { lower, .. } | Self::Suffix { lower, .. } | Self::Exact { lower, .. } => {
                compute_ascii_query_sig(lower)
            }
            Self::Wildcard { literal_runs, .. } => literal_runs.iter().fold(0u64, |acc, lit| {
                acc | compute_ascii_query_sig(lit.as_bytes())
            }),
        }
    }
}

/// Returns true if `pat` contains a balanced `{a,b}` brace alternation outside `[...]` and `\x`.
pub fn has_brace_alternation(pat: &str) -> bool {
    find_first_brace_group(pat).is_some()
}

struct BraceGroup {
    open: usize,
    close: usize,
    parts: Vec<(usize, usize)>,
}

#[inline]
fn is_posix_bracket_class(cls: &[u8]) -> bool {
    matches!(
        cls,
        b"alnum"
            | b"alpha"
            | b"ascii"
            | b"blank"
            | b"cntrl"
            | b"digit"
            | b"graph"
            | b"lower"
            | b"print"
            | b"punct"
            | b"space"
            | b"upper"
            | b"xdigit"
    )
}

/// Length of a glob bracket expression starting right after `[` (including its closing `]`),
/// skipping `[:class:]` POSIX character classes and `\x` escapes.
fn glob_bracket_len(after_open: &[u8]) -> Option<usize> {
    let mut idx = 0usize;
    if idx >= after_open.len() {
        return None;
    }
    if after_open[idx] == b'!' || after_open[idx] == b'^' {
        idx += 1;
    }
    let mut first = true;
    while idx < after_open.len() {
        if after_open[idx] == b']' && !first {
            return Some(idx + 1);
        }
        first = false;
        if after_open[idx..].starts_with(b"[:")
            && let Some(close) = after_open[idx + 2..].windows(2).position(|w| w == b":]")
            && is_posix_bracket_class(&after_open[idx + 2..idx + 2 + close])
        {
            idx += close + 4;
            continue;
        }
        if after_open[idx] == b'\\' && idx + 1 < after_open.len() {
            idx += 2;
            continue;
        }
        idx += first_char(&after_open[idx..]).1;
    }
    None
}

fn find_first_brace_group(pat: &str) -> Option<BraceGroup> {
    let bytes = pat.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if b == b'[' {
            i += 1 + glob_bracket_len(&bytes[i + 1..]).unwrap_or(0);
            continue;
        }
        if b == b'{' {
            let open = i;
            let mut j = i + 1;
            let mut depth = 1usize;
            let mut seg_start = j;
            let mut parts: Vec<(usize, usize)> = Vec::new();
            while j < bytes.len() {
                let c = bytes[j];
                if c == b'\\' && j + 1 < bytes.len() {
                    j += 2;
                    continue;
                }
                if c == b'[' {
                    j += 1 + glob_bracket_len(&bytes[j + 1..]).unwrap_or(0);
                    continue;
                }
                if c == b'{' {
                    depth += 1;
                } else if c == b'}' {
                    depth -= 1;
                    if depth == 0 {
                        if !parts.is_empty() {
                            parts.push((seg_start, j));
                            return Some(BraceGroup {
                                open,
                                close: j,
                                parts,
                            });
                        }
                        break;
                    }
                } else if c == b',' && depth == 1 {
                    parts.push((seg_start, j));
                    seg_start = j + 1;
                }
                j += 1;
            }
        }
        i += 1;
    }
    None
}

/// Expands balanced `{a,b,...}` shell/fd brace alternations into up to `max_alts` concrete globs.
/// If no balanced comma-containing `{...}` exists or expansion would exceed `max_alts`, returns `[pat]`.
pub fn expand_brace_globs(pat: &str, max_alts: usize) -> Vec<String> {
    let cap = max_alts.max(1);
    if !pat.as_bytes().contains(&b'{') {
        return vec![pat.to_string()];
    }
    let mut queue = vec![pat.to_string()];
    let mut out = Vec::new();
    while let Some(cur) = queue.pop() {
        if let Some(bg) = find_first_brace_group(&cur) {
            if out.len() + queue.len() + bg.parts.len() > cap {
                return vec![pat.to_string()];
            }
            let prefix = &cur[..bg.open];
            let suffix = &cur[bg.close + 1..];
            for (s, e) in bg.parts.into_iter().rev() {
                let mut next = String::with_capacity(prefix.len() + (e - s) + suffix.len());
                next.push_str(prefix);
                next.push_str(&cur[s..e]);
                next.push_str(suffix);
                queue.push(next);
            }
        } else {
            out.push(cur);
        }
    }
    out
}

pub(crate) fn build_glob_matcher(tok: &str, match_case: bool) -> NameMatcher {
    if has_brace_alternation(tok) {
        let alts = expand_brace_globs(tok, 64);
        if alts.len() > 1 {
            let choices: Box<[GlobMatcher]> = alts
                .iter()
                .map(|a| GlobMatcher::compile_choice(a, match_case))
                .collect();
            let lower_pattern = tok.bytes().map(|c| c.to_ascii_lowercase()).collect();
            let literal_runs = split_glob_literals(tok);
            let best_needle = literal_runs
                .iter()
                .max_by_key(|s| s.len())
                .map(|best| (best.len(), CaseFoldNeedle::new(best)));
            return NameMatcher::Wildcard {
                raw: tok.to_string(),
                lower_pattern,
                case_sensitive: match_case,
                literal_runs,
                best_needle,
                choices: Some(choices),
            };
        }
    }

    let trimmed_both = tok.trim_start_matches('*').trim_end_matches('*');
    if !trimmed_both.is_empty() && !trimmed_both.contains(['*', '?', '[', '\\', '{', '}']) {
        let (lead_star, trail_star) = (tok.starts_with('*'), tok.ends_with('*'));
        if lead_star && trail_star {
            return NameMatcher::Substring {
                raw: trimmed_both.to_string(),
                needle: CaseFoldNeedle::new(trimmed_both),
                case_sensitive: match_case,
                whole_word: false,
            };
        }
        let lower = || {
            trimmed_both
                .bytes()
                .map(|c| c.to_ascii_lowercase())
                .collect()
        };
        if trail_star && !lead_star {
            return NameMatcher::Prefix {
                raw: trimmed_both.to_string(),
                lower: lower(),
                case_sensitive: match_case,
            };
        }
        if lead_star && !trail_star {
            return NameMatcher::Suffix {
                raw: trimmed_both.to_string(),
                lower: lower(),
                case_sensitive: match_case,
            };
        }
    }

    let lower_pattern: Vec<u8> = tok.bytes().map(|c| c.to_ascii_lowercase()).collect();
    let literal_runs: Vec<String> = split_glob_literals(tok);
    let best_needle = literal_runs
        .iter()
        .max_by_key(|s| s.len())
        .map(|best| (best.len(), CaseFoldNeedle::new(best)));
    let choices = (!has_brace_alternation(tok))
        .then(|| Box::from([GlobMatcher::compile_choice(tok, match_case)]));
    NameMatcher::Wildcard {
        raw: tok.to_string(),
        lower_pattern,
        case_sensitive: match_case,
        literal_runs,
        best_needle,
        choices,
    }
}

pub(crate) fn split_glob_literals(mut pat: &str) -> Vec<String> {
    while let Some(rest) = pat.strip_prefix("**/") {
        pat = rest;
    }
    let mut runs = Vec::new();
    let mut cur = String::new();
    let flush = |cur: &mut String, runs: &mut Vec<String>| {
        if cur.len() >= 3 {
            runs.push(std::mem::take(cur));
        } else {
            cur.clear();
        }
    };
    let has_brace = has_brace_alternation(pat);
    let mut brace_depth = 0usize;
    let bytes = pat.as_bytes();
    let mut bi = 0usize;
    while bi < bytes.len() {
        let ch = pat[bi..].chars().next().unwrap();
        let clen = ch.len_utf8();
        if has_brace {
            if ch == '{' {
                flush(&mut cur, &mut runs);
                brace_depth += 1;
                bi += 1;
                continue;
            }
            if ch == '}' && brace_depth > 0 {
                brace_depth -= 1;
                bi += 1;
                continue;
            }
            if brace_depth > 0 {
                bi += clen;
                if ch == '\\' && bi < bytes.len() {
                    bi += pat[bi..].chars().next().map_or(0, char::len_utf8);
                }
                continue;
            }
        }
        match ch {
            '*' | '?' => {
                flush(&mut cur, &mut runs);
                bi += 1;
            }
            '[' => match glob_bracket_len(&bytes[bi + 1..]) {
                Some(consumed) => {
                    flush(&mut cur, &mut runs);
                    bi += 1 + consumed;
                }
                None => {
                    cur.push('[');
                    bi += 1;
                }
            },
            '\\' => {
                bi += 1;
                if bi < bytes.len() {
                    let esc = pat[bi..].chars().next().unwrap();
                    cur.push(esc);
                    bi += esc.len_utf8();
                }
            }
            other => {
                cur.push(other);
                bi += clen;
            }
        }
    }
    if cur.len() >= 3 {
        runs.push(cur);
    }
    runs
}

/// First character of non-empty `s` and its length; a byte that starts no valid UTF-8 stands for itself.
#[inline]
fn first_char(s: &[u8]) -> (u32, usize) {
    if s[0] < 0x80 {
        return (s[0] as u32, 1);
    }
    let n = match s[0] {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => 1,
    };
    match s.get(..n).map(std::str::from_utf8) {
        Some(Ok(c)) => (c.chars().next().map_or(0, u32::from), n),
        _ => (0x11_0000 + s[0] as u32, 1),
    }
}

/// Match the character `ch` against the bracket expression after `[`; also returns its length
/// including the closing `]`, or `None` when it is never closed.
pub fn match_glob_bracket(pat: &[u8], ch: u32, case_sensitive: bool) -> Option<(bool, usize)> {
    let fold = |c: u32| match u8::try_from(c) {
        Ok(b) if !case_sensitive => b.to_ascii_lowercase() as u32,
        _ => c,
    };
    let mut idx = 0usize;
    if idx >= pat.len() {
        return None;
    }
    let negate = pat[idx] == b'!' || pat[idx] == b'^';
    if negate {
        idx += 1;
    }
    let tc = fold(ch);
    let mut matched = false;
    let mut first = true;
    while idx < pat.len() {
        if pat[idx] == b']' && !first {
            return Some((if negate { !matched } else { matched }, idx + 1));
        }
        first = false;
        if pat[idx..].starts_with(b"[:")
            && let Some(close) = pat[idx + 2..].windows(2).position(|w| w == b":]")
        {
            let cls = &pat[idx + 2..idx + 2 + close];
            let cls_hit = u8::try_from(ch).ok().and_then(|b| match cls {
                b"alnum" => Some(b.is_ascii_alphanumeric()),
                b"alpha" => Some(b.is_ascii_alphabetic()),
                b"ascii" => Some(b.is_ascii()),
                b"blank" => Some(matches!(b, b' ' | b'\t')),
                b"cntrl" => Some(b.is_ascii_control()),
                b"digit" => Some(b.is_ascii_digit()),
                b"graph" => Some(b.is_ascii_graphic()),
                b"lower" => Some(if case_sensitive {
                    b.is_ascii_lowercase()
                } else {
                    b.is_ascii_alphabetic()
                }),
                b"print" => Some(matches!(b, 0x20..=0x7E)),
                b"punct" => Some(b.is_ascii_punctuation()),
                b"space" => Some(b.is_ascii_whitespace()),
                b"upper" => Some(if case_sensitive {
                    b.is_ascii_uppercase()
                } else {
                    b.is_ascii_alphabetic()
                }),
                b"xdigit" => Some(b.is_ascii_hexdigit()),
                _ => None,
            });
            if matches!(
                cls,
                b"alnum"
                    | b"alpha"
                    | b"ascii"
                    | b"blank"
                    | b"cntrl"
                    | b"digit"
                    | b"graph"
                    | b"lower"
                    | b"print"
                    | b"punct"
                    | b"space"
                    | b"upper"
                    | b"xdigit"
            ) {
                if cls_hit == Some(true) {
                    matched = true;
                }
                idx += close + 4;
                continue;
            }
        }
        if pat[idx] == b'\\' && idx + 1 < pat.len() {
            idx += 1;
        }
        let (lo, n) = first_char(&pat[idx..]);
        idx += n;
        let lo_f = fold(lo);
        if idx + 1 < pat.len() && pat[idx] == b'-' && pat[idx + 1] != b']' {
            idx += 1;
            if pat[idx] == b'\\' && idx + 1 < pat.len() {
                idx += 1;
            }
            let (hi, n) = first_char(&pat[idx..]);
            idx += n;
            if lo_f <= tc && tc <= fold(hi) {
                matched = true;
            }
        } else if tc == lo_f {
            matched = true;
        }
    }
    None
}

/// Advance one non-`*` glob atom at `(pi, ti)` when `pi < pattern.len()` and `ti < text.len()`.
#[inline]
fn step_glob_atom(
    pattern: &[u8],
    text: &[u8],
    pi: usize,
    ti: usize,
    case_sensitive: bool,
) -> Option<(usize, usize)> {
    let byte_eq = |a: u8, b: u8| {
        if case_sensitive {
            a == b
        } else {
            a.eq_ignore_ascii_case(&b)
        }
    };
    match pattern[pi] {
        b'?' => Some((pi + 1, ti + first_char(&text[ti..]).1)),
        b'[' => {
            let (ch, len) = first_char(&text[ti..]);
            match match_glob_bracket(&pattern[pi + 1..], ch, case_sensitive) {
                Some((true, consumed)) => Some((pi + 1 + consumed, ti + len)),
                Some((false, _)) => None,
                None => (pattern[pi] == text[ti]).then_some((pi + 1, ti + 1)),
            }
        }
        b'\\' if pi + 1 < pattern.len() => {
            byte_eq(pattern[pi + 1], text[ti]).then_some((pi + 2, ti + 1))
        }
        pb => byte_eq(pb, text[ti]).then_some((pi + 1, ti + 1)),
    }
}

/// POSIX / shell glob matcher (`*`, `?`, `/**/` globstar matching zero or more directories,
/// `[abc]` / `[!a-z]`, `\x` escapes; `*` may cross `/`).
pub fn glob_match(pattern: &[u8], text: &[u8], case_sensitive: bool) -> bool {
    if pattern.contains(&b'{')
        && let Ok(pat_str) = std::str::from_utf8(pattern)
        && has_brace_alternation(pat_str)
    {
        let alts = expand_brace_globs(pat_str, 64);
        if alts.len() > 1 {
            return alts
                .iter()
                .any(|alt| glob_match_single(alt.as_bytes(), text, case_sensitive));
        }
    }
    glob_match_single(pattern, text, case_sensitive)
}

fn glob_match_single(pattern: &[u8], text: &[u8], case_sensitive: bool) -> bool {
    if pattern.windows(3).any(|w| w == b"**/") {
        return glob_match_globstar(pattern, text, case_sensitive);
    }
    glob_match_fnmatch(pattern, text, case_sensitive)
}

/// Zero-recursion, stack-safe `/**/` globstar matcher with visited-state deduplication.
fn glob_match_globstar(pattern: &[u8], text: &[u8], case_sensitive: bool) -> bool {
    enum Visited {
        Dense(Vec<u64>),
        Sparse(FxHashSet<u64>),
    }

    impl Visited {
        #[inline]
        fn mark(&mut self, state: u64) -> bool {
            match self {
                Self::Dense(bits) => {
                    let s = state as usize;
                    let word = s >> 6;
                    let bit = 1u64 << (s & 63);
                    if (bits[word] & bit) != 0 {
                        return false;
                    }
                    bits[word] |= bit;
                    true
                }
                Self::Sparse(set) => set.len() < MAX_GLOBSTAR_VISITED && set.insert(state),
            }
        }
    }

    let stride = (text.len() + 1) as u64;
    let total_states = (pattern.len() + 1).saturating_mul(text.len() + 1);
    let mut visited = if total_states <= DENSE_GLOBSTAR_STATES {
        Visited::Dense(vec![0u64; total_states.div_ceil(64).max(1)])
    } else {
        Visited::Sparse(FxHashSet::default())
    };

    let mut stack: Vec<(usize, usize)> = Vec::with_capacity(16);
    let (mut pi, mut ti) = (0usize, 0usize);

    loop {
        let state = (pi as u64) * stride + (ti as u64);
        if !visited.mark(state) {
            let Some((spi, sti)) = stack.pop() else {
                return false;
            };
            pi = spi;
            ti = sti;
            continue;
        }

        // Globstar `**/` at start of pattern or immediately after `/`:
        // matches zero directories (`next_pi, ti`) OR advances past the next `/` (`pi, next_slash + 1`).
        if pattern[pi..].starts_with(b"**/") && (pi == 0 || pattern[pi - 1] == b'/') {
            let mut next_pi = pi + 3;
            while pattern[next_pi..].starts_with(b"**/") {
                next_pi += 3;
            }
            if let Some(rel_slash) = text[ti..].iter().position(|&b| b == b'/') {
                stack.push((pi, ti + rel_slash + 1));
            }
            pi = next_pi;
            continue;
        }

        if pi == pattern.len() {
            if ti == text.len() {
                return true;
            }
            let Some((spi, sti)) = stack.pop() else {
                return false;
            };
            pi = spi;
            ti = sti;
            continue;
        }

        if pattern[pi] == b'*' {
            while pi < pattern.len() && pattern[pi] == b'*' {
                pi += 1;
            }
            if pi == pattern.len() {
                return true;
            }
            if ti < text.len() {
                let next_ti = ti + first_char(&text[ti..]).1;
                stack.push((pi - 1, next_ti));
            }
            continue;
        }

        if ti < text.len()
            && let Some((npi, nti)) = step_glob_atom(pattern, text, pi, ti, case_sensitive)
        {
            pi = npi;
            ti = nti;
            continue;
        }

        let Some((spi, sti)) = stack.pop() else {
            return false;
        };
        pi = spi;
        ti = sti;
    }
}

/// Strict POSIX `fnmatch`-style glob matcher (`**` behaves identically to `*`, never collapsing
/// zero directories — used by `zf-shim` for byte-exact GNU `find` and `plocate` parity).
pub fn glob_match_fnmatch(pattern: &[u8], text: &[u8], case_sensitive: bool) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < text.len() {
        if pi < pattern.len() {
            if pattern[pi] == b'*' {
                while pi < pattern.len() && pattern[pi] == b'*' {
                    pi += 1;
                }
                if pi == pattern.len() {
                    return true;
                }
                star_pi = Some(pi);
                star_ti = ti;
                continue;
            }
            if let Some((npi, nti)) = step_glob_atom(pattern, text, pi, ti, case_sensitive) {
                pi = npi;
                ti = nti;
                continue;
            }
        }
        if let Some(sp) = star_pi {
            star_ti += first_char(&text[star_ti..]).1;
            ti = star_ti;
            pi = sp;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

#[cfg(test)]
mod posix_bracket_tests {
    use super::*;

    #[test]
    fn posix_character_classes_do_not_corrupt_brace_expansion_or_literal_extraction() {
        assert_eq!(
            expand_brace_globs("[[:alpha:][:digit:]]*", 64),
            vec!["[[:alpha:][:digit:]]*".to_string()]
        );
        assert_eq!(
            expand_brace_globs("[[:alpha:]]{a,b}", 64),
            vec!["[[:alpha:]]a".to_string(), "[[:alpha:]]b".to_string()]
        );
        assert_eq!(
            split_glob_literals("[[:digit:]_-]*foo.rs"),
            vec!["foo.rs".to_string()]
        );
        assert!(glob_match(b"[[:alpha:][:digit:]]*", b"a1_test", true));
        assert!(glob_match(b"[[:digit:]_-]*", b"9-test", true));
        assert!(!glob_match(b"[[:digit:]_-]*", b"a-test", true));
    }
}
