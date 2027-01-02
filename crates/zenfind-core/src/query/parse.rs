//! Everything-compatible query parser, group expander, tokenizer, and regex literal extractor.

use std::borrow::Cow;

use regex::bytes::{Regex, RegexBuilder};

use crate::simd::{CaseFoldNeedle, eq_ascii_casefold};

use super::glob::{GlobMatcher, build_glob_matcher, expand_brace_globs, has_brace_alternation};
use super::ranges::{parse_date_range, parse_size_range, parse_u64_range};
use super::{
    DupeMode, KindExclusion, KindFilter, NameMatcher, NegatedRange, ParsedQuery, QueryBranch,
    QueryModes, RangeFilter, fold_diacritics_ascii, intersect_in_dir, intersect_parent_dir,
    normalize_scope_path,
};

const REGEX_SIZE_LIMIT: usize = 1 << 20; // 1 MiB NFA/DFA cap protects daemon from hostile patterns.
const MAX_REGEXES_PER_QUERY: usize = 32;
const MAX_REGEX_PATTERN_BYTES: usize = 8_192;
const MAX_QUERY_BRANCHES: usize = 64;
const MAX_EXPANDED_BYTES: usize = 65_536;

#[derive(Default)]
pub(crate) struct RegexBudget {
    count: usize,
    pattern_bytes: usize,
}

impl RegexBudget {
    fn compile(&mut self, pattern: &str, match_case: bool) -> Result<Regex, String> {
        if self.count >= MAX_REGEXES_PER_QUERY {
            return Err("Too many regular expressions in query (limit: 32)".into());
        }
        if self.pattern_bytes.saturating_add(pattern.len()) > MAX_REGEX_PATTERN_BYTES {
            return Err("Regular expression exceeds 8 KB pattern limit".into());
        }
        self.count += 1;
        self.pattern_bytes += pattern.len();
        compile_bytes_regex(pattern, match_case)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Token {
    pub(crate) text: String,
    pub(crate) quoted: bool,
    /// `!"..."`: excludes the literal text. The `!` of `"!x"` is part of the text instead.
    pub(crate) negated_quote: bool,
}

pub(crate) fn parse_with_modes_impl(raw: &str, mut modes: QueryModes) -> ParsedQuery {
    // In whole-query `regex_mode` (`zf -r '^(alpha|beta)…'`), treat the pattern as a
    // single raw regular expression rather than splitting at spaces, `<…>`, `"…"`, or `|`!
    if modes.regex_mode {
        let mut b = QueryBranch {
            match_diacritics: modes.match_diacritics,
            ..Default::default()
        };
        let mut error = None;
        if !raw.is_empty() {
            let mut regex_budget = RegexBudget::default();
            compile_and_push_regex(
                &mut b,
                raw,
                modes,
                &mut regex_budget,
                modes.match_path,
                false,
                &mut error,
            );
        }
        return ParsedQuery {
            raw: raw.to_string(),
            branches: vec![b],
            content_pattern: None,
            content_also: Vec::new(),
            content_not: Vec::new(),
            modes,
            dupe_mode: DupeMode::None,
            dupe_negated: false,
            error,
        };
    }

    let unsat = |content_pattern: Option<String>, modes, dupe_mode, msg: &str| ParsedQuery {
        raw: raw.to_string(),
        branches: vec![QueryBranch {
            unsatisfiable: true,
            ..Default::default()
        }],
        content_pattern,
        content_also: Vec::new(),
        content_not: Vec::new(),
        modes,
        dupe_mode,
        dupe_negated: false,
        error: Some(msg.to_string()),
    };

    let expanded = match expand_groups(raw) {
        Ok(exp) => exp,
        Err(msg) => return unsat(None, modes, DupeMode::None, msg),
    };
    let tokens = tokenize(&expanded);
    let mut content_pattern: Option<String> = None;
    let (mut content_also, mut content_not) = (Vec::new(), Vec::new());
    let (mut dupe_mode, mut dupe_negated) = (DupeMode::None, false);

    let mut branch_tokens: Vec<Vec<Token>> = vec![Vec::new()];
    let mut pending_neg = false;
    for mut tok in tokens {
        if !tok.quoted && (tok.text == "|" || tok.text == "OR") {
            pending_neg = false;
            if !branch_tokens.last().unwrap().is_empty() {
                branch_tokens.push(Vec::new());
            }
            continue;
        }
        // Space-after-`!` (`! foo`, `!! foo`, `! "literal"`): standalone `!` negates the next token.
        if !tok.quoted && !tok.text.is_empty() && tok.text.bytes().all(|b| b == b'!') {
            if tok.text.len() % 2 == 1 {
                pending_neg = !pending_neg;
            }
            continue;
        }
        if !tok.quoted {
            let mut consumed = true;
            match tok.text.to_ascii_lowercase().as_str() {
                "case:" => modes.match_case = true,
                "nocase:" => modes.match_case = false,
                "path:" => modes.match_path = true,
                "nopath:" => modes.match_path = false,
                "ww:" | "wholeword:" => modes.whole_word = true,
                "diacritics:" => modes.match_diacritics = true,
                "nodiacritics:" => modes.match_diacritics = false,
                _ => consumed = false,
            }
            if consumed {
                continue;
            }
        }
        if pending_neg {
            pending_neg = false;
            if tok.quoted {
                tok.negated_quote = !tok.negated_quote;
            } else {
                tok.text.insert(0, '!');
            }
        }
        if !tok.quoted {
            let mut term = tok.text.trim_start_matches('!');
            let negated = (tok.text.len() - term.len()) % 2 == 1;
            let mut inline_modes = modes;
            while let Some((m, rest)) = strip_inline_modifier(term) {
                match m {
                    InlineModifier::Case(v) => inline_modes.match_case = v,
                    InlineModifier::Diacritics(v) => inline_modes.match_diacritics = v,
                    InlineModifier::MatchPath(v) => inline_modes.match_path = v,
                    InlineModifier::WholeWord(v) => inline_modes.whole_word = v,
                    InlineModifier::Files | InlineModifier::Folders => break,
                }
                term = rest;
            }
            let mode = match term.to_ascii_lowercase().as_str() {
                "dupe:" | "dup:" => DupeMode::Name,
                "sizedupe:" => DupeMode::Size,
                "dmdupe:" => DupeMode::Modified,
                _ => DupeMode::None,
            };
            if mode != DupeMode::None {
                modes = inline_modes;
                (dupe_mode, dupe_negated) = (mode, negated);
                continue;
            }
            if let Some(rest) = strip_any_prefix_ci(term, &["content:", "zrg:"]) {
                if rest.is_empty() {
                    continue;
                }
                modes = inline_modes;
                let rest = rest.to_string();
                if negated {
                    content_not.push(rest);
                } else if content_pattern.is_none() {
                    content_pattern = Some(rest);
                } else if content_pattern.as_ref() != Some(&rest) {
                    content_also.push(rest);
                }
                continue;
            }
        }
        branch_tokens.last_mut().unwrap().push(tok);
    }

    if branch_tokens.len() > 1 {
        branch_tokens.retain(|v| !v.is_empty());
    }
    if branch_tokens.len() > MAX_QUERY_BRANCHES {
        return unsat(
            content_pattern,
            modes,
            dupe_mode,
            "Query exceeds maximum OR branch limit (64)",
        );
    }

    if content_pattern.is_none() && !content_not.is_empty() {
        // A content search lists matching lines, so without this it would have nothing to list.
        return unsat(
            None,
            modes,
            dupe_mode,
            "`!content:` needs a `content:` term to search for",
        );
    }

    let now_sec = crate::now_unix_sec();

    let mut regex_budget = RegexBudget::default();
    let mut first_error: Option<String> = None;
    let mut branches = Vec::with_capacity(branch_tokens.len());
    for mut toks in branch_tokens {
        // What `!folder:x` excludes depends on the kind the other terms ask for.
        toks.sort_by_key(excludes_one_kind);
        let branch_has_dir_filter = toks.iter().any(token_implies_dir_filter);
        // Accents are compared one way per branch, so an inline `diacritics:X` covers all its terms.
        let mut branch_modes = modes;
        if let Some(on) = inline_diacritics(&toks) {
            branch_modes.match_diacritics = on;
        }
        let mut b = QueryBranch {
            match_diacritics: branch_modes.match_diacritics,
            ..Default::default()
        };
        for tok in toks {
            apply_token(
                &mut b,
                &tok,
                branch_modes,
                now_sec,
                &mut regex_budget,
                branch_has_dir_filter,
                &mut first_error,
            );
        }
        branches.push(b);
    }

    if branches.is_empty() {
        branches.push(QueryBranch::default());
    }

    ParsedQuery {
        raw: raw.to_string(),
        branches,
        content_pattern,
        content_also,
        content_not,
        modes,
        dupe_mode,
        dupe_negated,
        error: first_error,
    }
}

/// Built-in Everything category macros (`audio:`, `video:`, `pic:`, `doc:`, `zip:`, `code:`, `exe:`).
fn expand_macro(tok: &str) -> Option<&'static [&'static str]> {
    match tok.to_ascii_lowercase().as_str() {
        "audio:" => Some(&[
            "mp3", "flac", "wav", "ogg", "m4a", "aac", "opus", "wma", "aiff",
        ]),
        "video:" => Some(&[
            "mp4", "mkv", "avi", "mov", "webm", "wmv", "flv", "m4v", "mpg", "mpeg",
        ]),
        "pic:" | "image:" | "img:" => Some(&[
            "png", "jpg", "jpeg", "webp", "gif", "svg", "bmp", "tiff", "tif", "heic", "avif",
            "ico", "dng",
        ]),
        "doc:" | "docs:" => Some(&[
            "pdf", "doc", "docx", "odt", "rtf", "txt", "md", "typ", "tex", "csv", "xls", "xlsx",
            "ods", "ppt", "pptx", "epub",
        ]),
        "zip:" | "archive:" | "compressed:" => Some(&[
            "zip", "tar", "gz", "tgz", "zst", "xz", "bz2", "7z", "rar", "iso", "deb", "rpm",
        ]),
        "code:" => Some(&[
            "rs", "py", "ts", "tsx", "js", "jsx", "c", "h", "cc", "cpp", "hpp", "go", "java", "kt",
            "swift", "rb", "sh", "toml", "json", "yaml", "yml", "sql", "html", "css", "nix", "lua",
            "zig",
        ]),
        "exe:" => Some(&["sh", "appimage", "bin", "run", "so", "exe", "msi"]),
        _ => None,
    }
}

#[inline]
fn is_word_or_at_str(s: &str, i: usize) -> bool {
    let bytes = s.as_bytes();
    i + 2 <= bytes.len()
        && &bytes[i..i + 2] == b"OR"
        && (i == 0 || s[..i].chars().next_back().is_some_and(char::is_whitespace))
        && (i + 2 == bytes.len() || s[i + 2..].chars().next().is_some_and(char::is_whitespace))
}

#[inline]
fn is_word_or_at(bytes: &[u8], i: usize) -> bool {
    match std::str::from_utf8(bytes) {
        Ok(s) => is_word_or_at_str(s, i),
        Err(_) => {
            i + 2 <= bytes.len()
                && &bytes[i..i + 2] == b"OR"
                && (i == 0 || bytes[i - 1].is_ascii_whitespace())
                && (i + 2 == bytes.len() || bytes[i + 2].is_ascii_whitespace())
        }
    }
}

/// Returns `(negated, prefix_end)` when `bytes[pos]` (`b'<'`) opens a genuine `<...>` group.
/// Supports both `!<...>` and space-separated `! <...>` (with odd/even `!` cancellation),
/// while rejecting `size:<10mb` and `mid<word>`.
#[inline]
fn group_open_negated(bytes: &[u8], pos: usize, allow_lt: bool) -> Option<(bool, usize)> {
    let sep = |b: u8| b.is_ascii_whitespace() || b == b'|' || (allow_lt && b == b'<');
    let mut k = pos;
    while k > 0 && bytes[k - 1].is_ascii_whitespace() {
        k -= 1;
    }
    let mut bang_start = k;
    while bang_start > 0 && bytes[bang_start - 1] == b'!' {
        bang_start -= 1;
    }
    let bangs = k - bang_start;
    if bangs > 0 && (bang_start == 0 || sep(bytes[bang_start - 1])) {
        Some((bangs % 2 == 1, bang_start))
    } else if pos == 0 || sep(bytes[pos - 1]) {
        Some((false, pos))
    } else {
        None
    }
}

/// Split `q` on top-level `|` and standalone `OR` outside quotes and balanced `<...>` groups,
/// using the exact same `<` opener rules as `expand_groups` and `tokenize`.
fn split_top_level_or_clauses(q: &str) -> Vec<&str> {
    let bytes = q.as_bytes();
    let len = bytes.len();

    // Pre-mark which `<` positions are genuine group openers WITH a matching `>` so an unclosed
    // or mid-word `<` can never swallow `|`!
    let mut open_stack: Vec<usize> = Vec::new();
    let mut matched_opens: Vec<usize> = Vec::new();
    let mut in_quotes = false;
    let mut i = 0;
    while i < len {
        let b = bytes[i];
        if b == b'"' {
            if in_quotes && i + 1 < len && bytes[i + 1] == b'"' {
                i += 2;
                continue;
            }
            in_quotes = !in_quotes;
        } else if !in_quotes {
            if b == b'<' && group_open_negated(bytes, i, true).is_some() {
                open_stack.push(i);
            } else if b == b'>'
                && !open_stack.is_empty()
                && !is_range_gt(bytes, i)
                && let Some(open_pos) = open_stack.pop()
            {
                matched_opens.push(open_pos);
            }
        }
        i += 1;
    }

    let mut out = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut cur_word_start = 0usize;
    let mut cur_word_had_quote = false;
    in_quotes = false;
    i = 0;
    while i < len {
        let b = bytes[i];
        if b == b'"' {
            cur_word_had_quote = true;
            if in_quotes && i + 1 < len && bytes[i + 1] == b'"' {
                i += 2;
                continue;
            }
            in_quotes = !in_quotes;
            i += 1;
            continue;
        }
        if !in_quotes {
            if b == b'<' && matched_opens.contains(&i) {
                depth += 1;
                i += 1;
                continue;
            }
            if b == b'>' && depth > 0 && !is_range_gt(bytes, i) {
                depth -= 1;
                i += 1;
                continue;
            }
            if depth == 0 {
                if b == b'|' {
                    let cur_word = &q[cur_word_start..i];
                    if !cur_word_had_quote && token_keeps_inline_pipe(cur_word) {
                        i += 1;
                        continue;
                    }
                    out.push(q[start..i].trim());
                    start = i + 1;
                    cur_word_start = i + 1;
                    cur_word_had_quote = false;
                    i += 1;
                    continue;
                }
                if is_word_or_at(bytes, i) {
                    out.push(q[start..i].trim());
                    start = i + 2;
                    cur_word_start = i + 2;
                    cur_word_had_quote = false;
                    i += 2;
                    continue;
                }
            }
            if b.is_ascii_whitespace() {
                cur_word_start = i + 1;
                cur_word_had_quote = false;
            }
        }
        i += 1;
    }
    out.push(q[start..].trim());
    out
}

/// Split an already group-expanded query on every top-level `|` or standalone `OR` using the
/// exact same quote and whitespace rules as `tokenize`, so `compose_filtered_query` cannot leave
/// any branch without `filter_clauses`.
fn split_expanded_or_clauses(q: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut cur_word_start = 0usize;
    let mut cur_word_had_quote = false;
    let mut in_quotes = false;
    let bytes = q.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = q[i..].chars().next().unwrap();
        let clen = ch.len_utf8();
        if ch == '"' {
            cur_word_had_quote = true;
            if in_quotes && bytes.get(i + 1) == Some(&b'"') {
                i += 2;
                continue;
            }
            in_quotes = !in_quotes;
            i += 1;
            continue;
        }
        if !in_quotes {
            if ch == '|' {
                if !cur_word_had_quote && token_keeps_inline_pipe(&q[cur_word_start..i]) {
                    i += 1;
                    continue;
                }
                out.push(q[start..i].trim());
                start = i + 1;
                cur_word_start = i + 1;
                cur_word_had_quote = false;
                i += 1;
                continue;
            }
            if ch == 'O' && is_word_or_at_str(q, i) {
                out.push(q[start..i].trim());
                start = i + 2;
                cur_word_start = i + 2;
                cur_word_had_quote = false;
                i += 2;
                continue;
            }
            if ch.is_whitespace() {
                cur_word_start = i + clen;
                cur_word_had_quote = false;
            }
        }
        i += clen;
    }
    out.push(q[start..].trim());
    out
}

/// Compose a user query with optional UI/CLI filter clauses so every top-level `|` / `OR` branch
/// inherits `filter_clauses` without risking unbalanced `<`/`>` group escape.
pub fn compose_filtered_query(user_query: &str, filter_clauses: &[&str]) -> String {
    let uq = user_query.trim();
    if filter_clauses.is_empty() {
        return uq.to_string();
    }
    let filters = filter_clauses.join(" ");
    if uq.is_empty() {
        return filters;
    }
    let Ok(expanded) = expand_groups(uq) else {
        return format!("{filters} {uq}");
    };
    let clauses = split_expanded_or_clauses(&expanded);
    if clauses.len() <= 1 && expanded == uq {
        format!("{filters} {uq}")
    } else {
        let mut parts = Vec::with_capacity(clauses.len());
        for c in clauses {
            if c.is_empty() {
                continue;
            }
            parts.push(format!("{filters} {c}"));
        }
        if parts.is_empty() {
            filters
        } else {
            parts.join(" | ")
        }
    }
}

fn compile_bytes_regex(pattern: &str, match_case: bool) -> Result<Regex, String> {
    RegexBuilder::new(pattern)
        .case_insensitive(!match_case)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| format!("Invalid regex `{pattern}`: {e}"))
}

/// Sound required-literal extractor for `regex:` queries using `regex-syntax` HIR.
///
/// Only extracts contiguous ASCII literal runs (`len >= 3`) guaranteed to appear in EVERY match
/// (concatenations, captures, repetitions with `min >= 1`), skipping alternations/classes/optional
/// nodes so there are ZERO false negatives. Cuts `regex:^main\.rs$` from ~45ms to <0.2ms!
///
/// A case-insensitive `s` / `k` also matches `ſ` / `K`, which the literals here ignore: whoever filters
/// names by them must check [`crate::index::MmapIndex::unicode_sk_name_ids`] too.
pub fn extract_regex_required_literals(pattern: &str, match_case: bool) -> Vec<String> {
    regex_required_literals(pattern, match_case, 3, true)
}

/// Like [`extract_regex_required_literals`], parameterized by minimum byte length (`min_len >= 1`), and
/// with literals that hold for every match without exception (none spans a case-insensitive `s` / `k`).
pub fn extract_regex_required_literals_min(
    pattern: &str,
    match_case: bool,
    min_len: usize,
) -> Vec<String> {
    regex_required_literals(pattern, match_case, min_len, false)
}

fn regex_required_literals(
    pattern: &str,
    match_case: bool,
    min_len: usize,
    ignore_unicode_sk: bool,
) -> Vec<String> {
    let min_len = min_len.max(1);
    use regex_syntax::hir::{Hir, HirKind};
    let Ok(hir) = regex_syntax::ParserBuilder::new()
        .case_insensitive(!match_case)
        .build()
        .parse(pattern)
    else {
        return Vec::new();
    };
    fn collect_hir(
        hir: &Hir,
        match_case: bool,
        min_len: usize,
        ignore_sk: bool,
        out: &mut Vec<String>,
    ) {
        match hir.kind() {
            HirKind::Literal(lit) => {
                if lit.0.len() >= min_len
                    && lit.0.is_ascii()
                    && let Ok(s) = std::str::from_utf8(&lit.0)
                {
                    out.push(s.to_string());
                }
            }
            HirKind::Concat(subs) => {
                let mut cur = Vec::new();
                let flush = |cur: &mut Vec<u8>, out: &mut Vec<String>| {
                    if cur.len() >= min_len
                        && let Ok(s) = std::str::from_utf8(cur)
                    {
                        out.push(s.to_string());
                    }
                    cur.clear();
                };
                for sub in subs {
                    match sub.kind() {
                        HirKind::Literal(lit) if lit.0.is_ascii() => {
                            cur.extend_from_slice(&lit.0);
                        }
                        HirKind::Class(cls) => {
                            let folded = match cls {
                                regex_syntax::hir::Class::Unicode(uc) => fold_single_ascii_class(
                                    uc.ranges()
                                        .iter()
                                        .map(|r| (r.start() as u32, r.end() as u32)),
                                    match_case,
                                    ignore_sk,
                                ),
                                regex_syntax::hir::Class::Bytes(bc) => fold_single_ascii_class(
                                    bc.ranges()
                                        .iter()
                                        .map(|r| (r.start() as u32, r.end() as u32)),
                                    match_case,
                                    ignore_sk,
                                ),
                            };
                            if let Some(b) = folded {
                                cur.push(b);
                            } else {
                                flush(&mut cur, out);
                            }
                        }
                        _ => {
                            flush(&mut cur, out);
                            collect_hir(sub, match_case, min_len, ignore_sk, out);
                        }
                    }
                }
                flush(&mut cur, out);
            }
            HirKind::Capture(cap) => collect_hir(&cap.sub, match_case, min_len, ignore_sk, out),
            HirKind::Repetition(rep) if rep.min >= 1 => {
                collect_hir(&rep.sub, match_case, min_len, ignore_sk, out)
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    collect_hir(&hir, match_case, min_len, ignore_unicode_sk, &mut out);
    out
}

/// True if `name` holds `ſ` (U+017F) or the Kelvin sign (U+212A).
pub(crate) fn has_unicode_sk(name: &[u8]) -> bool {
    memchr::memchr2_iter(0xC5, 0xE2, name)
        .any(|p| name[p..].starts_with(b"\xC5\xBF") || name[p..].starts_with(b"\xE2\x84\xAA"))
}

fn fold_single_ascii_class(
    ranges: impl Iterator<Item = (u32, u32)>,
    match_case: bool,
    ignore_unicode_sk: bool,
) -> Option<u8> {
    let mut ascii_ch: Option<u8> = None;
    for (start, end) in ranges {
        // Unicode folds `s` to U+017F and `k` to U+212A; substring search folds ASCII only.
        if !match_case && ignore_unicode_sk && start == end && (start == 0x17F || start == 0x212A) {
            continue;
        }
        if start != end || start > 0x7F {
            return None;
        }
        let ch = if match_case {
            start as u8
        } else {
            (start as u8).to_ascii_lowercase()
        };
        if let Some(prev) = ascii_ch
            && prev != ch
        {
            return None;
        }
        ascii_ch = Some(ch);
    }
    ascii_ch
}

/// Fold accents out of a search term unless `diacritics:` mode is on. Every term matcher must go
/// through this: names are compared raw and folded, so an unfolded `relatório` never matches `relatorio`.
fn fold_term(tok: &str, modes: QueryModes) -> Cow<'_, str> {
    if !modes.match_diacritics && !tok.is_ascii() {
        Cow::Owned(String::from_utf8_lossy(&fold_diacritics_ascii(tok.as_bytes())).into_owned())
    } else {
        Cow::Borrowed(tok)
    }
}

fn regex_has_non_ascii_in_char_class(pat: &str) -> bool {
    if pat.is_ascii() {
        return false;
    }
    let mut chars = pat.chars().peekable();
    let mut depth = 0usize;
    let mut class_start = false;
    while let Some(c) = chars.next() {
        if depth == 0 {
            if c == '\\' {
                let _ = chars.next();
            } else if c == '[' {
                depth = 1;
                class_start = true;
                if chars.peek() == Some(&'^') {
                    let _ = chars.next();
                }
            }
            continue;
        }
        if !c.is_ascii() {
            return true;
        }
        if c == '\\' {
            if let Some(esc) = chars.next()
                && !esc.is_ascii()
            {
                return true;
            }
            class_start = false;
            continue;
        }
        if c == '[' {
            if let Some(&next) = chars.peek()
                && matches!(next, ':' | '.' | '=')
            {
                let delim = next;
                let _ = chars.next();
                let mut prev = '\0';
                for inner in chars.by_ref() {
                    if !inner.is_ascii() {
                        return true;
                    }
                    if prev == delim && inner == ']' {
                        break;
                    }
                    prev = inner;
                }
                class_start = false;
                continue;
            }
            depth += 1;
            class_start = true;
            if chars.peek() == Some(&'^') {
                let _ = chars.next();
            }
            continue;
        }
        if c == ']' && !class_start {
            depth -= 1;
        }
        class_start = false;
    }
    false
}

fn build_term_matcher(
    tok: &str,
    modes: QueryModes,
    quoted: bool,
    regex_budget: &mut RegexBudget,
) -> Result<NameMatcher, String> {
    if modes.regex_mode && !quoted {
        let eff = if regex_has_non_ascii_in_char_class(tok) {
            Cow::Borrowed(tok)
        } else {
            fold_term(tok, modes)
        };
        let tok = eff.as_ref();
        let re = regex_budget.compile(tok, modes.match_case)?;
        let required_literals = extract_regex_required_literals(tok, modes.match_case);
        return Ok(NameMatcher::Regex {
            raw: tok.to_string(),
            re,
            required_literals,
        });
    }
    let eff = fold_term(tok, modes);
    let norm_eff: Cow<'_, str> = {
        #[cfg(windows)]
        {
            if eff.contains('\\') || eff.as_bytes().get(1) == Some(&b':') {
                Cow::Owned(crate::paths::index_spelling(&eff))
            } else {
                Cow::Borrowed(eff.as_ref())
            }
        }
        #[cfg(not(windows))]
        {
            Cow::Borrowed(eff.as_ref())
        }
    };
    let tok = norm_eff.as_ref();
    if !quoted && (tok.contains('*') || tok.contains('?') || has_brace_alternation(tok)) {
        if (modes.match_path || tok.contains('/'))
            && !crate::paths::is_abs_bytes(tok.as_bytes())
            && !tok.starts_with('*')
        {
            Ok(build_glob_matcher(&format!("*/{tok}"), modes.match_case))
        } else {
            Ok(build_glob_matcher(tok, modes.match_case))
        }
    } else {
        Ok(NameMatcher::Substring {
            raw: tok.to_string(),
            needle: CaseFoldNeedle::new(tok),
            case_sensitive: modes.match_case,
            whole_word: modes.whole_word,
        })
    }
}

fn intersect_range_slot<T: PartialOrd + Ord + Copy>(
    slot: &mut Option<RangeFilter<T>>,
    r: RangeFilter<T>,
    unsatisfiable: &mut bool,
) {
    let merged = match *slot {
        Some(prev) => prev.intersect(r),
        None => r,
    };
    if merged.is_empty() {
        *unsatisfiable = true;
    }
    *slot = Some(merged);
}

#[allow(clippy::too_many_arguments)]
fn apply_range_filter<T: PartialOrd + Ord + Copy>(
    slot: &mut Option<RangeFilter<T>>,
    negated: bool,
    r: RangeFilter<T>,
    dec_one: impl Fn(T) -> Option<T>,
    inc_one: impl Fn(T) -> Option<T>,
    wrap_neg: impl Fn(RangeFilter<T>) -> NegatedRange,
    negated_ranges: &mut Vec<NegatedRange>,
    unsatisfiable: &mut bool,
) {
    if !negated {
        intersect_range_slot(slot, r, unsatisfiable);
        return;
    }
    if r.is_empty() {
        return; // `!empty` is tautologically true.
    }
    match (r.min, r.max) {
        (Some(lo), None) => match dec_one(lo) {
            Some(hi) => intersect_range_slot(
                slot,
                RangeFilter {
                    min: None,
                    max: Some(hi),
                },
                unsatisfiable,
            ),
            None => *unsatisfiable = true,
        },
        (None, Some(hi)) => match inc_one(hi) {
            Some(lo) => intersect_range_slot(
                slot,
                RangeFilter {
                    min: Some(lo),
                    max: None,
                },
                unsatisfiable,
            ),
            None => *unsatisfiable = true,
        },
        (Some(_), Some(_)) => negated_ranges.push(wrap_neg(r)),
        (None, None) => *unsatisfiable = true,
    }
}

#[inline]
fn push_matcher(b: &mut QueryBranch, m: NameMatcher, is_path: bool, negated: bool) {
    match (is_path, negated) {
        (true, true) => b.path_must_not.push(m),
        (true, false) => b.path_must.push(m),
        (false, true) => b.name_must_not.push(m),
        (false, false) => b.name_must.push(m),
    }
}

#[inline]
fn record_first_err(first_error: &mut Option<String>, msg: String) {
    if first_error.is_none() {
        *first_error = Some(msg);
    }
}

fn compile_and_push_regex(
    b: &mut QueryBranch,
    raw_pat: &str,
    modes: QueryModes,
    regex_budget: &mut RegexBudget,
    is_path: bool,
    negated: bool,
    first_error: &mut Option<String>,
) {
    let eff = if regex_has_non_ascii_in_char_class(raw_pat) {
        Cow::Borrowed(raw_pat)
    } else {
        fold_term(raw_pat, modes)
    };
    let pat = eff.as_ref();
    match regex_budget.compile(pat, modes.match_case) {
        Ok(re) => {
            let required_literals = extract_regex_required_literals(pat, modes.match_case);
            push_matcher(
                b,
                NameMatcher::Regex {
                    raw: pat.to_string(),
                    re,
                    required_literals,
                },
                is_path,
                negated,
            );
        }
        Err(e) => {
            b.unsatisfiable = true;
            record_first_err(first_error, e);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_and_push_matcher(
    b: &mut QueryBranch,
    raw: &str,
    modes: QueryModes,
    quoted: bool,
    is_path: bool,
    negated: bool,
    regex_budget: &mut RegexBudget,
    first_error: &mut Option<String>,
) {
    match build_term_matcher(raw, modes, quoted, regex_budget) {
        Ok(m) => push_matcher(b, m, is_path, negated),
        Err(e) => {
            b.unsatisfiable = true;
            record_first_err(first_error, e);
        }
    }
}

fn apply_in_dir_scope(b: &mut QueryBranch, raw_path: &str, negated: bool) {
    let norm = normalize_scope_path(raw_path);
    if !norm.is_empty() {
        if negated {
            b.in_dir_not.push(norm);
        } else {
            intersect_in_dir(&mut b.in_dir, norm, &mut b.unsatisfiable);
        }
    }
}

fn exclude_exts(b: &mut QueryBranch, exts: impl IntoIterator<Item = String>) {
    for e in exts {
        if !b.exts_exclude.contains(&e) {
            b.exts_exclude.push(e);
        }
    }
}

#[derive(Clone, Copy)]
enum InlineModifier {
    Case(bool),
    Diacritics(bool),
    MatchPath(bool),
    WholeWord(bool),
    Files,
    Folders,
}

/// Split a leading modifier with something after it (`case:Foo`, `folder:src`) off `tok`.
fn strip_inline_modifier(tok: &str) -> Option<(InlineModifier, &str)> {
    [
        ("case:", InlineModifier::Case(true)),
        ("nocase:", InlineModifier::Case(false)),
        ("diacritics:", InlineModifier::Diacritics(true)),
        ("nodiacritics:", InlineModifier::Diacritics(false)),
        ("path:", InlineModifier::MatchPath(true)),
        ("nopath:", InlineModifier::MatchPath(false)),
        ("ww:", InlineModifier::WholeWord(true)),
        ("wholeword:", InlineModifier::WholeWord(true)),
        ("file:", InlineModifier::Files),
        ("folder:", InlineModifier::Folders),
        ("dir:", InlineModifier::Folders),
    ]
    .into_iter()
    .find_map(|(p, m)| Some((m, strip_prefix_ci(tok, p).filter(|r| !r.is_empty())?)))
}

impl InlineModifier {
    fn kind(&self) -> Option<KindFilter> {
        match self {
            InlineModifier::Files => Some(KindFilter::FilesOnly),
            InlineModifier::Folders => Some(KindFilter::DirsOnly),
            _ => None,
        }
    }
}

/// Whether `tok` restricts its branch to directories (or child-bearing folders), peeling inline modifiers.
fn token_implies_dir_filter(tok: &Token) -> bool {
    if tok.quoted || excludes_one_kind(tok) {
        return false;
    }
    let (mut rest, mut negated) = (tok.text.as_str(), false);
    loop {
        if let Some(r) = rest.strip_prefix('!') {
            (rest, negated) = (r, !negated);
        } else if let Some((modifier, r)) = strip_inline_modifier(rest) {
            if let Some(kind) = modifier.kind() {
                return !negated && kind == KindFilter::DirsOnly;
            }
            rest = r;
        } else {
            break;
        }
    }
    let tl = rest.to_ascii_lowercase();
    (!negated
        && matches!(
            tl.as_str(),
            "folder:" | "dir:" | "dirs:" | "type:dir" | "type:folder"
        ))
        || (negated && matches!(tl.as_str(), "file:" | "files:" | "type:file"))
        || [
            "child:",
            "childcount:",
            "childfilecount:",
            "childfoldercount:",
        ]
        .iter()
        .any(|p| tl.starts_with(p))
        || (!negated && tl.strip_prefix("attrib:").is_some_and(|a| a.contains('d')))
}

#[inline]
fn term_is_path(tok: &str, modes: QueryModes) -> bool {
    modes.match_path
        || tok.contains('/')
        || (cfg!(windows)
            && (tok.contains('\\')
                || crate::paths::is_abs_bytes(tok.as_bytes())
                || (tok.len() == 2
                    && tok.as_bytes()[0].is_ascii_alphabetic()
                    && tok.as_bytes()[1] == b':')))
}

/// Whether `tok` is a `!folder:x` / `!file:x` term.
fn excludes_one_kind(tok: &Token) -> bool {
    let (mut rest, mut negated) = (tok.text.as_str(), false);
    if tok.quoted {
        return false;
    }
    loop {
        if let Some(r) = rest.strip_prefix('!') {
            (rest, negated) = (r, !negated);
        } else if let Some((modifier, r)) = strip_inline_modifier(rest) {
            if modifier.kind().is_some() {
                return negated;
            }
            rest = r;
        } else {
            return false;
        }
    }
}

/// True when `sub` has no constraints other than `kind` and `exts_include`.
fn is_pure_ext_branch(sub: &QueryBranch) -> bool {
    sub.exts_constrained
        && !sub.exts_include.is_empty()
        && sub.exts_exclude.is_empty()
        && sub.name_must.is_empty()
        && sub.name_must_not.is_empty()
        && sub.path_must.is_empty()
        && sub.path_must_not.is_empty()
        && sub.kind_must_not.is_empty()
        && sub.kind_branch_must_not.is_empty()
        && sub.in_dir.is_none()
        && sub.in_dir_not.is_empty()
        && sub.skip_dirs.is_empty()
        && sub.parent_dir.is_none()
        && sub.parent_dir_not.is_empty()
        && sub.empty_filter.is_none()
        && sub.symlink_filter.is_none()
        && sub.regular_filter.is_none()
        && sub.hidden_filter.is_none()
        && sub.root_filter.is_none()
        && sub.size_range.is_none()
        && sub.mtime_range.is_none()
        && sub.len_range.is_none()
        && sub.depth_range.is_none()
        && sub.child_must.is_empty()
        && sub.child_must_not.is_empty()
        && sub.child_count_range.is_none()
        && sub.child_file_count_range.is_none()
        && sub.child_folder_count_range.is_none()
        && sub.negated_ranges.is_empty()
}

/// True when `sub` has no constraints other than `kind` and a single `name_must` or `path_must`.
fn is_single_matcher_branch(sub: &QueryBranch) -> bool {
    (sub.name_must.len() + sub.path_must.len() == 1)
        && !sub.exts_constrained
        && sub.exts_include.is_empty()
        && sub.exts_exclude.is_empty()
        && sub.name_must_not.is_empty()
        && sub.path_must_not.is_empty()
        && sub.kind_must_not.is_empty()
        && sub.kind_branch_must_not.is_empty()
        && sub.in_dir.is_none()
        && sub.in_dir_not.is_empty()
        && sub.skip_dirs.is_empty()
        && sub.parent_dir.is_none()
        && sub.parent_dir_not.is_empty()
        && sub.empty_filter.is_none()
        && sub.symlink_filter.is_none()
        && sub.regular_filter.is_none()
        && sub.hidden_filter.is_none()
        && sub.root_filter.is_none()
        && sub.size_range.is_none()
        && sub.mtime_range.is_none()
        && sub.len_range.is_none()
        && sub.depth_range.is_none()
        && sub.child_must.is_empty()
        && sub.child_must_not.is_empty()
        && sub.child_count_range.is_none()
        && sub.child_file_count_range.is_none()
        && sub.child_folder_count_range.is_none()
        && sub.negated_ranges.is_empty()
}

/// Evaluate `!folder:<r>` / `!file:<r>` without ever flipping the outer branch's `b.kind` to `kind`.
#[allow(clippy::too_many_arguments)]
fn apply_negated_kind_subterm(
    b: &mut QueryBranch,
    kind: KindFilter,
    r: &str,
    modes: QueryModes,
    now_sec: i64,
    regex_budget: &mut RegexBudget,
    first_error: &mut Option<String>,
) {
    let mut sub = QueryBranch {
        kind,
        match_diacritics: modes.match_diacritics,
        ..Default::default()
    };
    let mut sub_err = None;
    let token = Token {
        text: r.to_string(),
        quoted: false,
        negated_quote: false,
    };
    apply_token(
        &mut sub,
        &token,
        modes,
        now_sec,
        regex_budget,
        kind == KindFilter::DirsOnly,
        &mut sub_err,
    );
    if let Some(err) = sub_err {
        b.unsatisfiable = true;
        record_first_err(first_error, err);
        return;
    }
    if b.kind != KindFilter::Any {
        // Outer branch already restricts to the opposite kind (`file: !folder:foo`).
        return;
    }
    if sub.unsatisfiable {
        // Excluding an unsatisfiable subset excludes nothing.
        return;
    }
    // Directories never match `ext:` or `size:` in ZenFind (`verify.rs` gates both on `!is_dir`),
    // so `!folder:ext:rs` and `!folder:size:>1kb` exclude an empty set — pure no-op!
    if kind == KindFilter::DirsOnly
        && (sub.exts_constrained || !sub.exts_include.is_empty() || sub.size_range.is_some())
    {
        return;
    }
    if kind == KindFilter::FilesOnly && is_pure_ext_branch(&sub) {
        exclude_exts(b, sub.exts_include);
        return;
    }
    if is_single_matcher_branch(&sub) {
        let on_path = sub.name_must.is_empty();
        if let Some(matcher) = sub.name_must.pop().or_else(|| sub.path_must.pop()) {
            b.kind_must_not.push(KindExclusion {
                kind,
                on_path,
                matcher,
            });
            return;
        }
    }
    b.kind_branch_must_not.push(sub);
}

/// Last `diacritics:X` / `nodiacritics:X` among a branch's terms, wherever it sits in the modifier chain.
fn inline_diacritics(toks: &[Token]) -> Option<bool> {
    let mut last = None;
    for t in toks.iter().filter(|t| !t.quoted) {
        let mut tok = t.text.as_str();
        loop {
            if let Some(rest) = tok.strip_prefix('!') {
                tok = rest;
            } else if let Some((m, rest)) = strip_inline_modifier(tok) {
                if let InlineModifier::Diacritics(on) = m {
                    last = Some(on);
                }
                tok = rest;
            } else {
                break;
            }
        }
    }
    last
}

/// `startwith:` / `endwith:`. A term with a `/` is compared with the path: `startwith:/home/pe` from its
/// very start, `startwith:sub/inn` from the start of any folder name, `endwith:sub/x.rs` at its end.
fn push_anchored_term(
    b: &mut QueryBranch,
    rest: &str,
    is_prefix: bool,
    modes: QueryModes,
    negated: bool,
) {
    let norm_rest: Cow<'_, str> = {
        #[cfg(windows)]
        {
            if rest.contains('\\') || rest.as_bytes().get(1) == Some(&b':') {
                if rest.len() == 2
                    && rest.as_bytes()[0].is_ascii_alphabetic()
                    && rest.as_bytes()[1] == b':'
                {
                    Cow::Borrowed(rest)
                } else {
                    Cow::Owned(crate::paths::index_spelling(rest))
                }
            } else {
                Cow::Borrowed(rest)
            }
        }
        #[cfg(not(windows))]
        {
            Cow::Borrowed(rest)
        }
    };
    let rest = norm_rest.as_ref();
    let case_sensitive = modes.match_case;
    let lower = |s: &str| -> Vec<u8> { s.bytes().map(|c| c.to_ascii_lowercase()).collect() };
    if is_prefix {
        // Not a bare `~`: file names do start with one (`~$report.docx`).
        let expanded = if rest.starts_with("~/") {
            crate::index::expand_tilde(rest)
        } else {
            Cow::Borrowed(rest)
        };
        let norm_exp: Cow<'_, str> = {
            #[cfg(windows)]
            {
                if expanded.contains('\\') || expanded.as_bytes().get(1) == Some(&b':') {
                    Cow::Owned(crate::paths::index_spelling(&expanded))
                } else {
                    expanded
                }
            }
            #[cfg(not(windows))]
            {
                expanded
            }
        };
        let term = fold_term(&norm_exp, modes);
        let is_path = term.contains('/');
        let m = if is_path && !crate::paths::is_abs_bytes(term.as_bytes()) {
            let raw = format!("/{term}");
            NameMatcher::Substring {
                needle: CaseFoldNeedle::new(&raw),
                raw,
                case_sensitive,
                whole_word: false,
            }
        } else {
            NameMatcher::Prefix {
                raw: term.to_string(),
                lower: lower(&term),
                case_sensitive,
            }
        };
        push_matcher(b, m, is_path, negated);
        return;
    }
    let suffix = |s: &str| NameMatcher::Suffix {
        raw: s.to_string(),
        lower: lower(s),
        case_sensitive,
    };
    let folded = fold_term(rest, modes);
    let trimmed = folded.trim_end_matches('/');
    let term = if trimmed.is_empty() {
        folded.as_ref()
    } else {
        trimmed
    };
    let Some((_, leaf)) = term.rsplit_once('/') else {
        push_matcher(b, suffix(term), false, negated);
        return;
    };
    // Implied by the path term, but names have an index to search.
    if !negated && !leaf.is_empty() {
        push_matcher(b, suffix(leaf), false, false);
    }
    push_matcher(b, suffix(term), true, negated);
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_token(
    b: &mut QueryBranch,
    token: &Token,
    mut modes: QueryModes,
    now_sec: i64,
    regex_budget: &mut RegexBudget,
    branch_has_dir_filter: bool,
    first_error: &mut Option<String>,
) {
    let raw_tok = token.text.as_str();
    if raw_tok.is_empty() {
        return;
    }

    // Quoted tokens always match literally (preserving `"OR"`, `"file:"`, `"*.rs"`, `zfd -F`).
    if token.quoted {
        if let Ok(matcher) = build_term_matcher(raw_tok, modes, true, regex_budget) {
            let is_path = term_is_path(raw_tok, modes);
            push_matcher(b, matcher, is_path, token.negated_quote);
        }
        return;
    }

    // Iteratively peel `!` and inline Everything modifiers (`case:`, `nocase:`, `diacritics:`,
    // `nodiacritics:`, `path:`, `nopath:`, `ww:`, `wholeword:`, `file:`, `folder:`) in any order.
    let mut negated = false;
    let mut tok = raw_tok;
    loop {
        if let Some(rest) = tok.strip_prefix('!') {
            if rest.is_empty() {
                return;
            }
            negated = !negated;
            tok = rest;
            continue;
        }
        let Some((modifier, r)) = strip_inline_modifier(tok) else {
            break;
        };
        if negated && let Some(kind) = modifier.kind() {
            if b.kind == kind {
                // Branch already restricts to `kind`, so `!kind:r` simplifies to `!r`.
                tok = r;
                continue;
            }
            apply_negated_kind_subterm(b, kind, r, modes, now_sec, regex_budget, first_error);
            return;
        }
        match modifier {
            InlineModifier::Case(on) => modes.match_case = on,
            // Already in `modes`: `inline_diacritics` settled it for the whole branch.
            InlineModifier::Diacritics(_) => {}
            InlineModifier::MatchPath(on) => modes.match_path = on,
            InlineModifier::WholeWord(on) => modes.whole_word = on,
            InlineModifier::Files => {
                if b.kind == KindFilter::DirsOnly {
                    b.unsatisfiable = true;
                }
                b.kind = KindFilter::FilesOnly;
            }
            InlineModifier::Folders => {
                if b.kind == KindFilter::FilesOnly || b.regular_filter == Some(true) {
                    b.unsatisfiable = true;
                }
                b.kind = KindFilter::DirsOnly;
            }
        }
        tok = r;
    }

    match tok.to_ascii_lowercase().as_str() {
        "case:" | "nocase:" | "path:" | "nopath:" | "ww:" | "wholeword:" | "diacritics:"
        | "nodiacritics:" => {
            return;
        }
        "file:" | "files:" | "type:file" => {
            let target = if negated {
                KindFilter::DirsOnly
            } else {
                KindFilter::FilesOnly
            };
            if (negated && b.regular_filter == Some(true))
                || (b.kind != KindFilter::Any && b.kind != target)
            {
                b.unsatisfiable = true;
            }
            b.kind = target;
            return;
        }
        "folder:" | "dir:" | "dirs:" | "type:dir" | "type:folder" => {
            let target = if negated {
                KindFilter::FilesOnly
            } else {
                KindFilter::DirsOnly
            };
            if (!negated && b.regular_filter == Some(true))
                || (b.kind != KindFilter::Any && b.kind != target)
            {
                b.unsatisfiable = true;
            }
            b.kind = target;
            return;
        }
        "regular:" => {
            if !negated {
                if b.kind == KindFilter::DirsOnly
                    || b.symlink_filter == Some(true)
                    || b.regular_filter == Some(false)
                {
                    b.unsatisfiable = true;
                }
                b.kind = KindFilter::FilesOnly;
                b.symlink_filter = Some(false);
                b.regular_filter = Some(true);
            } else {
                if b.regular_filter == Some(true) {
                    b.unsatisfiable = true;
                }
                b.regular_filter = Some(false);
            }
            return;
        }
        "symlink:" | "link:" => {
            let want = !negated;
            if (!negated && b.regular_filter == Some(true))
                || b.symlink_filter.is_some_and(|prev| prev != want)
            {
                b.unsatisfiable = true;
            }
            b.symlink_filter = Some(want);
            return;
        }
        "empty:" => {
            let want = !negated;
            if b.empty_filter.is_some_and(|prev| prev != want) {
                b.unsatisfiable = true;
            }
            b.empty_filter = Some(want);
            return;
        }
        "hidden:" => {
            let want = !negated;
            if b.hidden_filter.is_some_and(|prev| prev != want) {
                b.unsatisfiable = true;
            }
            b.hidden_filter = Some(want);
            return;
        }
        "nohidden:" => {
            if b.hidden_filter == Some(true) {
                b.unsatisfiable = true;
            }
            b.hidden_filter = Some(false);
            return;
        }
        "root:" => {
            let want = !negated;
            if b.root_filter.is_some_and(|prev| prev != want) {
                b.unsatisfiable = true;
            }
            b.root_filter = Some(want);
            return;
        }
        _ => {}
    }
    if let Some(rest) = strip_prefix_ci(tok, "attrib:") {
        let mut matched_any = false;
        for c in rest.bytes() {
            match c.to_ascii_lowercase() {
                b'h' => {
                    let want = !negated;
                    if b.hidden_filter.is_some_and(|prev| prev != want) {
                        b.unsatisfiable = true;
                    }
                    b.hidden_filter = Some(want);
                    matched_any = true;
                }
                b'd' => {
                    let target = if negated {
                        KindFilter::FilesOnly
                    } else {
                        KindFilter::DirsOnly
                    };
                    if (!negated && b.regular_filter == Some(true))
                        || (b.kind != KindFilter::Any && b.kind != target)
                    {
                        b.unsatisfiable = true;
                    }
                    b.kind = target;
                    matched_any = true;
                }
                b'l' => {
                    let want = !negated;
                    if (want && b.regular_filter == Some(true))
                        || b.symlink_filter.is_some_and(|prev| prev != want)
                    {
                        b.unsatisfiable = true;
                    }
                    b.symlink_filter = Some(want);
                    matched_any = true;
                }
                _ => {}
            }
        }
        if !matched_any {
            b.unsatisfiable = true;
            record_first_err(
                first_error,
                format!("Invalid attribute filter `{tok}` (expected h, d, or l)"),
            );
        }
        return;
    }

    fn ext_suffix_overlap<'a>(a: &'a str, c: &'a str) -> Option<&'a str> {
        if a == c
            || (a.len() > c.len() + 1
                && a.as_bytes()[a.len() - c.len() - 1] == b'.'
                && a.ends_with(c))
        {
            Some(a)
        } else if c.len() > a.len() + 1
            && c.as_bytes()[c.len() - a.len() - 1] == b'.'
            && c.ends_with(a)
        {
            Some(c)
        } else {
            None
        }
    }

    fn constrain_exts_include(b: &mut QueryBranch, cond_exts: Vec<String>) {
        if !b.exts_constrained {
            b.exts_include = cond_exts;
            b.exts_constrained = true;
        } else {
            let mut next = Vec::new();
            for prev in &b.exts_include {
                for cond in &cond_exts {
                    if let Some(narrow) = ext_suffix_overlap(prev, cond)
                        && !next.iter().any(|x| x == narrow)
                    {
                        next.push(narrow.to_string());
                    }
                }
            }
            b.exts_include = next;
        }
        if b.exts_include.is_empty() {
            b.unsatisfiable = true;
        }
    }

    // Category macros
    if let Some(exts) = expand_macro(tok) {
        let owned: Vec<String> = exts.iter().map(|e| (*e).to_string()).collect();
        if negated {
            exclude_exts(b, owned);
        } else {
            constrain_exts_include(b, owned);
        }
        return;
    }

    if let Some(rest) = strip_prefix_ci(tok, "ext:") {
        let mut cond = Vec::new();
        for part in rest.split([';', ',']) {
            let clean = part.trim().trim_start_matches('.').to_ascii_lowercase();
            if !clean.is_empty() && !cond.contains(&clean) {
                cond.push(clean);
            }
        }
        if cond.is_empty() {
            if !negated {
                b.unsatisfiable = true;
                record_first_err(first_error, format!("Empty extension filter `{tok}`"));
            }
        } else if negated {
            exclude_exts(b, cond);
        } else {
            constrain_exts_include(b, cond);
        }
        return;
    }

    if let Some(rest) = strip_prefix_ci(tok, "in:") {
        apply_in_dir_scope(b, rest, negated);
        return;
    }
    if let Some(rest) = strip_prefix_ci(tok, "parent:") {
        let norm = normalize_scope_path(rest);
        if !norm.is_empty() {
            if negated {
                b.parent_dir_not.push(norm);
            } else {
                intersect_parent_dir(&mut b.parent_dir, norm, &mut b.unsatisfiable);
            }
        }
        return;
    }

    if let Some(rest) = strip_any_prefix_ci(tok, &["indir:", "under:"]) {
        let norm_rest: Cow<'_, str> = {
            #[cfg(windows)]
            {
                if rest.contains('\\') || rest.as_bytes().get(1) == Some(&b':') {
                    Cow::Owned(crate::paths::index_spelling(rest))
                } else {
                    Cow::Borrowed(rest)
                }
            }
            #[cfg(not(windows))]
            {
                Cow::Borrowed(rest)
            }
        };
        let rest_s = norm_rest.as_ref();
        let trimmed = rest_s.trim_matches('/');
        if crate::paths::is_abs_bytes(rest_s.as_bytes())
            || rest_s.starts_with("~/")
            || rest_s == "~"
        {
            apply_in_dir_scope(b, rest_s, negated);
        } else if !trimmed.is_empty() {
            let pat =
                if trimmed.contains('*') || trimmed.contains('?') || has_brace_alternation(trimmed)
                {
                    format!("*/{trimmed}/*")
                } else {
                    format!("/{trimmed}/")
                };
            let mut sub_modes = modes;
            sub_modes.regex_mode = false;
            sub_modes.whole_word = false;
            build_and_push_matcher(
                b,
                &pat,
                sub_modes,
                false,
                true,
                negated,
                regex_budget,
                first_error,
            );
        }
        return;
    }

    if let Some(rest) = strip_prefix_ci(tok, "path:") {
        if !rest.is_empty() {
            build_and_push_matcher(
                b,
                rest,
                modes,
                false,
                true,
                negated,
                regex_budget,
                first_error,
            );
        }
        return;
    }

    for (is_prefix, prefixes) in [
        (true, &["startwith:", "startswith:"][..]),
        (false, &["endwith:", "endswith:"][..]),
    ] {
        if let Some(rest) = strip_any_prefix_ci(tok, prefixes) {
            if !rest.is_empty() {
                push_anchored_term(b, rest, is_prefix, modes, negated);
            }
            return;
        }
    }

    if let Some(rest) = strip_any_prefix_ci(tok, &["ww:", "wholeword:"]) {
        if !rest.is_empty() {
            let mut ww_modes = modes;
            ww_modes.whole_word = true;
            build_and_push_matcher(
                b,
                rest,
                ww_modes,
                false,
                modes.match_path || rest.contains('/'),
                negated,
                regex_budget,
                first_error,
            );
        }
        return;
    }

    if let Some(rest) = strip_prefix_ci(tok, "size:") {
        let mut rctx = RangeCtx::new(b, negated, first_error);
        rctx.apply_parsed(
            parse_size_range(rest),
            |b| &mut b.size_range,
            u64::checked_sub,
            u64::checked_add,
            1,
            NegatedRange::Size,
            || format!("Invalid size filter `{tok}`"),
        );
        return;
    }

    if let Some(rest) = strip_any_prefix_ci(tok, &["dm:", "modified:"]) {
        let mut rctx = RangeCtx::new(b, negated, first_error);
        rctx.apply_parsed(
            parse_date_range(rest, now_sec),
            |b| &mut b.mtime_range,
            i64::checked_sub,
            i64::checked_add,
            1,
            NegatedRange::Mtime,
            || format!("Invalid date filter `{tok}`"),
        );
        return;
    }

    if let Some(rest) = strip_prefix_ci(tok, "len:") {
        RangeCtx::new(b, negated, first_error).apply_u64(
            rest,
            |b| &mut b.len_range,
            |v| v.min(usize::MAX as u64) as usize,
            usize::checked_sub,
            usize::checked_add,
            NegatedRange::Len,
            || format!("Invalid length filter `{tok}`"),
        );
        return;
    }

    if let Some(rest) = strip_any_prefix_ci(tok, &["depth:", "parents:"]) {
        RangeCtx::new(b, negated, first_error).apply_u64(
            rest,
            |b| &mut b.depth_range,
            |v| v.min(255) as u8,
            u8::checked_sub,
            u8::checked_add,
            NegatedRange::Depth,
            || format!("Invalid depth filter `{tok}`"),
        );
        return;
    }

    if let Some(rest) = strip_prefix_ci(tok, "child:") {
        if !rest.is_empty() {
            if b.kind == KindFilter::FilesOnly {
                b.unsatisfiable = true;
            }
            b.kind = KindFilter::DirsOnly;
            let child_modes = QueryModes {
                match_path: false,
                ..modes
            };
            match build_term_matcher(rest, child_modes, false, regex_budget) {
                Ok(m) if negated => b.child_must_not.push(m),
                Ok(m) => b.child_must.push(m),
                Err(e) => {
                    b.unsatisfiable = true;
                    record_first_err(first_error, e);
                }
            }
        }
        return;
    }

    type U32Slot = fn(&mut QueryBranch) -> &mut Option<RangeFilter<u32>>;
    for (prefix, kind_wrap, get_slot) in [
        (
            "childcount:",
            NegatedRange::ChildCount as fn(_) -> _,
            (|b: &mut QueryBranch| &mut b.child_count_range) as U32Slot,
        ),
        ("childfilecount:", NegatedRange::ChildFileCount, |b| {
            &mut b.child_file_count_range
        }),
        ("childfoldercount:", NegatedRange::ChildFolderCount, |b| {
            &mut b.child_folder_count_range
        }),
    ] {
        if let Some(rest) = strip_prefix_ci(tok, prefix) {
            if b.kind == KindFilter::FilesOnly {
                b.unsatisfiable = true;
            }
            b.kind = KindFilter::DirsOnly;
            RangeCtx::new(b, negated, first_error).apply_u64(
                rest,
                get_slot,
                |v| v.min(u32::MAX as u64) as u32,
                u32::checked_sub,
                u32::checked_add,
                kind_wrap,
                || format!("Invalid child count filter `{tok}`"),
            );
            return;
        }
    }

    if let Some(rest) = strip_prefix_ci(tok, "lit:") {
        if !rest.is_empty() {
            build_and_push_matcher(
                b,
                rest,
                modes,
                true,
                term_is_path(rest, modes),
                negated,
                regex_budget,
                first_error,
            );
        }
        return;
    }

    if let Some(rest) = strip_prefix_ci(tok, "glob:") {
        if !rest.is_empty() {
            let norm_rest: Cow<'_, str> = {
                #[cfg(windows)]
                {
                    if rest.contains('\\') || rest.as_bytes().get(1) == Some(&b':') {
                        Cow::Owned(crate::paths::index_spelling(rest))
                    } else {
                        Cow::Borrowed(rest)
                    }
                }
                #[cfg(not(windows))]
                {
                    Cow::Borrowed(rest)
                }
            };
            let eff_rest = fold_term(&norm_rest, modes);
            let is_path = modes.match_path || eff_rest.contains('/');
            // Relative path globs (`src/*.rs`, `tests/*`) must match against absolute `/`-prefixed paths!
            let eff_glob: Cow<'_, str> = if is_path
                && !crate::paths::is_abs_bytes(eff_rest.as_bytes())
                && !eff_rest.starts_with('*')
            {
                Cow::Owned(format!("*/{eff_rest}"))
            } else {
                eff_rest
            };
            let g = eff_glob.as_ref();
            if negated && has_brace_alternation(g) {
                for alt in expand_brace_globs(g, 64) {
                    let m = build_glob_matcher(&alt, modes.match_case);
                    push_matcher(b, m, is_path, true);
                }
                return;
            }
            if !negated
                && !is_path
                && !modes.match_case
                && !branch_has_dir_filter
                && b.kind != KindFilter::DirsOnly
                && has_brace_alternation(g)
            {
                let alts = expand_brace_globs(g, 64);
                if alts.len() >= 2
                    && alts.iter().all(|a| {
                        a.strip_prefix("*.").is_some_and(|e| {
                            !e.is_empty()
                                && e.len() <= 16
                                && e.bytes().all(|c| c.is_ascii_alphanumeric())
                        })
                    })
                {
                    let exts: Vec<String> =
                        alts.iter().map(|a| a[2..].to_ascii_lowercase()).collect();
                    constrain_exts_include(b, exts);
                    return;
                }
            }
            let m = if g.contains('*')
                || g.contains('?')
                || g.contains('[')
                || g.contains('\\')
                || has_brace_alternation(g)
            {
                build_glob_matcher(g, modes.match_case)
            } else {
                let best_needle = (g.len() >= 3).then(|| (g.len(), CaseFoldNeedle::new(g)));
                NameMatcher::Wildcard {
                    raw: g.to_string(),
                    lower_pattern: g.bytes().map(|c| c.to_ascii_lowercase()).collect(),
                    case_sensitive: modes.match_case,
                    literal_runs: if g.len() >= 3 {
                        vec![g.to_string()]
                    } else {
                        Vec::new()
                    },
                    best_needle,
                    choices: Some(Box::from([GlobMatcher::compile_choice(
                        g,
                        modes.match_case,
                    )])),
                }
            };
            push_matcher(b, m, is_path, negated);
        }
        return;
    }

    if let Some(rest) = strip_any_prefix_ci(tok, &["pathregex:", "pathre:"]) {
        compile_and_push_regex(b, rest, modes, regex_budget, true, negated, first_error);
        return;
    }

    if let Some(rest) = strip_any_prefix_ci(tok, &["regex:", "re:"]) {
        compile_and_push_regex(
            b,
            rest,
            modes,
            regex_budget,
            modes.match_path,
            negated,
            first_error,
        );
        return;
    }

    // Fast path: `*.ext` and `*.{ext1,ext2}` become `ext:` ONLY when not in a directory-targeted
    // branch, case-insensitive, and not in regex mode (directory branches match `conf.d` via `Suffix`).
    if !modes.regex_mode
        && !modes.match_case
        && !branch_has_dir_filter
        && b.kind != KindFilter::DirsOnly
        && tok.starts_with("*.")
    {
        if has_brace_alternation(tok) {
            let alts = expand_brace_globs(tok, 64);
            if alts.len() >= 2
                && alts.iter().all(|a| {
                    a.strip_prefix("*.").is_some_and(|e| {
                        !e.is_empty()
                            && e.len() <= 16
                            && e.bytes().all(|c| c.is_ascii_alphanumeric())
                    })
                })
            {
                let exts: Vec<String> = alts.iter().map(|a| a[2..].to_ascii_lowercase()).collect();
                if negated {
                    exclude_exts(b, exts);
                } else {
                    constrain_exts_include(b, exts);
                }
                return;
            }
        } else if let Some(ext_part) = tok.strip_prefix("*.")
            && !ext_part.is_empty()
            && ext_part.len() <= 16
            && ext_part.bytes().all(|c| c.is_ascii_alphanumeric())
        {
            let ext = ext_part.to_ascii_lowercase();
            if negated {
                exclude_exts(b, [ext]);
            } else {
                constrain_exts_include(b, vec![ext]);
            }
            return;
        }
    }

    build_and_push_matcher(
        b,
        tok,
        modes,
        false,
        term_is_path(tok, modes),
        negated,
        regex_budget,
        first_error,
    );
}

#[inline]
fn is_range_gt(bytes: &[u8], i: usize) -> bool {
    i > 0
        && bytes[i - 1] == b':'
        && i + 1 < bytes.len()
        && !bytes[i + 1].is_ascii_whitespace()
        && bytes[i + 1] != b'>'
        && bytes[i + 1] != b'|'
}

fn is_standalone_mode_modifier(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        "case:"
            | "nocase:"
            | "path:"
            | "nopath:"
            | "ww:"
            | "wholeword:"
            | "diacritics:"
            | "nodiacritics:"
    )
}

/// Split `inner` of `<...>` into `|` / `OR` alternatives without letting unmatched `(` suppress `|`.
fn split_group_alternatives(inner: &str) -> Vec<String> {
    let mut alts = Vec::new();
    let mut seg = String::new();
    let mut d = 0usize;
    let mut q = false;
    let mut cur_word_start = 0usize;
    let mut cur_word_had_quote = false;
    let ib = inner.as_bytes();
    let mut idx = 0usize;
    while idx < ib.len() {
        let b = ib[idx];
        if b == b'"' {
            if q && ib.get(idx + 1) == Some(&b'"') {
                cur_word_had_quote = true;
                seg.push_str("\"\"");
                idx += 2;
                continue;
            }
            q = !q;
            cur_word_had_quote = true;
            seg.push('"');
            idx += 1;
        } else if !q && matches!(b, b'<' | b'>') {
            match b {
                b'<' if !(idx > 0 && ib[idx - 1] == b':') => d += 1,
                b'>' if !is_range_gt(ib, idx) => d = d.saturating_sub(1),
                _ => {}
            }
            seg.push(b as char);
            idx += 1;
        } else if !q && d == 0 && (b == b'|' || is_word_or_at(ib, idx)) {
            if b == b'|' && !cur_word_had_quote && token_keeps_inline_pipe(&seg[cur_word_start..]) {
                seg.push('|');
            } else {
                alts.push(std::mem::take(&mut seg));
                cur_word_start = 0;
                cur_word_had_quote = false;
            }
            idx += if b == b'|' { 1 } else { 2 };
        } else {
            let ch = inner[idx..].chars().next().unwrap();
            seg.push(ch);
            if !q && ch.is_whitespace() {
                cur_word_start = seg.len();
                cur_word_had_quote = false;
            }
            idx += ch.len_utf8();
        }
    }
    alts.push(seg);
    alts
}

/// Attach `active_mods` (e.g. `"case:"`) and optional `bang` to a single group unit `u`.
fn decorate_group_unit(u: &str, active_mods: &str, bang: bool) -> String {
    if active_mods.is_empty() && !bang {
        return u.to_string();
    }
    let bang_s = if bang { "!" } else { "" };
    if active_mods.is_empty() {
        return negate_group_unit(u);
    }
    // Nested group `<a | b>` or `!<a | b>`: distribute `active_mods` into each inner alternative.
    let (u_neg, u_rest) = match u.strip_prefix('!') {
        Some(r) if r.starts_with('<') => (true, r),
        _ => (false, u),
    };
    if u_rest.starts_with('<') && u_rest.ends_with('>') && u_rest.len() >= 2 {
        let inner = &u_rest[1..u_rest.len() - 1];
        let injected: Vec<String> = split_group_alternatives(inner)
            .into_iter()
            .map(|a| format!("{active_mods} {a}"))
            .collect();
        let eff_neg = u_neg ^ bang;
        return format!(
            "{}<{}>",
            if eff_neg { "!" } else { "" },
            injected.join(" | ")
        );
    }
    // Quoted literal `"Foo Bar"` or `!"Foo Bar"` -> `{bang}{active_mods}lit:"Foo Bar"`.
    if let Some(q_lit) = u.strip_prefix('!').filter(|r| r.starts_with('"')) {
        let eff_neg = !bang;
        return format!("{}{active_mods}lit:{q_lit}", if eff_neg { "!" } else { "" });
    }
    if u.starts_with('"') {
        return format!("{bang_s}{active_mods}lit:{u}");
    }
    format!("{bang_s}{active_mods}{u}")
}

/// Split a single `<...>` group alternative into space-separated units while preserving
/// quoted substrings (`"a b"`), nested `<...>` groups, standalone `!` negation, and lifting
/// standalone mode modifiers (`!<case: Foo>` -> `!case:Foo`).
fn split_group_units(alt: &str) -> Vec<String> {
    let mut raw_units = Vec::new();
    let mut cur = String::new();
    let mut q = false;
    let mut g = 0usize;
    let bytes = alt.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            q = !q;
            cur.push('"');
            i += 1;
        } else if !q && b == b'<' && !(i > 0 && bytes[i - 1] == b':') {
            g += 1;
            cur.push('<');
            i += 1;
        } else if !q && b == b'>' && !is_range_gt(bytes, i) {
            g = g.saturating_sub(1);
            cur.push('>');
            i += 1;
        } else if !q && g == 0 && b.is_ascii_whitespace() {
            if !cur.is_empty() {
                raw_units.push(std::mem::take(&mut cur));
            }
            i += 1;
        } else {
            let ch = alt[i..].chars().next().unwrap();
            cur.push(ch);
            i += ch.len_utf8();
        }
    }
    if !cur.is_empty() {
        raw_units.push(cur);
    }

    let mut out = Vec::with_capacity(raw_units.len());
    let mut active_mods = String::new();
    let mut pending_bang = false;
    for u in raw_units {
        if !u.is_empty() && u.bytes().all(|b| b == b'!') {
            if u.len() % 2 == 1 {
                pending_bang = !pending_bang;
            }
            continue;
        }
        let trimmed_bangs = u.trim_start_matches('!');
        let leading_bangs = u.len() - trimmed_bangs.len();
        if is_standalone_mode_modifier(trimmed_bangs) {
            if leading_bangs % 2 == 1 {
                pending_bang = !pending_bang;
            }
            active_mods.push_str(trimmed_bangs);
            continue;
        }
        let decorated = decorate_group_unit(&u, &active_mods, pending_bang);
        pending_bang = false;
        out.push(decorated);
    }
    out
}

fn negate_group_unit(unit: &str) -> String {
    if let Some(rest) = unit.strip_prefix('!')
        && !rest.is_empty()
    {
        rest.to_string()
    } else {
        format!("!{unit}")
    }
}

/// Expand Windows Everything `<a | b>` and negated `!<a | b>` / `!<a b>` grouping into top-level
/// OR branches under a strict shared branch & byte budget so adversarial nested/cartesian groups
/// can never OOM the daemon.
fn expand_groups(raw: &str) -> Result<String, &'static str> {
    if raw.len() > MAX_EXPANDED_BYTES {
        return Err("Query exceeds maximum expanded byte budget (64 KiB)");
    }
    let clauses = split_top_level_or_clauses(raw);
    if clauses.len() > MAX_QUERY_BRANCHES {
        return Err("Query exceeds maximum OR branch limit (64)");
    }
    let mut work: Vec<String> = clauses
        .into_iter()
        .filter(|c| !c.is_empty())
        .rev()
        .map(str::to_string)
        .collect();
    if work.is_empty() {
        work.push(String::new());
    }
    let mut done: Vec<String> = Vec::new();
    let mut total_bytes: usize = raw.len();

    while let Some(cur) = work.pop() {
        let bytes = cur.as_bytes();
        let mut in_quotes = false;
        let mut open_pos: Option<(usize, bool, usize)> = None;
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'"' {
                in_quotes = !in_quotes;
            } else if !in_quotes
                && b == b'<'
                && let Some((neg, pfx_end)) = group_open_negated(bytes, i, false)
            {
                open_pos = Some((i, neg, pfx_end));
                break;
            }
        }
        let Some((start, negated_group, prefix_end)) = open_pos else {
            done.push(cur);
            if done.len() > MAX_QUERY_BRANCHES {
                return Err("Query exceeds maximum OR branch limit (64)");
            }
            continue;
        };
        let mut gdepth = 0usize;
        in_quotes = false;
        let mut end_pos = None;
        for (i, &b) in bytes.iter().enumerate().skip(start) {
            if b == b'"' {
                in_quotes = !in_quotes;
            } else if !in_quotes {
                if b == b'<' {
                    let after_colon = i > 0 && bytes[i - 1] == b':';
                    if !after_colon {
                        gdepth += 1;
                        if gdepth > 8 {
                            return Err("Query exceeds maximum group nesting depth (8)");
                        }
                    }
                } else if b == b'>' && !is_range_gt(bytes, i) {
                    gdepth -= 1;
                    if gdepth == 0 {
                        end_pos = Some(i);
                        break;
                    }
                }
            }
        }
        let Some(end) = end_pos else {
            done.push(cur);
            if done.len() > MAX_QUERY_BRANCHES {
                return Err("Query exceeds maximum OR branch limit (64)");
            }
            continue;
        };
        let prefix = &cur[..prefix_end];
        let inner = &cur[start + 1..end];
        let suffix = &cur[end + 1..];
        let alts = split_group_alternatives(inner);

        if negated_group {
            let mut neg_parts = Vec::with_capacity(alts.len());
            for alt in alts {
                let units = split_group_units(&alt);
                if units.is_empty() {
                    continue;
                } else if units.len() == 1 {
                    neg_parts.push(negate_group_unit(&units[0]));
                } else {
                    let disjs: Vec<String> = units.iter().map(|u| negate_group_unit(u)).collect();
                    neg_parts.push(format!("<{}>", disjs.join(" | ")));
                }
            }
            let rewritten = neg_parts.join(" ");
            let expanded = format!("{prefix}{rewritten}{suffix}");
            total_bytes = total_bytes.saturating_add(expanded.len());
            if total_bytes > MAX_EXPANDED_BYTES {
                return Err("Query exceeds maximum expanded byte budget (64 KiB)");
            }
            work.push(expanded);
            continue;
        }

        if done.len() + work.len() + alts.len() > MAX_QUERY_BRANCHES {
            return Err("Query exceeds maximum OR branch limit (64)");
        }
        // Push in reverse so output branch order matches left-to-right input order.
        for alt in alts.into_iter().rev() {
            let needs_lift = alt.split_ascii_whitespace().any(|w| {
                let t = w.trim_start_matches('!');
                t.is_empty() || is_standalone_mode_modifier(t)
            });
            let lifted_alt = if needs_lift {
                let lead = if alt.starts_with(char::is_whitespace) {
                    " "
                } else {
                    ""
                };
                let trail = if alt.ends_with(char::is_whitespace) {
                    " "
                } else {
                    ""
                };
                let units = split_group_units(&alt);
                if units.is_empty() {
                    format!("{lead}{trail}")
                } else {
                    format!("{lead}{}{trail}", units.join(" "))
                }
            } else {
                alt
            };
            let expanded = format!("{prefix}{lifted_alt}{suffix}");
            total_bytes = total_bytes.saturating_add(expanded.len());
            if total_bytes > MAX_EXPANDED_BYTES {
                return Err("Query exceeds maximum expanded byte budget (64 KiB)");
            }
            work.push(expanded);
        }
    }

    Ok(done.join(" | "))
}

#[inline]
fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    (s.len() >= prefix.len() && eq_ascii_casefold(&s.as_bytes()[..prefix.len()], prefix.as_bytes()))
        .then(|| &s[prefix.len()..])
}

#[inline]
fn strip_any_prefix_ci<'a>(s: &'a str, prefixes: &[&str]) -> Option<&'a str> {
    prefixes.iter().find_map(|p| strip_prefix_ci(s, p))
}

fn token_keeps_inline_pipe(cur: &str) -> bool {
    let mut s = cur;
    loop {
        if let Some(r) = s.strip_prefix('!') {
            s = r;
            continue;
        }
        if let Some(r) = strip_any_prefix_ci(
            s,
            &[
                "case:",
                "nocase:",
                "diacritics:",
                "nodiacritics:",
                "ww:",
                "wholeword:",
                "wfn:",
                "path:",
                "nopath:",
                "file:",
                "files:",
                "folder:",
                "folders:",
                "dir:",
            ],
        ) {
            s = r;
            continue;
        }
        break;
    }
    strip_any_prefix_ci(
        s,
        &["regex:", "re:", "pathregex:", "pathre:", "content:", "zrg:"],
    )
    .is_some()
}

fn tokenize(raw: &str) -> Vec<Token> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut saw_quotes = false;
    let mut negated_quote = false;
    let mut had_any_quote = false;
    let flush = |cur: &mut String,
                 saw_quotes: &mut bool,
                 negated_quote: &mut bool,
                 had_any_quote: &mut bool,
                 out: &mut Vec<Token>| {
        if !cur.is_empty() {
            out.push(Token {
                text: std::mem::take(cur),
                quoted: *saw_quotes,
                negated_quote: *negated_quote,
            });
        }
        *saw_quotes = false;
        *negated_quote = false;
        *had_any_quote = false;
    };
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    // Doubled `""` inside a quoted string yields a literal `"`.
                    chars.next();
                    cur.push('"');
                } else {
                    if !in_quotes && cur.is_empty() {
                        saw_quotes = true;
                    } else if !in_quotes && !had_any_quote && cur.bytes().all(|b| b == b'!') {
                        saw_quotes = true;
                        negated_quote = cur.len() % 2 == 1;
                        cur.clear();
                    }
                    had_any_quote = true;
                    in_quotes = !in_quotes;
                }
            }
            '|' if !in_quotes => {
                if !had_any_quote && token_keeps_inline_pipe(&cur) {
                    cur.push('|');
                } else {
                    flush(
                        &mut cur,
                        &mut saw_quotes,
                        &mut negated_quote,
                        &mut had_any_quote,
                        &mut out,
                    );
                    out.push(Token {
                        text: "|".into(),
                        quoted: false,
                        negated_quote: false,
                    });
                }
            }
            c if c.is_whitespace() && !in_quotes => {
                flush(
                    &mut cur,
                    &mut saw_quotes,
                    &mut negated_quote,
                    &mut had_any_quote,
                    &mut out,
                );
            }
            _ => cur.push(c),
        }
    }
    flush(
        &mut cur,
        &mut saw_quotes,
        &mut negated_quote,
        &mut had_any_quote,
        &mut out,
    );
    out
}

struct RangeCtx<'a> {
    b: &'a mut QueryBranch,
    negated: bool,
    first_error: &'a mut Option<String>,
}

impl<'a> RangeCtx<'a> {
    fn new(b: &'a mut QueryBranch, negated: bool, first_error: &'a mut Option<String>) -> Self {
        Self {
            b,
            negated,
            first_error,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_parsed<T: Copy + Ord>(
        &mut self,
        parsed: Option<RangeFilter<T>>,
        get_slot: fn(&mut QueryBranch) -> &mut Option<RangeFilter<T>>,
        dec: fn(T, T) -> Option<T>,
        inc: fn(T, T) -> Option<T>,
        one: T,
        wrap: fn(RangeFilter<T>) -> NegatedRange,
        err_msg: impl FnOnce() -> String,
    ) {
        match parsed {
            Some(r) => {
                // Split borrow via temporary move out of the `Copy` `Option<RangeFilter<T>>` slot!
                let mut tmp = *get_slot(self.b);
                apply_range_filter(
                    &mut tmp,
                    self.negated,
                    r,
                    |v| dec(v, one),
                    |v| inc(v, one),
                    wrap,
                    &mut self.b.negated_ranges,
                    &mut self.b.unsatisfiable,
                );
                *get_slot(self.b) = tmp;
            }
            None => {
                self.b.unsatisfiable = true;
                record_first_err(self.first_error, err_msg());
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_u64<T: Copy + Ord>(
        mut self,
        rest: &str,
        get_slot: fn(&mut QueryBranch) -> &mut Option<RangeFilter<T>>,
        cast: fn(u64) -> T,
        dec: fn(T, T) -> Option<T>,
        inc: fn(T, T) -> Option<T>,
        wrap: fn(RangeFilter<T>) -> NegatedRange,
        err_msg: impl FnOnce() -> String,
    ) {
        let parsed = parse_u64_range(rest).map(|r| RangeFilter {
            min: r.min.map(cast),
            max: r.max.map(cast),
        });
        self.apply_parsed(parsed, get_slot, dec, inc, cast(1), wrap, err_msg);
    }
}

#[cfg(test)]
mod round1_parse_tests {
    use crate::query::{DupeMode, ParsedQuery};

    #[test]
    fn windows_drive_paths_and_grouped_inline_modifiers_parse_cleanly() {
        #[cfg(windows)]
        {
            let q1 = ParsedQuery::parse(r"under:C:\Users\pedro\src");
            assert!(q1.error.is_none(), "{:?}", q1.error);
            assert_eq!(q1.branches.len(), 1);
            assert_eq!(q1.branches[0].in_dir.as_deref(), Some("C:/Users/pedro/src"));
        }

        let q2 = ParsedQuery::parse("<case: content:Foo>");
        assert!(q2.error.is_none(), "{:?}", q2.error);
        assert_eq!(q2.content_pattern.as_deref(), Some("Foo"));
        assert!(q2.modes.match_case);

        let q3 = ParsedQuery::parse("<case: dupe:>");
        assert!(q3.error.is_none(), "{:?}", q3.error);
        assert_eq!(q3.dupe_mode, DupeMode::Name);
        assert!(q3.modes.match_case);

        let q_brace = ParsedQuery::parse("indir:{src,tests}");
        assert!(q_brace.error.is_none());
        assert!(q_brace.branches[0].path_must[0].matches(b"/home/u/proj/src/lib.rs"));
        assert!(!q_brace.branches[0].path_must[0].matches(b"/home/u/proj/docs/lib.rs"));

        let q_child = ParsedQuery::parse("path: child:Cargo*");
        assert!(q_child.error.is_none());
        assert!(q_child.branches[0].child_must[0].matches(b"Cargo.toml"));

        let q_dir_order = ParsedQuery::parse("*.d case:folder:conf");
        assert!(q_dir_order.error.is_none());
        assert!(!q_dir_order.branches[0].exts_constrained);
        assert!(
            q_dir_order.branches[0]
                .name_must
                .iter()
                .any(|m| m.matches(b"conf.d"))
        );

        #[cfg(windows)]
        {
            let q_win_term = ParsedQuery::parse(r"src\*.rs");
            assert_eq!(q_win_term.branches[0].path_must.len(), 1);
            assert!(q_win_term.branches[0].name_must.is_empty());

            let q_win_end = ParsedQuery::parse(r"endwith:src\main.rs");
            assert_eq!(q_win_end.branches[0].path_must.len(), 1);
        }
    }
}
