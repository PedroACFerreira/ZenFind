//! Full Everything-parity query AST, compiled matchers, diacritic folding, and submodules.

pub mod glob;
pub mod parse;
pub mod ranges;

use regex::bytes::Regex;

use crate::simd::{
    CaseFoldNeedle, eq_ascii_casefold, extract_ranked_trigrams, starts_with_ascii_casefold,
};

pub use glob::{
    GlobMatcher, expand_brace_globs, glob_match, glob_match_fnmatch, has_brace_alternation,
    match_glob_bracket,
};
pub(crate) use parse::has_unicode_sk;
pub use parse::{
    compose_filtered_query, extract_regex_required_literals, extract_regex_required_literals_min,
};
pub use ranges::{NegatedRange, RangeFilter, parse_size_bytes};

/// Normalize a directory scope path (`in:` / `parent:`): collapse `//`, resolve lexical `.`/`..`,
/// and trim trailing `/`. Preserves valid leading/trailing spaces in directory names!
pub(crate) fn normalize_scope_path(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    #[cfg(windows)]
    let raw = &crate::paths::index_spelling(raw);
    // `~` first: `~/../x` must climb out of the home folder, and `!in:~/x` compares absolute paths.
    let expanded = crate::index::expand_tilde(raw);
    let s: &str = expanded.as_ref();
    if s.is_empty() || s == "/" || s.bytes().all(|b| b == b'/') {
        return s.to_string();
    }
    let abs = s.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|&p| p != "..") {
                    parts.pop();
                } else if !abs {
                    parts.push("..");
                }
            }
            _ => parts.push(seg),
        }
    }
    if abs {
        if parts.is_empty() {
            "/".to_string()
        } else {
            // A network share, `//server/share`.
            let share = cfg!(windows) && s.starts_with("//");
            format!("{}/{}", if share { "/" } else { "" }, parts.join("/"))
        }
    } else if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

/// Intersect two `in:` directory scopes.
pub(crate) fn intersect_in_dir(
    slot: &mut Option<String>,
    new_norm: String,
    unsatisfiable: &mut bool,
) {
    if new_norm.is_empty() {
        return;
    }
    match slot {
        None => *slot = Some(new_norm),
        Some(prev) => {
            if new_norm == "/" || prev == &new_norm {
                return;
            }
            if prev == "/" {
                *prev = new_norm;
                return;
            }
            let p_trim = prev.trim_end_matches('/');
            let n_trim = new_norm.trim_end_matches('/');
            if n_trim == p_trim
                || n_trim
                    .strip_prefix(p_trim)
                    .is_some_and(|r| r.starts_with('/'))
            {
                *prev = new_norm;
            } else if p_trim
                .strip_prefix(n_trim)
                .is_some_and(|r| r.starts_with('/'))
            {
                // `prev` is already narrower than `new_norm` — keep `prev`.
            } else {
                *unsatisfiable = true;
            }
        }
    }
}

/// Intersect two exact `parent:` directory scopes.
pub(crate) fn intersect_parent_dir(
    slot: &mut Option<String>,
    new_norm: String,
    unsatisfiable: &mut bool,
) {
    if new_norm.is_empty() {
        return;
    }
    match slot {
        None => *slot = Some(new_norm),
        Some(prev) => {
            if *prev != new_norm {
                *unsatisfiable = true;
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SortBy {
    Relevance,
    NameAsc,
    NameDesc,
    PathAsc,
    PathDesc,
    SizeDesc,
    SizeAsc,
    ModifiedDesc,
    ModifiedAsc,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct QueryModes {
    pub match_case: bool,
    pub match_path: bool,
    pub whole_word: bool,
    pub regex_mode: bool,
    #[serde(default)]
    pub match_diacritics: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KindFilter {
    #[default]
    Any,
    FilesOnly,
    DirsOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DupeMode {
    None,
    Name,
    Size,
    Modified,
}

#[derive(Clone, Debug)]
pub enum NameMatcher {
    Substring {
        raw: String,
        needle: CaseFoldNeedle,
        case_sensitive: bool,
        whole_word: bool,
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
    Wildcard {
        raw: String,
        lower_pattern: Vec<u8>,
        case_sensitive: bool,
        literal_runs: Vec<String>,
        best_needle: Option<(usize, CaseFoldNeedle)>,
        /// Pre-expanded per-choice compiled matchers (`*{zq,qz}*` -> 2 `Substring` matchers, 0 heap allocs/entry).
        choices: Option<Box<[GlobMatcher]>>,
    },
    Regex {
        raw: String,
        re: Regex,
        required_literals: Vec<String>,
    },
}

impl NameMatcher {
    pub fn matches(&self, text: &[u8]) -> bool {
        self.matches_raw(text)
    }

    pub fn matches_mode(&self, text: &[u8], match_diacritics: bool) -> bool {
        if self.matches_raw(text) {
            return true;
        }
        if !match_diacritics && !text.is_ascii() {
            return with_folded_diacritics(text, |folded| self.matches_raw(folded))
                .unwrap_or(false);
        }
        false
    }

    fn matches_raw(&self, text: &[u8]) -> bool {
        match self {
            Self::Substring {
                raw,
                needle,
                case_sensitive,
                whole_word,
            } => {
                if !*whole_word {
                    if *case_sensitive {
                        memchr::memmem::find(text, raw.as_bytes()).is_some()
                    } else {
                        needle.matches(text)
                    }
                } else {
                    find_whole_word(text, raw.as_bytes(), needle, *case_sensitive).is_some()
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
            Self::Wildcard {
                raw,
                lower_pattern,
                case_sensitive,
                choices,
                ..
            } => {
                if let Some(cs) = choices {
                    return cs.iter().any(|c| c.matches_raw(text));
                }
                if *case_sensitive {
                    glob_match(raw.as_bytes(), text, true)
                } else {
                    glob_match(lower_pattern, text, false)
                }
            }
            Self::Regex { re, .. } => re.is_match(text),
        }
    }

    pub fn highlight_range(&self, name: &str) -> Option<(usize, usize)> {
        match self {
            Self::Substring {
                raw,
                needle,
                case_sensitive,
                whole_word,
            } => {
                if raw.is_empty() {
                    return None;
                }
                let pos = if *whole_word {
                    find_whole_word(name.as_bytes(), raw.as_bytes(), needle, *case_sensitive)
                } else if *case_sensitive {
                    memchr::memmem::find(name.as_bytes(), raw.as_bytes())
                } else {
                    needle.find(name.as_bytes())
                }?;
                Some((pos, (pos + raw.len()).min(name.len())))
            }
            Self::Prefix { raw, .. } if self.matches(name.as_bytes()) => {
                Some((0, raw.len().min(name.len())))
            }
            Self::Suffix { raw, .. } if self.matches(name.as_bytes()) => {
                let start = name.len().saturating_sub(raw.len());
                Some((start, name.len()))
            }
            Self::Wildcard {
                best_needle,
                case_sensitive,
                literal_runs,
                choices,
                ..
            } => {
                if let Some(cs) = choices
                    && cs.len() > 1
                {
                    return cs.iter().find_map(|c| c.highlight_range(name));
                }
                let (len, needle) = best_needle.as_ref()?;
                let pos = if *case_sensitive {
                    let best = literal_runs.iter().max_by_key(|s| s.len())?;
                    memchr::memmem::find(name.as_bytes(), best.as_bytes())?
                } else {
                    needle.find(name.as_bytes())?
                };
                Some((pos, (pos + len).min(name.len())))
            }
            Self::Regex { re, .. } => re.find(name.as_bytes()).map(|m| (m.start(), m.end())),
            _ => None,
        }
    }

    /// True when `matches_arena_span` can reject 64-name arena slices via SIMD substring scan.
    #[inline]
    pub(crate) fn can_reject_arena_span(&self) -> bool {
        match self {
            Self::Substring {
                raw,
                whole_word: false,
                ..
            } => !raw.is_empty(),
            Self::Wildcard {
                choices: Some(cs), ..
            } => !cs.is_empty() && cs.iter().all(GlobMatcher::can_reject_arena_span),
            Self::Wildcard {
                best_needle: Some(_),
                ..
            } => true,
            _ => false,
        }
    }

    /// Sound 64-name arena span prefilter: returns `false` ONLY when no name in `span` can match.
    #[inline]
    pub(crate) fn matches_arena_span(&self, span: &[u8], match_diacritics: bool) -> bool {
        match self {
            Self::Substring {
                whole_word: false, ..
            } => self.matches_mode(span, match_diacritics),
            Self::Wildcard {
                choices: Some(cs), ..
            } => cs
                .iter()
                .any(|c| c.matches_arena_span(span, match_diacritics)),
            Self::Wildcard {
                best_needle: Some((_, needle)),
                ..
            } => {
                needle.matches(span)
                    || (!match_diacritics
                        && !span.is_ascii()
                        && with_folded_diacritics(span, |f| needle.matches(f)).unwrap_or(false))
            }
            _ => true,
        }
    }

    /// True when a match may hold `ſ` / `K` where `required_literals` say `s` / `k`.
    pub(crate) fn regex_literals_miss_unicode_sk(&self) -> bool {
        matches!(self, Self::Regex { required_literals, .. }
            if required_literals.iter().any(|l| l.contains(['s', 'S', 'k', 'K'])))
    }

    pub fn trigrams(&self) -> Vec<u32> {
        match self {
            Self::Substring { raw, .. } | Self::Prefix { raw, .. } | Self::Suffix { raw, .. } => {
                extract_ranked_trigrams(raw.as_bytes())
            }
            Self::Wildcard {
                literal_runs,
                choices,
                ..
            } => {
                let mut all = Vec::new();
                for run in literal_runs {
                    for tri in extract_ranked_trigrams(run.as_bytes()) {
                        if !all.contains(&tri) {
                            all.push(tri);
                        }
                    }
                }
                if all.is_empty()
                    && let Some(cs) = choices
                    && let Some((first, rest)) = cs.split_first()
                {
                    let mut shared = first.trigrams();
                    for c in rest {
                        if shared.is_empty() {
                            break;
                        }
                        let ct = c.trigrams();
                        shared.retain(|t| ct.contains(t));
                    }
                    all = shared;
                }
                all
            }
            Self::Regex {
                required_literals, ..
            } => {
                let mut all = Vec::new();
                for run in required_literals {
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
}

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b >= 0x80
}

fn find_whole_word(
    haystack: &[u8],
    raw: &[u8],
    needle: &CaseFoldNeedle,
    case_sensitive: bool,
) -> Option<usize> {
    if raw.is_empty() || haystack.len() < raw.len() {
        return None;
    }
    let mut start = 0;
    while start + raw.len() <= haystack.len() {
        let rel = if case_sensitive {
            memchr::memmem::find(&haystack[start..], raw)
        } else {
            needle.find(&haystack[start..])
        }?;
        let pos = start + rel;
        let left_ok = pos == 0 || !is_word_byte(haystack[pos - 1]);
        let end = pos + raw.len();
        let right_ok = end == haystack.len() || !is_word_byte(haystack[end]);
        if left_ok && right_ok {
            return Some(pos);
        }
        start = pos + 1;
    }
    None
}

/// `!folder:x` / `!file:x` where both kinds are listed: entries of `kind` that match are left out.
#[derive(Clone, Debug)]
pub struct KindExclusion {
    pub kind: KindFilter,
    pub on_path: bool,
    pub matcher: NameMatcher,
}

/// One OR-branch (inside a branch, all terms are ANDed).
#[derive(Clone, Debug, Default)]
pub struct QueryBranch {
    pub name_must: Vec<NameMatcher>,
    pub name_must_not: Vec<NameMatcher>,
    pub path_must: Vec<NameMatcher>,
    pub path_must_not: Vec<NameMatcher>,
    pub kind_must_not: Vec<KindExclusion>,
    /// General `!folder:<filter>` / `!file:<filter>` exclusions (e.g. `!folder:empty:`, `!file:size:>10mb`).
    pub kind_branch_must_not: Vec<QueryBranch>,
    pub in_dir: Option<String>,
    /// `!in:`: leave out everything inside these folders, but not the folders themselves.
    pub in_dir_not: Vec<String>,
    /// Folders to leave out together with everything inside them.
    pub skip_dirs: Vec<String>,
    pub parent_dir: Option<String>,
    pub parent_dir_not: Vec<String>,
    pub exts_include: Vec<String>,
    pub exts_constrained: bool,
    pub exts_exclude: Vec<String>,
    pub kind: KindFilter,
    pub empty_filter: Option<bool>,
    pub symlink_filter: Option<bool>,
    pub regular_filter: Option<bool>,
    pub hidden_filter: Option<bool>,
    pub root_filter: Option<bool>,
    pub match_diacritics: bool,
    pub size_range: Option<RangeFilter<u64>>,
    pub mtime_range: Option<RangeFilter<i64>>,
    pub len_range: Option<RangeFilter<usize>>,
    pub depth_range: Option<RangeFilter<u8>>,
    pub child_must: Vec<NameMatcher>,
    pub child_must_not: Vec<NameMatcher>,
    pub child_count_range: Option<RangeFilter<u32>>,
    pub child_file_count_range: Option<RangeFilter<u32>>,
    pub child_folder_count_range: Option<RangeFilter<u32>>,
    pub negated_ranges: Vec<NegatedRange>,
    /// Set on invalid regex / invalid numeric/date range or contradictory bounds so this branch returns 0 hits.
    pub unsatisfiable: bool,
}

#[derive(Clone, Debug)]
pub struct ParsedQuery {
    pub raw: String,
    pub branches: Vec<QueryBranch>,
    /// First `content:` term: the lines to list.
    pub content_pattern: Option<String>,
    /// Further `content:` terms, which a listed file must contain too.
    pub content_also: Vec<String>,
    /// `!content:` terms, which a listed file must not contain.
    pub content_not: Vec<String>,
    pub modes: QueryModes,
    pub dupe_mode: DupeMode,
    /// `!dupe:` and the like: list what `dupe_mode` would leave out.
    pub dupe_negated: bool,
    /// Populated when query syntax, regex compilation, or expansion budget fails.
    pub error: Option<String>,
}

impl ParsedQuery {
    pub fn parse(raw: &str) -> Self {
        Self::parse_with_modes(raw, QueryModes::default())
    }

    pub fn parse_with_modes(raw: &str, modes: QueryModes) -> Self {
        parse::parse_with_modes_impl(raw, modes)
    }

    #[inline]
    pub fn has_dupe_filter(&self) -> bool {
        self.dupe_mode != DupeMode::None
    }

    /// Restrict every branch to files only (used before applying candidate limits in content search).
    pub fn force_files_only(&mut self) {
        for b in &mut self.branches {
            b.kind_must_not.retain(|x| x.kind != KindFilter::DirsOnly);
            b.kind_branch_must_not
                .retain(|sub| sub.kind != KindFilter::DirsOnly);
            match b.kind {
                KindFilter::Any => b.kind = KindFilter::FilesOnly,
                KindFilter::FilesOnly => {}
                KindFilter::DirsOnly => b.unsatisfiable = true,
            }
        }
    }

    /// Applies structured target scopes and excluded directories as pure data:
    /// zero query-string expansion, zero whitespace trimming, and zero 64 KB text budget limits!
    pub fn apply_watched_scopes(&mut self, target_dirs: &[String], skip_dirs: &[String]) {
        if !skip_dirs.is_empty() {
            let norm_skips: Vec<String> = skip_dirs
                .iter()
                .map(|s| normalize_scope_path(s))
                .filter(|s| !s.is_empty() && s != "/")
                .collect();
            if !norm_skips.is_empty() {
                for b in &mut self.branches {
                    b.skip_dirs.extend(norm_skips.iter().cloned());
                }
            }
        }
        if target_dirs.is_empty() {
            return;
        }
        let norm_targets: Vec<String> = target_dirs
            .iter()
            .map(|s| normalize_scope_path(s))
            .filter(|s| !s.is_empty())
            .collect();
        if norm_targets.is_empty() || norm_targets.iter().any(|s| s == "/") {
            return;
        }
        if norm_targets.len() == 1 {
            let t = &norm_targets[0];
            for b in &mut self.branches {
                intersect_in_dir(&mut b.in_dir, t.clone(), &mut b.unsatisfiable);
            }
            return;
        }
        let orig = std::mem::take(&mut self.branches);
        let mut expanded = Vec::with_capacity(orig.len() * norm_targets.len());
        for t in &norm_targets {
            for b in &orig {
                let mut clone_b = b.clone();
                intersect_in_dir(&mut clone_b.in_dir, t.clone(), &mut clone_b.unsatisfiable);
                if !clone_b.unsatisfiable {
                    expanded.push(clone_b);
                }
            }
        }
        if expanded.is_empty() {
            expanded.push(QueryBranch {
                unsatisfiable: true,
                ..Default::default()
            });
        }
        self.branches = expanded;
    }

    /// Constrain every OR-branch in this query to stay inside `dir` (so `|` / `OR` never escapes directory scope).
    pub fn scope_to_dir(&mut self, dir: &str) {
        let norm = normalize_scope_path(dir);
        if norm.is_empty() || norm == "/" {
            return;
        }
        for b in &mut self.branches {
            intersect_in_dir(&mut b.in_dir, norm.clone(), &mut b.unsatisfiable);
        }
    }
}

/// Lookup table over 2-byte UTF-8 Latin diacritics (`0xC3..=0xC8`, covering Western, Central,
/// and Eastern-European alphabets: `ą ę ě ř ů ğ ş ă ő ű đ ș ț ł ć č ś ź ż ď ť ň ľ ...`).
/// Note: `ſ` (`U+017F`) is intentionally NOT folded here so `has_unicode_sk` regex handling stays exact.
const LATIN_FOLD_TABLE: [[u8; 64]; 6] = {
    const GROUPS: &[(&str, u8)] = &[
        ("áàâãäåāăąǎǻȁȃȧ", b'a'),
        ("ÁÀÂÃÄÅĀĂĄǍǺȀȂȦ", b'A'),
        ("çćĉċč", b'c'),
        ("ÇĆĈĊČ", b'C'),
        ("ďđ", b'd'),
        ("ĎĐ", b'D'),
        ("éèêëēĕėęěȅȇȩ", b'e'),
        ("ÉÈÊËĒĔĖĘĚȄȆȨ", b'E'),
        ("ĝğġģǧǵ", b'g'),
        ("ĜĞĠĢǦǴ", b'G'),
        ("ĥħȟ", b'h'),
        ("ĤĦȞ", b'H'),
        ("íìîïĩīĭįıǐȉȋ", b'i'),
        ("ÍÌÎÏĨĪĬĮİǏȈȊ", b'I'),
        ("ĵǰ", b'j'),
        ("Ĵ", b'J'),
        ("ķǩ", b'k'),
        ("ĶǨ", b'K'),
        ("ĺļľŀł", b'l'),
        ("ĹĻĽĿŁ", b'L'),
        ("ñńņňǹ", b'n'),
        ("ÑŃŅŇǸ", b'N'),
        ("óòôõöøōŏőơǒǫǭǿȍȏȫȭȯȱ", b'o'),
        ("ÓÒÔÕÖØŌŎŐƠǑǪǬǾȌȎȪȬȮȰ", b'O'),
        ("ŕŗřȑȓ", b'r'),
        ("ŔŖŘȐȒ", b'R'),
        ("śŝşšș", b's'),
        ("ŚŜŞŠȘ", b'S'),
        ("ţťŧț", b't'),
        ("ŢŤŦȚ", b'T'),
        ("úùûüũūŭůűųưǔȕȗ", b'u'),
        ("ÚÙÛÜŨŪŬŮŰŲƯǓȔȖ", b'U'),
        ("ŵ", b'w'),
        ("Ŵ", b'W'),
        ("ýÿŷȳ", b'y'),
        ("ÝŸŶȲ", b'Y'),
        ("źżž", b'z'),
        ("ŹŻŽ", b'Z'),
    ];
    let mut tbl = [[0u8; 64]; 6];
    let mut g = 0;
    while g < GROUPS.len() {
        let (utf8, ascii) = (GROUPS[g].0.as_bytes(), GROUPS[g].1);
        let mut j = 0;
        while j + 1 < utf8.len() {
            assert!(utf8[j] >= 0xC3 && utf8[j] <= 0xC8);
            tbl[(utf8[j] - 0xC3) as usize][(utf8[j + 1] - 0x80) as usize] = ascii;
            j += 2;
        }
        g += 1;
    }
    tbl
};

#[inline]
fn fold_latin_into(text: &[u8], out: &mut [u8]) -> (usize, bool) {
    let (mut i, mut len, mut changed) = (0usize, 0usize, false);
    while i < text.len() {
        let b0 = text[i];
        if (0xC3..=0xC8).contains(&b0) && i + 1 < text.len() && (0x80..=0xBF).contains(&text[i + 1])
        {
            let mapped = LATIN_FOLD_TABLE[(b0 - 0xC3) as usize][(text[i + 1] - 0x80) as usize];
            if mapped != 0 {
                out[len] = mapped;
                len += 1;
                changed = true;
                i += 2;
                continue;
            }
        }
        out[len] = b0;
        len += 1;
        i += 1;
    }
    (len, changed)
}

/// Fold Latin 2-byte UTF-8 diacritics into a stack `[u8; 256]` buffer (or `Vec` if `> 256` bytes),
/// returning `None` immediately when no foldable accent byte (`0xC3..=0xC8`) is present.
#[inline]
pub fn with_folded_diacritics<R>(text: &[u8], f: impl FnOnce(&[u8]) -> R) -> Option<R> {
    if !text.iter().any(|&b| (0xC3..=0xC8).contains(&b)) {
        return None;
    }
    if text.len() <= 256 {
        let mut stack = [0u8; 256];
        let (len, changed) = fold_latin_into(text, &mut stack);
        changed.then(|| f(&stack[..len]))
    } else {
        let mut heap = vec![0u8; text.len()];
        let (len, changed) = fold_latin_into(text, &mut heap);
        changed.then(|| f(&heap[..len]))
    }
}

/// Fast Latin diacritic folding (`á à ã â ą ă -> a`, `ç ć č -> c`, `é ê ę ě -> e`, `ř -> r`, etc.).
pub fn fold_diacritics_ascii(text: &[u8]) -> Vec<u8> {
    with_folded_diacritics(text, |s| s.to_vec()).unwrap_or_else(|| text.to_vec())
}

#[cfg(test)]
mod tests {
    use super::parse::{RegexBudget, Token, apply_token};
    use super::ranges::{local_midnight, local_midnight_by_offset, local_tm, parse_date_range};
    use super::*;

    #[test]
    fn local_midnight_needs_no_mktime() {
        let shown = |t: Option<i64>| {
            let tm = local_tm(t.unwrap()).unwrap();
            (tm.tm_year, tm.tm_yday, tm.tm_hour, tm.tm_min, tm.tm_sec)
        };
        for day in 400..47_000 {
            let by_offset = shown(local_midnight_by_offset(1970, 1, day));
            assert_eq!(by_offset, shown(local_midnight(1970, 1, day)), "day {day}");
        }
    }

    #[test]
    fn content_terms_add_up() {
        let q = ParsedQuery::parse("ext:rs content:one zrg:two !content:\"no way\" content:one");
        assert_eq!(q.error, None);
        assert_eq!(q.content_pattern.as_deref(), Some("one"));
        assert_eq!(q.content_also, ["two"]);
        assert_eq!(q.content_not, ["no way"]);
        assert!(q.branches[0].name_must_not.is_empty());
        let alone = ParsedQuery::parse("ext:rs !content:x");
        assert!(alone.error.is_some() && alone.branches[0].unsatisfiable);
    }

    #[test]
    fn parses_full_everything_parity_filters() {
        let q = ParsedQuery::parse(
            "doc: !draft size:large dm:2026-12 depth:<=4 len:>5 startwith:rep endwith:pdf child:Cargo.toml dupe: content:AVX512",
        );
        assert_eq!(q.content_pattern.as_deref(), Some("AVX512"));
        assert_eq!(q.dupe_mode, DupeMode::Name);
        let b = &q.branches[0];
        assert!(!b.unsatisfiable);
        assert!(b.exts_include.contains(&"pdf".to_string()));
        assert!(b.size_range.is_some());
        assert!(b.mtime_range.is_some());
        assert!(b.depth_range.is_some());
        assert!(b.len_range.is_some());
        assert!(!b.child_must.is_empty());
        assert_eq!(b.name_must.len(), 2);
    }

    #[test]
    fn negated_groups_regex_alternation_globstar_and_whitespace_scopes() {
        let q_neg_or = ParsedQuery::parse("!<foo | bar>");
        assert!(q_neg_or.error.is_none());
        assert_eq!(q_neg_or.branches.len(), 1);
        assert_eq!(q_neg_or.branches[0].name_must_not.len(), 2);

        let q_neg_and = ParsedQuery::parse("!<foo bar>");
        assert!(q_neg_and.error.is_none());
        assert_eq!(q_neg_and.branches.len(), 2);
        assert_eq!(q_neg_and.branches[0].name_must_not.len(), 1);
        assert_eq!(q_neg_and.branches[1].name_must_not.len(), 1);

        let q_re = ParsedQuery::parse("regex:^(alpha|beta)\\.rs$");
        assert!(q_re.error.is_none());
        assert_eq!(q_re.branches.len(), 1);
        assert!(q_re.branches[0].name_must[0].matches(b"alpha.rs"));
        assert!(q_re.branches[0].name_must[0].matches(b"beta.rs"));

        let q_rm = ParsedQuery::parse_with_modes(
            "^(alpha|beta) <v1>$",
            QueryModes {
                regex_mode: true,
                ..Default::default()
            },
        );
        assert!(q_rm.error.is_none());
        assert_eq!(q_rm.branches.len(), 1);
        assert!(q_rm.branches[0].name_must[0].matches(b"alpha <v1>"));

        for q in ["folder: *.d", "*.d folder:"] {
            let pq = ParsedQuery::parse(q);
            assert!(pq.branches[0].exts_include.is_empty());
            assert!(pq.branches[0].name_must[0].matches(b"conf.d"));
        }

        for (pat, text, want) in [
            (&b"*/src/**/*.rs"[..], &b"/repo/src/main.rs"[..], true),
            (b"*/src/**/*.rs", b"/repo/src/a/b/main.rs", true),
            (b"*/src/**/*.rs", b"/repo/src_other/main.rs", false),
            (b"**/main.rs", b"main.rs", true),
            (b"**/main.rs", b"/xmain.rs", false),
        ] {
            assert_eq!(glob_match(pat, text, false), want);
        }

        let mut q_ws = ParsedQuery::parse("!regular:");
        assert_eq!(q_ws.branches[0].regular_filter, Some(false));
        let targets: Vec<String> = (0..100).map(|i| format!("/srv/trail space {i} ")).collect();
        q_ws.apply_watched_scopes(&targets, &[String::from("/srv/skip dir ")]);
        assert!(q_ws.error.is_none());
        assert_eq!(q_ws.branches.len(), 100);
        assert_eq!(
            q_ws.branches[0].in_dir.as_deref(),
            Some("/srv/trail space 0 ")
        );
        assert_eq!(q_ws.branches[0].skip_dirs[0], "/srv/skip dir ");
    }

    #[test]
    fn invalid_filters_mark_unsatisfiable_and_quotes_stay_literal() {
        for bad in [
            "regex:[unclosed",
            "size:notanumber",
            "dm:invaliddate",
            "size:>10mb size:<1mb",
        ] {
            assert!(ParsedQuery::parse(bad).branches[0].unsatisfiable, "{bad}");
        }

        let q = ParsedQuery::parse("\"OR\" \"file:\"");
        assert_eq!(q.branches.len(), 1);
        assert_eq!(q.branches[0].name_must.len(), 2);
        assert_eq!(q.branches[0].kind, KindFilter::Any);

        let qm = ParsedQuery::parse("in:\"/var/my dir\" content:\"hello world\" ext:rs");
        assert_eq!(qm.branches[0].in_dir.as_deref(), Some("/var/my dir"));
        assert_eq!(qm.content_pattern.as_deref(), Some("hello world"));
        assert!(qm.branches[0].exts_include.contains(&"rs".to_string()));
    }

    #[test]
    fn negated_quotes_stay_literal() {
        let q = ParsedQuery::parse("!\"*.rs\" !\"file:x\" \"!keep\" !\"a/b\"");
        let b = &q.branches[0];
        assert!(b.exts_exclude.is_empty());
        assert_eq!(b.kind, KindFilter::Any);
        assert_eq!(b.name_must_not.len(), 2);
        assert!(b.name_must_not[0].matches(b"odd*.rs"));
        assert!(!b.name_must_not[0].matches(b"main.rs"));
        assert!(b.name_must_not[1].matches(b"file:x"));
        assert!(b.name_must[0].matches(b"!keep"));
        assert_eq!(b.path_must_not.len(), 1);
        let q = ParsedQuery::parse("!in:\"/a b\"");
        assert_eq!(q.branches[0].in_dir_not, ["/a b"]);
    }

    #[test]
    fn inline_diacritics_covers_its_whole_branch_only() {
        for q in ["diacritics:café relatório", "relatório !diacritics:café"] {
            let q = ParsedQuery::parse(&format!("{q} | relatório"));
            let (b, other) = (&q.branches[0], &q.branches[1]);
            assert!(b.match_diacritics && !other.match_diacritics);
            let rel = b.name_must.last().unwrap();
            assert!(rel.matches_mode("relatório.pdf".as_bytes(), true));
            assert!(!rel.matches_mode(b"relatorio.pdf", true));
            assert!(other.name_must[0].matches_mode(b"relatorio.pdf", false));
        }
    }

    #[test]
    fn anchored_and_whole_word_terms_with_a_slash_look_at_the_path() {
        let term = |q: &str| ParsedQuery::parse(q).branches.remove(0);
        let b = term("endwith:sub/inner.rs");
        assert!(b.path_must[0].matches(b"/r/sub/inner.rs"));
        assert!(!b.path_must[0].matches(b"/r/other/inner.rs"));
        assert!(b.name_must[0].matches(b"inner.rs"));
        let b = term("!endwith:sub/inner.rs");
        assert_eq!((b.path_must_not.len(), b.name_must_not.len()), (1, 0));
        assert!(term("startwith:/home/al").path_must[0].matches(b"/home/alice/x"));
        let b = term("startwith:sub/inn");
        assert!(b.path_must[0].matches(b"/r/sub/inner.rs"));
        assert!(!b.path_must[0].matches(b"/r/mysub/inner.rs"));
        assert!(term("startwith:~$").name_must[0].matches(b"~$report.docx"));
        assert!(term("ww:sub/inner").path_must[0].matches(b"/r/sub/inner.rs"));
    }

    #[test]
    fn regex_literals_keep_s_and_k_inside_core_only() {
        assert_eq!(extract_regex_required_literals("^task_", false), ["task_"]);
        assert!(extract_regex_required_literals_min("^task_", false, 3).is_empty());
        assert_eq!(
            extract_regex_required_literals_min("^task_", true, 3),
            ["task_"]
        );
        assert!(has_unicode_sk("ta\u{17F}k".as_bytes()) && has_unicode_sk("\u{212A}".as_bytes()));
        assert!(!has_unicode_sk("Šaşk – ok".as_bytes()));
        for raw in [
            "pathregex:/(a|b)/x",
            "pathre:/(a|b)/x",
            "nodiacritics:regex:caf(e|é)",
            "case:!regex:(a|b)",
        ] {
            let q = ParsedQuery::parse(raw);
            assert!(q.error.is_none(), "{raw}: {:?}", q.error);
            assert_eq!(q.branches.len(), 1, "{raw} split on inline pipe");
        }
    }

    #[test]
    fn indir_glob_wraps_under_global_regex_mode() {
        let mut b = QueryBranch::default();
        let mut budget = RegexBudget::default();
        let mut first_err = None;
        let tok = Token {
            text: "indir:foo*".into(),
            quoted: false,
            negated_quote: false,
        };
        apply_token(
            &mut b,
            &tok,
            QueryModes {
                regex_mode: true,
                ..Default::default()
            },
            0,
            &mut budget,
            false,
            &mut first_err,
        );
        assert!(first_err.is_none(), "{first_err:?}");
        assert_eq!(b.path_must.len(), 1);
        let pm = &b.path_must[0];
        assert!(pm.matches(b"/work/foobar/main.rs"));
        assert!(!pm.matches(b"/work/bar/main.rs"));
    }

    #[test]
    fn whole_word_and_glob_match() {
        let q = ParsedQuery::parse("ww:test");
        let m = &q.branches[0].name_must[0];
        assert!(m.matches(b"my-test-file.rs"));
        assert!(m.matches(b"test.rs"));
        assert!(!m.matches(b"testing.rs"));
        assert!(!m.matches(b"contest.rs"));
        assert!(glob_match(b"test_*_v?.rs", b"Test_alpha_v2.RS", false));
    }

    #[test]
    fn date_minutes_before_negation_and_range_intersection() {
        let q = ParsedQuery::parse("size:>1mb size:<10mb dm:past7d dm:before15m");
        let b = &q.branches[0];
        let sr = b.size_range.expect("intersected size range");
        assert!(sr.min.unwrap() > 1024 * 1024);
        assert!(sr.max.unwrap() < 10 * 1024 * 1024);
        let q2 = ParsedQuery::parse("size:>10mb..50mb");
        let sr2 = q2.branches[0].size_range.expect("range with leading >");
        assert_eq!(sr2.min, Some(10 * 1024 * 1024 + 1));
        assert_eq!(sr2.max, Some(50 * 1024 * 1024));
        let mr = b.mtime_range.expect("intersected mtime range");
        assert!(mr.min.unwrap() < mr.max.unwrap());

        let q_neg = ParsedQuery::parse("!dm:past2d");
        let neg_mr = q_neg.branches[0].mtime_range.expect("negated dm range");
        assert!(neg_mr.min.is_none());
        assert!(neg_mr.max.is_some());

        let q_neg_size = ParsedQuery::parse("!size:>1mb !size:10kb..20kb !dm:2026");
        let bns = &q_neg_size.branches[0];
        assert_eq!(
            bns.size_range.expect("negated open size").max,
            Some(1024 * 1024)
        );
        assert_eq!(bns.negated_ranges.len(), 2);

        assert!(ParsedQuery::parse("size:<0").branches[0].unsatisfiable);
        assert!(ParsedQuery::parse("dm:2026-02-31").branches[0].unsatisfiable);
        assert!(!ParsedQuery::parse("dm:2024-02-29").branches[0].unsatisfiable);

        let q_case_ext = ParsedQuery::parse("case:*.TXT");
        assert!(q_case_ext.branches[0].exts_include.is_empty());
        assert!(matches!(
            q_case_ext.branches[0].name_must[0],
            NameMatcher::Suffix {
                case_sensitive: true,
                ..
            }
        ));
    }

    #[test]
    fn parser_bugfixes_brace_globs_dates_and_cee_accents() {
        // 1. `<main.rs( | lib.rs>`: `(` inside `<...>` must NOT suppress `|` branch splitting.
        let q_paren = ParsedQuery::parse("<main.rs( | lib.rs>");
        assert!(q_paren.error.is_none());
        assert_eq!(q_paren.branches.len(), 2);
        assert!(q_paren.branches[0].name_must[0].matches(b"main.rs("));
        assert!(q_paren.branches[1].name_must[0].matches(b"lib.rs"));

        // 2. `!<case: Foo>` lifts `case:` onto `Foo` rather than emitting `!case: | !Foo`.
        let q_lift = ParsedQuery::parse("!<case: Foo>");
        assert!(q_lift.error.is_none());
        assert_eq!(q_lift.branches.len(), 1);
        assert!(q_lift.branches[0].name_must.is_empty());
        assert_eq!(q_lift.branches[0].name_must_not.len(), 1);
        assert!(q_lift.branches[0].name_must_not[0].matches(b"Foo.rs"));
        assert!(!q_lift.branches[0].name_must_not[0].matches(b"foo.rs"));

        // 3. `! foo` space-after-`!` negates the next token (including quotes and `<...>`).
        let q_bang = ParsedQuery::parse("! foo ! \"bar baz\" ! <qux | quux>");
        assert!(q_bang.error.is_none());
        assert_eq!(q_bang.branches.len(), 1);
        assert_eq!(q_bang.branches[0].name_must_not.len(), 4);
        assert!(q_bang.branches[0].name_must_not[0].matches(b"my_foo.rs"));
        assert!(q_bang.branches[0].name_must_not[1].matches(b"bar baz"));

        // 4. `!folder:ext:rs` leaves `kind == Any` and never excludes `.rs` files!
        let q_fext = ParsedQuery::parse("!folder:ext:rs");
        assert!(q_fext.error.is_none());
        assert_eq!(q_fext.branches[0].kind, KindFilter::Any);
        assert!(q_fext.branches[0].exts_include.is_empty());
        assert!(q_fext.branches[0].exts_exclude.is_empty());
        assert!(!q_fext.branches[0].unsatisfiable);

        // 5. `ext:tar.gz` intersects cleanly with `archive:` (`gz`).
        let q_tgz = ParsedQuery::parse("archive: ext:tar.gz");
        assert!(q_tgz.error.is_none());
        assert_eq!(q_tgz.branches[0].exts_include, ["tar.gz"]);

        // 6. Pre-expanded brace globs (`*{zq,qz}*`) compile per-choice `Substring` matchers once.
        let q_brace = ParsedQuery::parse("*{zq,qz}*");
        match &q_brace.branches[0].name_must[0] {
            NameMatcher::Wildcard {
                choices: Some(cs), ..
            } => {
                assert_eq!(cs.len(), 2);
                assert!(matches!(cs[0], GlobMatcher::Substring { .. }));
                assert!(matches!(cs[1], GlobMatcher::Substring { .. }));
            }
            other => panic!("expected compiled Wildcard choices, got {other:?}"),
        }
        assert!(q_brace.branches[0].name_must[0].matches(b"alpha_zq_1.rs"));
        assert!(q_brace.branches[0].name_must[0].matches(b"beta_QZ_2.rs"));
        assert!(!q_brace.branches[0].name_must[0].matches(b"gamma.rs"));

        // 7. Iterative globstar handles deeply repeated `**/` without stack overflow.
        let deep_pat = format!("{}leaf.rs", "**/".repeat(256));
        let deep_path = format!("/{}leaf.rs", "d/".repeat(256));
        assert!(glob_match(deep_pat.as_bytes(), deep_path.as_bytes(), false));
        assert!(!glob_match(deep_pat.as_bytes(), b"/d/other.rs", false));

        // 8. Relative `dm:>7d`, `dm:<1h`, and `dm:yesterday..today`.
        let now = 1_760_000_000i64;
        let gt_7d = parse_date_range(">7d", now).expect("dm:>7d");
        assert!(gt_7d.matches(now - 8 * 86_400));
        assert!(!gt_7d.matches(now - 6 * 86_400));

        let lt_1h = parse_date_range("<1h", now).expect("dm:<1h");
        assert!(lt_1h.matches(now - 1_800));
        assert!(!lt_1h.matches(now - 7_200));

        let yest_today = parse_date_range("yesterday..today", now).expect("dm:yesterday..today");
        assert!(yest_today.matches(now - 86_400));
        assert!(yest_today.matches(now));
        assert!(!yest_today.matches(now - 3 * 86_400));

        // 9. Central/Eastern-European accent folding (`ą ę ě ř ů ğ ş ă ő ű đ`).
        let cee = "ąęěřůğşăőűđ ĄĘĚŘŮĞŞĂŐŰĐ";
        assert_eq!(
            std::str::from_utf8(&fold_diacritics_ascii(cee.as_bytes())).unwrap(),
            "aeerugsaoud AEERUGSAOUD"
        );
        let q_cee = ParsedQuery::parse("ğşřůđ");
        assert!(q_cee.branches[0].name_must[0].matches_mode("ğşřůđ.txt".as_bytes(), false));
        assert!(q_cee.branches[0].name_must[0].matches_mode(b"gsrud.txt", false));
    }
}
