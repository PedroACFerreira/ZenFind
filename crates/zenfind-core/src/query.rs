//! Full Everything-parity query parser with macros, structural filters, and ZenGrep content bridge.

use std::borrow::Cow;
use std::time::{SystemTime, UNIX_EPOCH};

use regex::bytes::{Regex, RegexBuilder};

use crate::simd::{
    CaseFoldNeedle, eq_ascii_casefold, extract_ranked_trigrams, starts_with_ascii_casefold,
};

const REGEX_SIZE_LIMIT: usize = 1 << 20; // 1 MiB NFA/DFA cap protects daemon from hostile patterns.
const MAX_REGEXES_PER_QUERY: usize = 32;
const MAX_REGEX_PATTERN_BYTES: usize = 8_192;
const MAX_QUERY_BRANCHES: usize = 64;
const MAX_EXPANDED_BYTES: usize = 65_536;

#[derive(Default)]
struct RegexBudget {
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

/// Normalize a directory scope path (`in:` / `parent:`): collapse `//`, resolve lexical `.`/`..`,
/// and trim trailing `/`. Preserves valid leading/trailing spaces in directory names!
pub(crate) fn normalize_scope_path(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    // `~` first: `~/../x` must climb out of the home folder, and `!in:~/x` compares absolute paths.
    let expanded = crate::index::expand_tilde(raw);
    let s = expanded.as_str();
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
            format!("/{}", parts.join("/"))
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

#[derive(Clone, Copy, Debug)]
pub struct RangeFilter<T> {
    pub min: Option<T>,
    pub max: Option<T>,
}

impl<T: PartialOrd + Ord + Copy> RangeFilter<T> {
    #[inline(always)]
    pub fn matches(&self, val: T) -> bool {
        if let Some(lo) = self.min
            && val < lo
        {
            return false;
        }
        if let Some(hi) = self.max
            && val > hi
        {
            return false;
        }
        true
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        matches!((self.min, self.max), (Some(lo), Some(hi)) if lo > hi)
    }

    #[inline]
    pub fn intersect(self, other: Self) -> Self {
        let min = match (self.min, other.min) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        let max = match (self.max, other.max) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        Self { min, max }
    }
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
                ..
            } => {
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
            Self::Regex { re, .. } => re.find(name.as_bytes()).map(|m| (m.start(), m.end())),
            _ => None,
        }
    }

    pub fn trigrams(&self) -> Vec<u32> {
        match self {
            Self::Substring { raw, .. } | Self::Prefix { raw, .. } | Self::Suffix { raw, .. } => {
                extract_ranked_trigrams(raw.as_bytes())
            }
            Self::Wildcard { literal_runs, .. }
            | Self::Regex {
                required_literals: literal_runs,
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

/// Negated closed range filter (e.g., `!dm:2026`, `!size:1mb..10mb`, `!depth:2..4`).
#[derive(Clone, Copy, Debug)]
pub enum NegatedRange {
    Size(RangeFilter<u64>),
    Mtime(RangeFilter<i64>),
    Len(RangeFilter<usize>),
    Depth(RangeFilter<u8>),
    ChildCount(RangeFilter<u32>),
    ChildFileCount(RangeFilter<u32>),
    ChildFolderCount(RangeFilter<u32>),
}

/// One OR-branch (inside a branch, all terms are ANDed).
#[derive(Clone, Debug, Default)]
pub struct QueryBranch {
    pub name_must: Vec<NameMatcher>,
    pub name_must_not: Vec<NameMatcher>,
    pub path_must: Vec<NameMatcher>,
    pub path_must_not: Vec<NameMatcher>,
    pub in_dir: Option<String>,
    pub in_dir_not: Vec<String>,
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
    pub content_pattern: Option<String>,
    pub modes: QueryModes,
    pub dupe_mode: DupeMode,
    /// Populated when query syntax, regex compilation, or expansion budget fails.
    pub error: Option<String>,
}

#[derive(Clone, Debug)]
struct Token {
    text: String,
    quoted: bool,
}

impl ParsedQuery {
    pub fn parse(raw: &str) -> Self {
        Self::parse_with_modes(raw, QueryModes::default())
    }

    #[inline]
    pub fn has_dupe_filter(&self) -> bool {
        self.dupe_mode != DupeMode::None
    }

    /// Restrict every branch to files only (used before applying candidate limits in content search).
    pub fn force_files_only(&mut self) {
        for b in &mut self.branches {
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
                    b.in_dir_not.extend(norm_skips.iter().cloned());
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

    pub fn parse_with_modes(raw: &str, mut modes: QueryModes) -> Self {
        // in whole-query `regex_mode` (`zf -r '^(alpha|beta)…'`), treat the pattern as a
        // single raw regular expression rather than splitting at spaces, `<…>`, `"…"`, or `|`!
        if modes.regex_mode {
            if raw.is_empty() {
                return Self {
                    raw: String::new(),
                    branches: vec![QueryBranch {
                        match_diacritics: modes.match_diacritics,
                        ..Default::default()
                    }],
                    content_pattern: None,
                    modes,
                    dupe_mode: DupeMode::None,
                    error: None,
                };
            }
            let eff = fold_term(raw, modes);
            let pat = eff.as_ref();
            let mut regex_budget = RegexBudget::default();
            let mut b = QueryBranch {
                match_diacritics: modes.match_diacritics,
                ..Default::default()
            };
            let mut error = None;
            match regex_budget.compile(pat, modes.match_case) {
                Ok(re) => {
                    let required_literals = extract_regex_required_literals(pat, modes.match_case);
                    push_matcher(
                        &mut b,
                        NameMatcher::Regex {
                            raw: pat.to_string(),
                            re,
                            required_literals,
                        },
                        modes.match_path,
                        false,
                    );
                }
                Err(e) => {
                    b.unsatisfiable = true;
                    error = Some(e);
                }
            }
            return Self {
                raw: raw.to_string(),
                branches: vec![b],
                content_pattern: None,
                modes,
                dupe_mode: DupeMode::None,
                error,
            };
        }

        let expanded = match expand_groups(raw) {
            Ok(exp) => exp,
            Err(msg) => {
                return Self {
                    raw: raw.to_string(),
                    branches: vec![QueryBranch {
                        unsatisfiable: true,
                        ..Default::default()
                    }],
                    content_pattern: None,
                    modes,
                    dupe_mode: DupeMode::None,
                    error: Some(msg.to_string()),
                };
            }
        };
        let tokens = tokenize(&expanded);
        let mut content_pattern: Option<String> = None;
        let mut dupe_mode = DupeMode::None;

        let mut branch_tokens: Vec<Vec<Token>> = vec![Vec::new()];
        for tok in tokens {
            if !tok.quoted && (tok.text == "|" || tok.text == "OR") {
                if !branch_tokens.last().unwrap().is_empty() {
                    branch_tokens.push(Vec::new());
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
                    "dupe:" | "dup:" => dupe_mode = DupeMode::Name,
                    "sizedupe:" => dupe_mode = DupeMode::Size,
                    "dmdupe:" => dupe_mode = DupeMode::Modified,
                    _ => consumed = false,
                }
                if consumed {
                    continue;
                }
                if let Some(rest) = strip_prefix_ci(&tok.text, "content:")
                    .or_else(|| strip_prefix_ci(&tok.text, "zrg:"))
                {
                    if !rest.is_empty() {
                        content_pattern = Some(rest.to_string());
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
            return Self {
                raw: raw.to_string(),
                branches: vec![QueryBranch {
                    unsatisfiable: true,
                    ..Default::default()
                }],
                content_pattern,
                modes,
                dupe_mode,
                error: Some("Query exceeds maximum OR branch limit (64)".into()),
            };
        }

        let now_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        let mut regex_budget = RegexBudget::default();
        let mut first_error: Option<String> = None;
        let mut branches = Vec::with_capacity(branch_tokens.len());
        for toks in branch_tokens {
            let branch_has_dir_filter = toks.iter().any(|t| {
                !t.quoted && {
                    let tl = t.text.to_ascii_lowercase();
                    matches!(
                        tl.as_str(),
                        "folder:"
                            | "dir:"
                            | "dirs:"
                            | "type:dir"
                            | "type:folder"
                            | "!file:"
                            | "!files:"
                            | "!type:file"
                    ) || tl.starts_with("folder:")
                        || tl.starts_with("child:")
                        || tl.starts_with("childcount:")
                        || tl.starts_with("childfilecount:")
                        || tl.starts_with("childfoldercount:")
                        || tl.strip_prefix("attrib:").is_some_and(|a| a.contains('d'))
                }
            });
            let mut b = QueryBranch {
                match_diacritics: modes.match_diacritics,
                ..Default::default()
            };
            for tok in toks {
                apply_token(
                    &mut b,
                    &tok.text,
                    tok.quoted,
                    modes,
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

        Self {
            raw: raw.to_string(),
            branches,
            content_pattern,
            modes,
            dupe_mode,
            error: first_error,
        }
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

/// Split `q` on top-level `|` and standalone `OR` outside quotes and balanced `<...>` groups,
/// using the exact same `<` opener rules as `expand_groups` and `tokenize`.
fn split_top_level_or_clauses(q: &str) -> Vec<&str> {
    let bytes = q.as_bytes();
    let len = bytes.len();
    let is_group_open_at = |pos: usize| -> bool {
        let prev_ok = pos == 0
            || bytes[pos - 1].is_ascii_whitespace()
            || bytes[pos - 1] == b'|'
            || bytes[pos - 1] == b'<';
        let neg_ok = pos > 0
            && bytes[pos - 1] == b'!'
            && (pos == 1
                || bytes[pos - 2].is_ascii_whitespace()
                || bytes[pos - 2] == b'|'
                || bytes[pos - 2] == b'<');
        prev_ok || neg_ok
    };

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
            if b == b'<' && is_group_open_at(i) {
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
                if i + 2 <= len
                    && &bytes[i..i + 2] == b"OR"
                    && (i == 0 || bytes[i - 1].is_ascii_whitespace())
                    && (i + 2 == len || bytes[i + 2].is_ascii_whitespace())
                {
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
    let clauses = split_top_level_or_clauses(uq);
    if clauses.len() <= 1 {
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
pub fn extract_regex_required_literals(pattern: &str, match_case: bool) -> Vec<String> {
    use regex_syntax::hir::{Hir, HirKind};
    let Ok(hir) = regex_syntax::ParserBuilder::new()
        .case_insensitive(!match_case)
        .build()
        .parse(pattern)
    else {
        return Vec::new();
    };
    fn collect_hir(hir: &Hir, out: &mut Vec<String>) {
        match hir.kind() {
            HirKind::Literal(lit) => {
                if lit.0.len() >= 3
                    && lit.0.is_ascii()
                    && let Ok(s) = std::str::from_utf8(&lit.0)
                {
                    out.push(s.to_string());
                }
            }
            HirKind::Concat(subs) => {
                let mut cur = Vec::new();
                let flush = |cur: &mut Vec<u8>, out: &mut Vec<String>| {
                    if cur.len() >= 3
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
                                ),
                                regex_syntax::hir::Class::Bytes(bc) => fold_single_ascii_class(
                                    bc.ranges()
                                        .iter()
                                        .map(|r| (r.start() as u32, r.end() as u32)),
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
                            collect_hir(sub, out);
                        }
                    }
                }
                flush(&mut cur, out);
            }
            HirKind::Capture(cap) => collect_hir(&cap.sub, out),
            HirKind::Repetition(rep) if rep.min >= 1 => collect_hir(&rep.sub, out),
            _ => {}
        }
    }
    let mut out = Vec::new();
    collect_hir(&hir, &mut out);
    out
}

fn fold_single_ascii_class(ranges: impl Iterator<Item = (u32, u32)>) -> Option<u8> {
    let mut ascii_ch: Option<u8> = None;
    for (start, end) in ranges {
        if start != end || start > 0x7F {
            return None;
        }
        let lo = (start as u8).to_ascii_lowercase();
        if let Some(prev) = ascii_ch
            && prev != lo
        {
            return None;
        }
        ascii_ch = Some(lo);
    }
    ascii_ch
}

fn build_glob_matcher(tok: &str, match_case: bool) -> NameMatcher {
    let trimmed_lead = tok.trim_start_matches('*');
    let trimmed_both = trimmed_lead.trim_end_matches('*');
    if !trimmed_both.is_empty()
        && !trimmed_both.contains('*')
        && !trimmed_both.contains('?')
        && !trimmed_both.contains('[')
        && !trimmed_both.contains('\\')
    {
        let lead_star = tok.starts_with('*');
        let trail_star = tok.ends_with('*');
        if lead_star && trail_star {
            return NameMatcher::Substring {
                raw: trimmed_both.to_string(),
                needle: CaseFoldNeedle::new(trimmed_both),
                case_sensitive: match_case,
                whole_word: false,
            };
        }
        if trail_star && !lead_star {
            return NameMatcher::Prefix {
                raw: trimmed_both.to_string(),
                lower: trimmed_both
                    .bytes()
                    .map(|c| c.to_ascii_lowercase())
                    .collect(),
                case_sensitive: match_case,
            };
        }
        if lead_star && !trail_star {
            return NameMatcher::Suffix {
                raw: trimmed_both.to_string(),
                lower: trimmed_both
                    .bytes()
                    .map(|c| c.to_ascii_lowercase())
                    .collect(),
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
    NameMatcher::Wildcard {
        raw: tok.to_string(),
        lower_pattern,
        case_sensitive: match_case,
        literal_runs,
        best_needle,
    }
}

fn split_glob_literals(mut pat: &str) -> Vec<String> {
    while let Some(rest) = pat.strip_prefix("**/") {
        pat = rest;
    }
    let mut runs = Vec::new();
    let mut cur = String::new();
    // Members seen in the open bracket expression: a `]` right at its start is one, not the end.
    let mut in_bracket: Option<usize> = None;
    let mut chars = pat.chars().peekable();
    while let Some(c) = chars.next() {
        if let Some(members) = in_bracket {
            in_bracket = (c != ']' || members == 0).then_some(members + 1);
            if c == '\\' {
                let _ = chars.next();
            }
            continue;
        }
        match c {
            '*' | '?' => {
                if cur.len() >= 3 {
                    runs.push(std::mem::take(&mut cur));
                } else {
                    cur.clear();
                }
            }
            '[' => {
                if cur.len() >= 3 {
                    runs.push(std::mem::take(&mut cur));
                } else {
                    cur.clear();
                }
                in_bracket = Some(0);
                chars.next_if(|&c| c == '!' || c == '^');
            }
            '\\' => {
                if let Some(esc) = chars.next() {
                    cur.push(esc);
                }
            }
            ch => cur.push(ch),
        }
    }
    if cur.len() >= 3 {
        runs.push(cur);
    }
    runs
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

fn build_term_matcher(
    tok: &str,
    modes: QueryModes,
    quoted: bool,
    regex_budget: &mut RegexBudget,
) -> Result<NameMatcher, String> {
    let eff = fold_term(tok, modes);
    let tok = eff.as_ref();
    if modes.regex_mode && !quoted {
        let re = regex_budget.compile(tok, modes.match_case)?;
        let required_literals = extract_regex_required_literals(tok, modes.match_case);
        return Ok(NameMatcher::Regex {
            raw: tok.to_string(),
            re,
            required_literals,
        });
    }
    if !quoted && (tok.contains('*') || tok.contains('?')) {
        if (modes.match_path || tok.contains('/')) && !tok.starts_with('/') && !tok.starts_with('*')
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

#[allow(clippy::too_many_arguments)]
fn apply_token(
    b: &mut QueryBranch,
    raw_tok: &str,
    quoted: bool,
    mut modes: QueryModes,
    now_sec: i64,
    regex_budget: &mut RegexBudget,
    branch_has_dir_filter: bool,
    first_error: &mut Option<String>,
) {
    if raw_tok.is_empty() {
        return;
    }
    let record_err = |first_error: &mut Option<String>, msg: String| {
        if first_error.is_none() {
            *first_error = Some(msg);
        }
    };

    // Quoted tokens always match literally (preserving `"OR"`, `"file:"`, `"*.rs"`, `zfd -F`).
    if quoted {
        if let Ok(matcher) = build_term_matcher(raw_tok, modes, true, regex_budget) {
            push_matcher(b, matcher, modes.match_path || raw_tok.contains('/'), false);
        }
        return;
    }

    let (negated, mut tok) = if let Some(rest) = raw_tok.strip_prefix('!') {
        if rest.is_empty() {
            return;
        }
        (true, rest)
    } else {
        (false, raw_tok)
    };

    // Iteratively peel inline Everything modifiers (`case:`, `nocase:`, `diacritics:`, `file:`, `folder:`)
    // so arbitrarily stacked prefixes can never overflow the stack.
    loop {
        if let Some(rest) = strip_prefix_ci(tok, "case:")
            && !rest.is_empty()
        {
            modes.match_case = true;
            tok = rest;
        } else if let Some(rest) = strip_prefix_ci(tok, "nocase:")
            && !rest.is_empty()
        {
            modes.match_case = false;
            tok = rest;
        } else if let Some(rest) = strip_prefix_ci(tok, "diacritics:")
            && !rest.is_empty()
        {
            modes.match_diacritics = true;
            b.match_diacritics = true;
            tok = rest;
        } else if let Some(rest) = strip_prefix_ci(tok, "file:")
            && !rest.is_empty()
        {
            b.kind = KindFilter::FilesOnly;
            tok = rest;
        } else if let Some(rest) = strip_prefix_ci(tok, "folder:")
            && !rest.is_empty()
        {
            b.kind = KindFilter::DirsOnly;
            tok = rest;
        } else {
            break;
        }
    }

    match tok.to_ascii_lowercase().as_str() {
        "file:" | "files:" | "type:file" => {
            if negated && b.regular_filter == Some(true) {
                b.unsatisfiable = true;
            }
            b.kind = if negated {
                KindFilter::DirsOnly
            } else {
                KindFilter::FilesOnly
            };
            return;
        }
        "folder:" | "dir:" | "dirs:" | "type:dir" | "type:folder" => {
            if !negated && b.regular_filter == Some(true) {
                b.unsatisfiable = true;
            }
            b.kind = if negated {
                KindFilter::FilesOnly
            } else {
                KindFilter::DirsOnly
            };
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
            if !negated && b.regular_filter == Some(true) {
                b.unsatisfiable = true;
            }
            b.symlink_filter = Some(!negated);
            return;
        }
        "empty:" => {
            b.empty_filter = Some(!negated);
            return;
        }
        "hidden:" => {
            b.hidden_filter = Some(!negated);
            return;
        }
        "nohidden:" => {
            b.hidden_filter = Some(false);
            return;
        }
        "root:" => {
            b.root_filter = Some(!negated);
            return;
        }
        _ => {}
    }
    if let Some(rest) = strip_prefix_ci(tok, "attrib:") {
        let mut matched_any = false;
        for c in rest.bytes() {
            match c.to_ascii_lowercase() {
                b'h' => {
                    b.hidden_filter = Some(!negated);
                    matched_any = true;
                }
                b'd' => {
                    b.kind = if negated {
                        KindFilter::FilesOnly
                    } else {
                        KindFilter::DirsOnly
                    };
                    matched_any = true;
                }
                b'l' => {
                    b.symlink_filter = Some(!negated);
                    matched_any = true;
                }
                _ => {}
            }
        }
        if !matched_any {
            b.unsatisfiable = true;
            record_err(
                first_error,
                format!("Invalid attribute filter `{tok}` (expected h, d, or l)"),
            );
        }
        return;
    }

    fn constrain_exts_include(b: &mut QueryBranch, cond_exts: Vec<String>) {
        if !b.exts_constrained {
            b.exts_include = cond_exts;
            b.exts_constrained = true;
        } else {
            b.exts_include.retain(|e| cond_exts.contains(e));
        }
        if b.exts_include.is_empty() {
            b.unsatisfiable = true;
        }
    }

    // Category macros
    if let Some(exts) = expand_macro(tok) {
        if negated {
            for &e in exts {
                if !b.exts_exclude.iter().any(|x| x == e) {
                    b.exts_exclude.push(e.to_string());
                }
            }
        } else {
            constrain_exts_include(b, exts.iter().map(|e| (*e).to_string()).collect());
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
                record_err(first_error, format!("Empty extension filter `{tok}`"));
            }
        } else if negated {
            for e in cond {
                if !b.exts_exclude.contains(&e) {
                    b.exts_exclude.push(e);
                }
            }
        } else {
            constrain_exts_include(b, cond);
        }
        return;
    }

    if let Some(rest) = strip_prefix_ci(tok, "in:") {
        let norm = normalize_scope_path(rest);
        if !norm.is_empty() {
            if negated {
                if norm == "/" {
                    b.unsatisfiable = true;
                } else {
                    b.in_dir_not.push(norm);
                }
            } else {
                intersect_in_dir(&mut b.in_dir, norm, &mut b.unsatisfiable);
            }
        }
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

    if let Some(rest) = strip_prefix_ci(tok, "path:") {
        if !rest.is_empty() {
            match build_term_matcher(rest, modes, false, regex_budget) {
                Ok(m) => push_matcher(b, m, true, negated),
                Err(e) => {
                    b.unsatisfiable = true;
                    record_err(first_error, e);
                }
            }
        }
        return;
    }

    for (is_prefix, p1, p2) in [
        (true, "startwith:", "startswith:"),
        (false, "endwith:", "endswith:"),
    ] {
        if let Some(rest) = strip_prefix_ci(tok, p1).or_else(|| strip_prefix_ci(tok, p2)) {
            if !rest.is_empty() {
                let rest = fold_term(rest, modes);
                let (raw, lower, case_sensitive) = (
                    rest.to_string(),
                    rest.bytes().map(|c| c.to_ascii_lowercase()).collect(),
                    modes.match_case,
                );
                let m = if is_prefix {
                    NameMatcher::Prefix {
                        raw,
                        lower,
                        case_sensitive,
                    }
                } else {
                    NameMatcher::Suffix {
                        raw,
                        lower,
                        case_sensitive,
                    }
                };
                push_matcher(b, m, false, negated);
            }
            return;
        }
    }

    if let Some(rest) = strip_prefix_ci(tok, "ww:").or_else(|| strip_prefix_ci(tok, "wholeword:")) {
        if !rest.is_empty() {
            let mut ww_modes = modes;
            ww_modes.whole_word = true;
            match build_term_matcher(rest, ww_modes, false, regex_budget) {
                Ok(m) => push_matcher(b, m, false, negated),
                Err(e) => {
                    b.unsatisfiable = true;
                    record_err(first_error, e);
                }
            }
        }
        return;
    }

    if let Some(rest) = strip_prefix_ci(tok, "size:") {
        match parse_size_range(rest) {
            Some(r) => apply_range_filter(
                &mut b.size_range,
                negated,
                r,
                |v| v.checked_sub(1),
                |v| v.checked_add(1),
                NegatedRange::Size,
                &mut b.negated_ranges,
                &mut b.unsatisfiable,
            ),
            None => {
                b.unsatisfiable = true;
                record_err(first_error, format!("Invalid size filter `{tok}`"));
            }
        }
        return;
    }

    if let Some(rest) = strip_prefix_ci(tok, "dm:").or_else(|| strip_prefix_ci(tok, "modified:")) {
        match parse_date_range(rest, now_sec) {
            Some(r) => apply_range_filter(
                &mut b.mtime_range,
                negated,
                r,
                |v| v.checked_sub(1),
                |v| v.checked_add(1),
                NegatedRange::Mtime,
                &mut b.negated_ranges,
                &mut b.unsatisfiable,
            ),
            None => {
                b.unsatisfiable = true;
                record_err(first_error, format!("Invalid date filter `{tok}`"));
            }
        }
        return;
    }

    if let Some(rest) = strip_prefix_ci(tok, "len:") {
        if !apply_cast_u64_range(
            rest,
            &mut b.len_range,
            negated,
            |v| v.min(usize::MAX as u64) as usize,
            |v| v.checked_sub(1),
            |v| v.checked_add(1),
            NegatedRange::Len,
            &mut b.negated_ranges,
            &mut b.unsatisfiable,
        ) {
            record_err(first_error, format!("Invalid length filter `{tok}`"));
        }
        return;
    }

    if let Some(rest) = strip_prefix_ci(tok, "depth:").or_else(|| strip_prefix_ci(tok, "parents:"))
    {
        if !apply_cast_u64_range(
            rest,
            &mut b.depth_range,
            negated,
            |v| v.min(255) as u8,
            |v| v.checked_sub(1),
            |v| v.checked_add(1),
            NegatedRange::Depth,
            &mut b.negated_ranges,
            &mut b.unsatisfiable,
        ) {
            record_err(first_error, format!("Invalid depth filter `{tok}`"));
        }
        return;
    }

    if let Some(rest) = strip_prefix_ci(tok, "child:") {
        if !rest.is_empty() {
            b.kind = KindFilter::DirsOnly;
            match build_term_matcher(rest, modes, false, regex_budget) {
                Ok(m) => {
                    if negated {
                        b.child_must_not.push(m);
                    } else {
                        b.child_must.push(m);
                    }
                }
                Err(e) => {
                    b.unsatisfiable = true;
                    record_err(first_error, e);
                }
            }
        }
        return;
    }

    for (prefix, kind_wrap, slot_kind) in [
        ("childcount:", NegatedRange::ChildCount as fn(_) -> _, 0u8),
        ("childfilecount:", NegatedRange::ChildFileCount, 1),
        ("childfoldercount:", NegatedRange::ChildFolderCount, 2),
    ] {
        if let Some(rest) = strip_prefix_ci(tok, prefix) {
            b.kind = KindFilter::DirsOnly;
            let slot = match slot_kind {
                0 => &mut b.child_count_range,
                1 => &mut b.child_file_count_range,
                _ => &mut b.child_folder_count_range,
            };
            if !apply_cast_u64_range(
                rest,
                slot,
                negated,
                |v| v.min(u32::MAX as u64) as u32,
                |v| v.checked_sub(1),
                |v| v.checked_add(1),
                kind_wrap,
                &mut b.negated_ranges,
                &mut b.unsatisfiable,
            ) {
                record_err(first_error, format!("Invalid child count filter `{tok}`"));
            }
            return;
        }
    }

    if let Some(rest) = strip_prefix_ci(tok, "lit:") {
        if !rest.is_empty()
            && let Ok(m) = build_term_matcher(rest, modes, true, regex_budget)
        {
            push_matcher(b, m, modes.match_path || rest.contains('/'), negated);
        }
        return;
    }

    if let Some(rest) = strip_prefix_ci(tok, "glob:") {
        if !rest.is_empty() {
            let eff_rest = fold_term(rest, modes);
            let is_path = modes.match_path || eff_rest.contains('/');
            // Relative path globs (`src/*.rs`, `tests/*`) must match against absolute `/`-prefixed paths!
            let eff_glob: Cow<'_, str> =
                if is_path && !eff_rest.starts_with('/') && !eff_rest.starts_with('*') {
                    Cow::Owned(format!("*/{eff_rest}"))
                } else {
                    eff_rest
                };
            let g = eff_glob.as_ref();
            let m = if g.contains('*') || g.contains('?') || g.contains('[') || g.contains('\\') {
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
                }
            };
            push_matcher(b, m, is_path, negated);
        }
        return;
    }

    if let Some(rest) = strip_prefix_ci(tok, "regex:").or_else(|| strip_prefix_ci(tok, "re:")) {
        let eff = fold_term(rest, modes);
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
                    modes.match_path,
                    negated,
                );
            }
            Err(e) => {
                b.unsatisfiable = true;
                record_err(first_error, e);
            }
        }
        return;
    }

    // Fast path: `*.ext` becomes `ext:` ONLY when not in a directory-targeted branch,
    // case-insensitive, and not in regex mode (directory branches match `conf.d` via `Suffix`).
    if !modes.regex_mode
        && !modes.match_case
        && !branch_has_dir_filter
        && b.kind != KindFilter::DirsOnly
        && let Some(ext_part) = tok.strip_prefix("*.")
        && !ext_part.is_empty()
        && ext_part.len() <= 16
        && ext_part.bytes().all(|c| c.is_ascii_alphanumeric())
    {
        let ext = ext_part.to_ascii_lowercase();
        if negated {
            if !b.exts_exclude.contains(&ext) {
                b.exts_exclude.push(ext);
            }
        } else {
            constrain_exts_include(b, vec![ext]);
        }
        return;
    }

    let matcher = match build_term_matcher(tok, modes, false, regex_budget) {
        Ok(m) => m,
        Err(e) => {
            b.unsatisfiable = true;
            record_err(first_error, e);
            return;
        }
    };
    push_matcher(b, matcher, modes.match_path || tok.contains('/'), negated);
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

/// Split a single `<...>` group alternative into space-separated units while preserving
/// quoted substrings (`"a b"`) and nested `<...>` groups.
fn split_group_units(alt: &str) -> Vec<String> {
    let mut units = Vec::new();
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
                units.push(std::mem::take(&mut cur));
            }
            i += 1;
        } else {
            let ch = alt[i..].chars().next().unwrap();
            cur.push(ch);
            i += ch.len_utf8();
        }
    }
    if !cur.is_empty() {
        units.push(cur);
    }
    units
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
    let mut work: Vec<String> = vec![raw.to_string()];
    let mut done: Vec<String> = Vec::new();
    let mut total_bytes: usize = raw.len();

    while let Some(cur) = work.pop() {
        let bytes = cur.as_bytes();
        let mut in_quotes = false;
        let mut open_pos: Option<(usize, bool)> = None;
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'"' {
                in_quotes = !in_quotes;
            } else if !in_quotes && b == b'<' {
                let prev_ok = i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b'|';
                let neg_ok = i > 0
                    && bytes[i - 1] == b'!'
                    && (i - 1 == 0 || bytes[i - 2].is_ascii_whitespace() || bytes[i - 2] == b'|');
                if prev_ok {
                    open_pos = Some((i, false));
                    break;
                } else if neg_ok {
                    open_pos = Some((i, true));
                    break;
                }
            }
        }
        let Some((start, negated_group)) = open_pos else {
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
        let prefix = if negated_group {
            &cur[..start - 1]
        } else {
            &cur[..start]
        };
        let inner = &cur[start + 1..end];
        let suffix = &cur[end + 1..];
        let mut alts = Vec::new();
        let mut seg = String::new();
        let mut d = 0usize;
        let mut pdepth = 0usize;
        let mut q = false;
        let mut cur_word_start = 0usize;
        let mut cur_word_had_quote = false;
        let ib = inner.as_bytes();
        let mut idx = 0usize;
        while idx < ib.len() {
            let b = ib[idx];
            if b == b'"' {
                q = !q;
                cur_word_had_quote = true;
                seg.push('"');
                idx += 1;
            } else if !q && b == b'\\' && idx + 1 < ib.len() {
                seg.push('\\');
                let next_ch = inner[idx + 1..].chars().next().unwrap();
                seg.push(next_ch);
                idx += 1 + next_ch.len_utf8();
            } else if !q && b == b'(' {
                pdepth += 1;
                seg.push('(');
                idx += 1;
            } else if !q && b == b')' {
                pdepth = pdepth.saturating_sub(1);
                seg.push(')');
                idx += 1;
            } else if !q && b == b'<' {
                let after_colon = idx > 0 && ib[idx - 1] == b':';
                if !after_colon {
                    d += 1;
                }
                seg.push('<');
                idx += 1;
            } else if !q && b == b'>' {
                if !is_range_gt(ib, idx) {
                    d = d.saturating_sub(1);
                }
                seg.push('>');
                idx += 1;
            } else if !q && d == 0 && pdepth == 0 && b == b'|' {
                let cur_word = &seg[cur_word_start..];
                if !cur_word_had_quote && token_keeps_inline_pipe(cur_word) {
                    seg.push('|');
                } else {
                    alts.push(std::mem::take(&mut seg));
                    cur_word_start = 0;
                    cur_word_had_quote = false;
                }
                idx += 1;
            } else if !q
                && d == 0
                && pdepth == 0
                && idx + 2 <= ib.len()
                && &ib[idx..idx + 2] == b"OR"
                && (idx == 0 || ib[idx - 1].is_ascii_whitespace())
                && (idx + 2 == ib.len() || ib[idx + 2].is_ascii_whitespace())
            {
                alts.push(std::mem::take(&mut seg));
                cur_word_start = 0;
                cur_word_had_quote = false;
                idx += 2;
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
            let expanded = format!("{prefix}{alt}{suffix}");
            total_bytes = total_bytes.saturating_add(expanded.len());
            if total_bytes > MAX_EXPANDED_BYTES {
                return Err("Query exceeds maximum expanded byte budget (64 KiB)");
            }
            work.push(expanded);
        }
    }

    Ok(done.join(" | "))
}

const LATIN_FOLD_TABLE: [[u8; 64]; 3] = {
    const GROUPS: &[(&str, u8)] = &[
        ("áàâãäåā", b'a'),
        ("ÁÀÂÃÄÅĀ", b'A'),
        ("çćč", b'c'),
        ("ÇĆČ", b'C'),
        ("éèêëē", b'e'),
        ("ÉÈÊËĒ", b'E'),
        ("íìîïī", b'i'),
        ("ÍÌÎÏĪ", b'I'),
        ("ñń", b'n'),
        ("ÑŃ", b'N'),
        ("óòôõöøō", b'o'),
        ("ÓÒÔÕÖØŌ", b'O'),
        ("úùûüū", b'u'),
        ("ÚÙÛÜŪ", b'U'),
        ("ýÿ", b'y'),
        ("ÝŸ", b'Y'),
        ("žźż", b'z'),
        ("ŽŹŻ", b'Z'),
        ("šś", b's'),
        ("ŠŚ", b'S'),
        ("ł", b'l'),
        ("Ł", b'L'),
    ];
    let mut tbl = [[0u8; 64]; 3];
    let mut g = 0;
    while g < GROUPS.len() {
        let (utf8, ascii) = (GROUPS[g].0.as_bytes(), GROUPS[g].1);
        let mut j = 0;
        while j + 1 < utf8.len() {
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
        if (0xC3..=0xC5).contains(&b0) && i + 1 < text.len() && (0x80..=0xBF).contains(&text[i + 1])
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
/// returning `None` immediately when no foldable accent byte (`0xC3..=0xC5`) is present.
#[inline]
pub fn with_folded_diacritics<R>(text: &[u8], f: impl FnOnce(&[u8]) -> R) -> Option<R> {
    if !text.iter().any(|&b| (0xC3..=0xC5).contains(&b)) {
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

/// Fast Latin diacritic folding (`á à ã â -> a`, `ç -> c`, `é ê -> e`, `ñ -> n`, etc.).
pub fn fold_diacritics_ascii(text: &[u8]) -> Vec<u8> {
    with_folded_diacritics(text, |s| s.to_vec()).unwrap_or_else(|| text.to_vec())
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len()
        && eq_ascii_casefold(&s.as_bytes()[..prefix.len()], prefix.as_bytes())
    {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn token_keeps_inline_pipe(cur: &str) -> bool {
    let mut s = cur.strip_prefix('!').unwrap_or(cur);
    while let Some(r) = strip_prefix_ci(s, "case:")
        .or_else(|| strip_prefix_ci(s, "nocase:"))
        .or_else(|| strip_prefix_ci(s, "diacritics:"))
        .or_else(|| strip_prefix_ci(s, "file:"))
        .or_else(|| strip_prefix_ci(s, "folder:"))
    {
        s = r;
    }
    strip_prefix_ci(s, "regex:").is_some()
        || strip_prefix_ci(s, "re:").is_some()
        || strip_prefix_ci(s, "content:").is_some()
        || strip_prefix_ci(s, "zrg:").is_some()
}

fn tokenize(raw: &str) -> Vec<Token> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut saw_quotes = false;
    let mut had_any_quote = false;
    let flush = |cur: &mut String,
                 saw_quotes: &mut bool,
                 had_any_quote: &mut bool,
                 out: &mut Vec<Token>| {
        if !cur.is_empty() {
            out.push(Token {
                text: std::mem::take(cur),
                quoted: *saw_quotes,
            });
        }
        *saw_quotes = false;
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
                    }
                    had_any_quote = true;
                    in_quotes = !in_quotes;
                }
            }
            '|' if !in_quotes => {
                if !had_any_quote && token_keeps_inline_pipe(&cur) {
                    cur.push('|');
                } else {
                    flush(&mut cur, &mut saw_quotes, &mut had_any_quote, &mut out);
                    out.push(Token {
                        text: "|".into(),
                        quoted: false,
                    });
                }
            }
            c if c.is_whitespace() && !in_quotes => {
                flush(&mut cur, &mut saw_quotes, &mut had_any_quote, &mut out);
            }
            _ => cur.push(c),
        }
    }
    flush(&mut cur, &mut saw_quotes, &mut had_any_quote, &mut out);
    out
}

#[allow(clippy::too_many_arguments)]
fn apply_cast_u64_range<T: Copy + Ord>(
    rest: &str,
    slot: &mut Option<RangeFilter<T>>,
    negated: bool,
    cast: fn(u64) -> T,
    dec: fn(T) -> Option<T>,
    inc: fn(T) -> Option<T>,
    wrap: fn(RangeFilter<T>) -> NegatedRange,
    negated_out: &mut Vec<NegatedRange>,
    unsatisfiable: &mut bool,
) -> bool {
    match parse_u64_range(rest) {
        Some(r) => {
            let nr = RangeFilter {
                min: r.min.map(cast),
                max: r.max.map(cast),
            };
            apply_range_filter(
                slot,
                negated,
                nr,
                dec,
                inc,
                wrap,
                negated_out,
                unsatisfiable,
            );
            true
        }
        None => {
            *unsatisfiable = true;
            false
        }
    }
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

/// POSIX / shell glob matcher (`*`, `?`, `/**/` globstar matching zero or more directories,
/// `[abc]` / `[!a-z]`, `\x` escapes; `*` may cross `/`).
pub fn glob_match(pattern: &[u8], text: &[u8], case_sensitive: bool) -> bool {
    if pattern.windows(3).any(|w| w == b"**/") {
        return glob_match_globstar(pattern, text, case_sensitive);
    }
    glob_match_fnmatch(pattern, text, case_sensitive)
}

fn glob_match_globstar(pattern: &[u8], text: &[u8], case_sensitive: bool) -> bool {
    let plen = pattern.len();
    let tlen = text.len();
    let stride = tlen + 1;
    let total_states = (plen + 1).saturating_mul(stride);
    let mut visited = vec![0u64; total_states.div_ceil(64).max(1)];

    #[allow(clippy::too_many_arguments)]
    fn dfs(
        pattern: &[u8],
        text: &[u8],
        case_sensitive: bool,
        mut pi: usize,
        mut ti: usize,
        stride: usize,
        visited: &mut [u64],
    ) -> bool {
        loop {
            let state = pi * stride + ti;
            let word = state >> 6;
            let bit = 1u64 << (state & 63);
            if (visited[word] & bit) != 0 {
                return false;
            }
            visited[word] |= bit;

            // Globstar `**/` at start of pattern or immediately after `/`:
            // matches zero directories (`pi + 3, ti`) OR advances past the next `/` (`pi, next_slash + 1`).
            if pattern[pi..].starts_with(b"**/") && (pi == 0 || pattern[pi - 1] == b'/') {
                let mut next_pi = pi + 3;
                while pattern[next_pi..].starts_with(b"**/") {
                    next_pi += 3;
                }
                if dfs(pattern, text, case_sensitive, next_pi, ti, stride, visited) {
                    return true;
                }
                if let Some(rel_slash) = text[ti..].iter().position(|&b| b == b'/') {
                    ti += rel_slash + 1;
                    continue;
                }
                return false;
            }

            if pi == pattern.len() {
                return ti == text.len();
            }

            match pattern[pi] {
                b'*' => {
                    while pi < pattern.len() && pattern[pi] == b'*' {
                        // Stop before `/` if this was a `**/` boundary so the globstar check sees it.
                        if pattern[pi..].starts_with(b"**/") && (pi == 0 || pattern[pi - 1] == b'/')
                        {
                            break;
                        }
                        pi += 1;
                    }
                    if pi < pattern.len()
                        && pattern[pi..].starts_with(b"**/")
                        && (pi == 0 || pattern[pi - 1] == b'/')
                    {
                        continue;
                    }
                    if pi == pattern.len() {
                        return true;
                    }
                    if dfs(pattern, text, case_sensitive, pi, ti, stride, visited) {
                        return true;
                    }
                    if ti < text.len() {
                        ti += first_char(&text[ti..]).1;
                        // Stay on `pi - 1` (`*`) to try consuming one more character.
                        pi -= 1;
                        continue;
                    }
                    return false;
                }
                _ if ti == text.len() => return false,
                b'?' => {
                    pi += 1;
                    ti += first_char(&text[ti..]).1;
                }
                b'[' => {
                    let (ch, len) = first_char(&text[ti..]);
                    if let Some((ok, consumed)) =
                        match_glob_bracket(&pattern[pi + 1..], ch, case_sensitive)
                    {
                        if ok {
                            pi += 1 + consumed;
                            ti += len;
                        } else {
                            return false;
                        }
                    } else if pattern[pi] == text[ti] {
                        pi += 1;
                        ti += 1;
                    } else {
                        return false;
                    }
                }
                b'\\' if pi + 1 < pattern.len() => {
                    let lit = pattern[pi + 1];
                    let ok = if case_sensitive {
                        lit == text[ti]
                    } else {
                        lit.eq_ignore_ascii_case(&text[ti])
                    };
                    if ok {
                        pi += 2;
                        ti += 1;
                    } else {
                        return false;
                    }
                }
                pb => {
                    let ok = if case_sensitive {
                        pb == text[ti]
                    } else {
                        pb.eq_ignore_ascii_case(&text[ti])
                    };
                    if ok {
                        pi += 1;
                        ti += 1;
                    } else {
                        return false;
                    }
                }
            }
        }
    }

    dfs(pattern, text, case_sensitive, 0, 0, stride, &mut visited)
}

/// Strict POSIX `fnmatch`-style glob matcher (`**` behaves identically to `*`, never collapsing
/// zero directories — used by `zf-shim` for byte-exact GNU `find` and `plocate` parity).
pub fn glob_match_fnmatch(pattern: &[u8], text: &[u8], case_sensitive: bool) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < text.len() {
        if pi < pattern.len() {
            match pattern[pi] {
                b'*' => {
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
                b'?' => {
                    pi += 1;
                    ti += first_char(&text[ti..]).1;
                    continue;
                }
                b'[' => {
                    let (ch, len) = first_char(&text[ti..]);
                    if let Some((ok, consumed)) =
                        match_glob_bracket(&pattern[pi + 1..], ch, case_sensitive)
                    {
                        if ok {
                            pi += 1 + consumed;
                            ti += len;
                            continue;
                        }
                    } else if pattern[pi] == text[ti] {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
                b'\\' if pi + 1 < pattern.len() => {
                    let lit = pattern[pi + 1];
                    if if case_sensitive {
                        lit == text[ti]
                    } else {
                        lit.eq_ignore_ascii_case(&text[ti])
                    } {
                        pi += 2;
                        ti += 1;
                        continue;
                    }
                }
                pb => {
                    if if case_sensitive {
                        pb == text[ti]
                    } else {
                        pb.eq_ignore_ascii_case(&text[ti])
                    } {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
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

/// Shared range parser (`a..b`, `>=a`, `>a`, `<=b`, `<b`, exact `v`) parameterized by scalar parser.
fn parse_u64_range_with<F: Fn(&str) -> Option<u64>>(
    s: &str,
    parse_val: F,
) -> Option<RangeFilter<u64>> {
    let s = s.trim();
    if let Some((a, b)) = s.split_once("..") {
        let a = a.trim();
        let b = b.trim();
        let min = if a.is_empty() {
            None
        } else if let Some(rest) = a.strip_prefix(">=") {
            Some(parse_val(rest)?)
        } else if let Some(rest) = a.strip_prefix('>') {
            Some(parse_val(rest)?.saturating_add(1))
        } else {
            Some(parse_val(a)?)
        };
        let max = if b.is_empty() {
            None
        } else if let Some(rest) = b.strip_prefix("<=") {
            Some(parse_val(rest)?)
        } else if let Some(rest) = b.strip_prefix('<') {
            let v = parse_val(rest)?;
            if v == 0 {
                return Some(RangeFilter {
                    min: Some(1),
                    max: Some(0),
                });
            }
            Some(v - 1)
        } else {
            Some(parse_val(b)?)
        };
        return Some(RangeFilter { min, max });
    }
    if let Some(rest) = s.strip_prefix(">=") {
        return Some(RangeFilter {
            min: Some(parse_val(rest)?),
            max: None,
        });
    }
    if let Some(rest) = s.strip_prefix('>') {
        return Some(RangeFilter {
            min: Some(parse_val(rest)?.saturating_add(1)),
            max: None,
        });
    }
    if let Some(rest) = s.strip_prefix("<=") {
        return Some(RangeFilter {
            min: None,
            max: Some(parse_val(rest)?),
        });
    }
    if let Some(rest) = s.strip_prefix('<') {
        let v = parse_val(rest)?;
        if v == 0 {
            return Some(RangeFilter {
                min: Some(1),
                max: Some(0),
            });
        }
        return Some(RangeFilter {
            min: None,
            max: Some(v - 1),
        });
    }
    let exact = parse_val(s)?;
    Some(RangeFilter {
        min: Some(exact),
        max: Some(exact),
    })
}

fn parse_u64_range(s: &str) -> Option<RangeFilter<u64>> {
    parse_u64_range_with(s, |v| v.trim().parse::<u64>().ok())
}

pub fn parse_size_bytes(s: &str) -> Option<u64> {
    let s = s.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    let split = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let num: f64 = s[..split].parse().ok()?;
    if !num.is_finite() || num < 0.0 {
        return None;
    }
    let mult: f64 = match s[split..].trim() {
        "" | "b" => 1.0,
        "k" | "kb" | "kib" => 1024.0,
        "m" | "mb" | "mib" => 1024.0 * 1024.0,
        "g" | "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "t" | "tb" | "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    let val = num * mult;
    if !val.is_finite() || val > u64::MAX as f64 {
        return None;
    }
    Some(val as u64)
}

fn parse_size_range(s: &str) -> Option<RangeFilter<u64>> {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * 1024;
    let preset = match s.trim().to_ascii_lowercase().as_str() {
        "empty" => Some((Some(0), Some(0))),
        "tiny" => Some((Some(1), Some(10 * KB))),
        "small" => Some((Some(10 * KB), Some(100 * KB))),
        "medium" => Some((Some(100 * KB), Some(MB))),
        "large" => Some((Some(MB), Some(16 * MB))),
        "huge" => Some((Some(16 * MB), Some(128 * MB))),
        "gigantic" => Some((Some(128 * MB + 1), None)),
        _ => None,
    };
    if let Some((min, max)) = preset {
        return Some(RangeFilter { min, max });
    }
    parse_u64_range_with(s, parse_size_bytes)
}

fn parse_date_range(s: &str, now_sec: i64) -> Option<RangeFilter<i64>> {
    const DAY: i64 = 86_400;
    let low = s.trim().to_ascii_lowercase();
    let preset = match low.as_str() {
        "today" => Some((
            Some(local_midnight_epoch(now_sec, 0).unwrap_or(now_sec - DAY)),
            None,
        )),
        "yesterday" => {
            let today_start = local_midnight_epoch(now_sec, 0).unwrap_or(now_sec - DAY);
            let yest_start = local_midnight_epoch(now_sec, -1).unwrap_or(today_start - DAY);
            Some((Some(yest_start), Some(today_start - 1)))
        }
        "week" | "thisweek" | "7d" => Some((Some(now_sec - 7 * DAY), None)),
        "lastweek" => Some((Some(now_sec - 14 * DAY), Some(now_sec - 7 * DAY))),
        "month" | "thismonth" | "30d" => Some((Some(now_sec - 30 * DAY), None)),
        "lastmonth" => Some((Some(now_sec - 60 * DAY), Some(now_sec - 30 * DAY))),
        "year" | "thisyear" | "365d" => Some((Some(now_sec - 365 * DAY), None)),
        "lastyear" => Some((Some(now_sec - 730 * DAY), Some(now_sec - 365 * DAY))),
        _ => None,
    };
    if let Some((min, max)) = preset {
        return Some(RangeFilter { min, max });
    }

    if let Some(rest) = low.strip_prefix("before") {
        if let Some(secs) = parse_relative_secs(rest) {
            return Some(RangeFilter {
                min: None,
                max: Some(now_sec.saturating_sub(secs)),
            });
        }
        if let Some(ts) = parse_date_start(rest) {
            return Some(RangeFilter {
                min: None,
                max: Some(ts.saturating_sub(1)),
            });
        }
    }

    let rel = low.strip_prefix("past").unwrap_or(&low);
    if let Some(secs) = parse_relative_secs(rel) {
        return Some(RangeFilter {
            min: Some(now_sec.saturating_sub(secs)),
            max: None,
        });
    }

    if let Some(rest) = low.strip_prefix(">=") {
        return Some(RangeFilter {
            min: Some(parse_date_start(rest)?),
            max: None,
        });
    }
    if let Some(rest) = low.strip_prefix('>') {
        return Some(RangeFilter {
            min: Some(parse_date_end(rest)?.saturating_add(1)),
            max: None,
        });
    }
    if let Some(rest) = low.strip_prefix("<=") {
        return Some(RangeFilter {
            min: None,
            max: Some(parse_date_end(rest)?),
        });
    }
    if let Some(rest) = low.strip_prefix('<') {
        return Some(RangeFilter {
            min: None,
            max: Some(parse_date_start(rest)?.saturating_sub(1)),
        });
    }
    if let Some((a, b)) = low.split_once("..") {
        let min = if a.is_empty() {
            None
        } else {
            Some(parse_date_start(a)?)
        };
        let max = if b.is_empty() {
            None
        } else {
            Some(parse_date_end(b)?)
        };
        return Some(RangeFilter { min, max });
    }
    Some(RangeFilter {
        min: Some(parse_date_start(&low)?),
        max: parse_date_end(&low),
    })
}

fn parse_relative_secs(rel: &str) -> Option<i64> {
    for (suffix, mult) in [
        ("months", 30 * 86_400i64),
        ("month", 30 * 86_400),
        ("weeks", 7 * 86_400),
        ("week", 7 * 86_400),
        ("w", 7 * 86_400),
        ("days", 86_400),
        ("day", 86_400),
        ("d", 86_400),
        ("hours", 3600),
        ("hour", 3600),
        ("hr", 3600),
        ("h", 3600),
        ("minutes", 60),
        ("minute", 60),
        ("mins", 60),
        ("min", 60),
        ("m", 60),
        ("seconds", 1),
        ("second", 1),
        ("secs", 1),
        ("sec", 1),
        ("s", 1),
    ] {
        if let Some(n) = rel.strip_suffix(suffix).and_then(|v| v.parse::<i64>().ok())
            && n >= 0
        {
            return Some(n.saturating_mul(mult));
        }
    }
    None
}

/// Supports `YYYY`, `YYYY-MM`, and `YYYY-MM-DD`.
fn parse_date_start(s: &str) -> Option<i64> {
    let parts: Vec<&str> = s.trim().split('-').collect();
    match parts.len() {
        1 if parts[0].len() == 4 => ymd_to_epoch(parts[0].parse().ok()?, 1, 1),
        2 => ymd_to_epoch(parts[0].parse().ok()?, parts[1].parse().ok()?, 1),
        3 => ymd_to_epoch(
            parts[0].parse().ok()?,
            parts[1].parse().ok()?,
            parts[2].parse().ok()?,
        ),
        _ => None,
    }
}

fn parse_date_end(s: &str) -> Option<i64> {
    let parts: Vec<&str> = s.trim().split('-').collect();
    match parts.len() {
        1 if parts[0].len() == 4 => {
            let y: i64 = parts[0].parse().ok()?;
            ymd_to_epoch(y + 1, 1, 1).map(|t| t - 1)
        }
        2 => {
            let y: i64 = parts[0].parse().ok()?;
            let m: i64 = parts[1].parse().ok()?;
            let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
            ymd_to_epoch(ny, nm, 1).map(|t| t - 1)
        }
        3 => {
            let y: i64 = parts[0].parse().ok()?;
            let m: i64 = parts[1].parse().ok()?;
            let d: i64 = parts[2].parse().ok()?;
            let start = ymd_to_epoch(y, m, d)?;
            let max_d = days_in_month(y, m);
            let (ny, nm, nd) = if d < max_d {
                (y, m, d + 1)
            } else if m < 12 {
                (y, m + 1, 1)
            } else {
                (y + 1, 1, 1)
            };
            Some(
                ymd_to_epoch(ny, nm, nd)
                    .map(|t| t - 1)
                    .unwrap_or(start + 86_399),
            )
        }
        _ => None,
    }
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

fn local_midnight_epoch(now_sec: i64, day_offset: i32) -> Option<i64> {
    #[allow(deprecated)]
    let t = now_sec as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let ptr = unsafe { libc::localtime_r(&t, &mut tm) };
    if ptr.is_null() {
        return None;
    }
    tm.tm_hour = 0;
    tm.tm_min = 0;
    tm.tm_sec = 0;
    tm.tm_mday += day_offset;
    tm.tm_isdst = -1;
    let out = unsafe { libc::mktime(&mut tm) };
    if out == -1 { None } else { Some(out as i64) }
}

fn ymd_to_epoch(y: i64, m: i64, d: i64) -> Option<i64> {
    if !(1..=9999).contains(&y) || !(1..=12).contains(&m) {
        return None;
    }
    let max_d = days_in_month(y, m);
    if d < 1 || d > max_d {
        return None;
    }
    // Use local timezone midnight for modern dates so `dm:2026-12-21` matches user's local calendar day.
    if (1970..=2099).contains(&y) {
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        tm.tm_year = (y - 1900) as libc::c_int;
        tm.tm_mon = (m - 1) as libc::c_int;
        tm.tm_mday = d as libc::c_int;
        tm.tm_isdst = -1;
        let out = unsafe { libc::mktime(&mut tm) };
        if out != -1 {
            return Some(out as i64);
        }
    }
    let y_adj = y - if m <= 2 { 1 } else { 0 };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days.checked_mul(86_400)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        // `!<foo | bar>` -> `!foo !bar`
        let q_neg_or = ParsedQuery::parse("!<foo | bar>");
        assert!(q_neg_or.error.is_none());
        assert_eq!(q_neg_or.branches.len(), 1);
        assert_eq!(q_neg_or.branches[0].name_must_not.len(), 2);

        // `!<foo bar>` -> `!foo | !bar`
        let q_neg_and = ParsedQuery::parse("!<foo bar>");
        assert!(q_neg_and.error.is_none());
        assert_eq!(q_neg_and.branches.len(), 2);
        assert_eq!(q_neg_and.branches[0].name_must_not.len(), 1);
        assert_eq!(q_neg_and.branches[1].name_must_not.len(), 1);

        // inline `regex:(alpha|beta)` keeps `|` inside regex!
        let q_re = ParsedQuery::parse("regex:^(alpha|beta)\\.rs$");
        assert!(q_re.error.is_none());
        assert_eq!(q_re.branches.len(), 1);
        assert!(q_re.branches[0].name_must[0].matches(b"alpha.rs"));
        assert!(q_re.branches[0].name_must[0].matches(b"beta.rs"));

        // whole-query `regex_mode` treats spaces, `<...>`, and `|` as raw regex!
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

        // `folder: *.d` and `*.d folder:` match directories via Suffix!
        let q_dir1 = ParsedQuery::parse("folder: *.d");
        let q_dir2 = ParsedQuery::parse("*.d folder:");
        assert!(q_dir1.branches[0].exts_include.is_empty());
        assert!(q_dir2.branches[0].exts_include.is_empty());
        assert!(q_dir1.branches[0].name_must[0].matches(b"conf.d"));
        assert!(q_dir2.branches[0].name_must[0].matches(b"conf.d"));

        // `/**/` matches zero or more intermediate directories!
        assert!(glob_match(b"*/src/**/*.rs", b"/repo/src/main.rs", false));
        assert!(glob_match(
            b"*/src/**/*.rs",
            b"/repo/src/a/b/main.rs",
            false
        ));
        assert!(!glob_match(
            b"*/src/**/*.rs",
            b"/repo/src_other/main.rs",
            false
        ));
        assert!(glob_match(b"**/main.rs", b"main.rs", false));
        assert!(!glob_match(b"**/main.rs", b"/xmain.rs", false));

        // whitespace scopes & `!regular:`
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
        assert_eq!(q_ws.branches[0].in_dir_not[0], "/srv/skip dir ");
    }

    #[test]
    fn invalid_filters_mark_unsatisfiable_and_quotes_stay_literal() {
        assert!(ParsedQuery::parse("regex:[unclosed").branches[0].unsatisfiable);
        assert!(ParsedQuery::parse("size:notanumber").branches[0].unsatisfiable);
        assert!(ParsedQuery::parse("dm:invaliddate").branches[0].unsatisfiable);
        assert!(ParsedQuery::parse("size:>10mb size:<1mb").branches[0].unsatisfiable);

        let q = ParsedQuery::parse("\"OR\" \"file:\"");
        assert_eq!(q.branches.len(), 1);
        assert_eq!(q.branches[0].name_must.len(), 2);
        assert_eq!(q.branches[0].kind, KindFilter::Any);

        // Quoted modifier arguments (`in:"/a b"`, `content:"x y"`) keep their modifier prefix!
        let qm = ParsedQuery::parse("in:\"/var/my dir\" content:\"hello world\" ext:rs");
        assert_eq!(qm.branches[0].in_dir.as_deref(), Some("/var/my dir"));
        assert_eq!(qm.content_pattern.as_deref(), Some("hello world"));
        assert!(qm.branches[0].exts_include.contains(&"rs".to_string()));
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

        // Negated size & closed date ranges, `<0` unsatisfiability, invalid calendar dates, `case:*.TXT`, wildcard simplification!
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

        let q_wild = ParsedQuery::parse("*foo* bar* *baz");
        assert!(matches!(
            q_wild.branches[0].name_must[0],
            NameMatcher::Substring { .. }
        ));
        assert!(matches!(
            q_wild.branches[0].name_must[1],
            NameMatcher::Prefix { .. }
        ));
        assert!(matches!(
            q_wild.branches[0].name_must[2],
            NameMatcher::Suffix { .. }
        ));
    }
}
