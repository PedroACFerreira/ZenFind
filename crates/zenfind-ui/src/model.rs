//! Domain types, lenses, UI actions, row display builders, and query token helpers for `zenfind-ui`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use eframe::egui;
use zenfind_core::search::SearchHit;
use zenfind_core::{format_bytes, format_timestamp};

use crate::theme::ThemeMode;
use crate::widgets::format_folder_column;

pub const SEARCH_INPUT_ID: &str = "main_search_input";
pub const BOOKMARK_INPUT_ID: &str = "bookmark_name_input";
pub const FOLDER_PICKER_INPUT_ID: &str = "zenfind_folder_picker_input";
pub const PAGE_SIZE: usize = 1_500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lens {
    Files,
    Storage,
    Recent,
    Duplicates,
}

impl Lens {
    pub const ALL: [Self; 4] = [Self::Files, Self::Storage, Self::Recent, Self::Duplicates];

    pub fn label(self) -> &'static str {
        match self {
            Self::Files => "Files",
            Self::Storage => "Storage",
            Self::Recent => "Recent",
            Self::Duplicates => "Duplicates",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecentRange {
    Today,
    Past24Hours,
    Past7Days,
    Past30Days,
}

impl RecentRange {
    pub const ALL: [Self; 4] = [
        Self::Today,
        Self::Past24Hours,
        Self::Past7Days,
        Self::Past30Days,
    ];

    pub fn spec(self) -> (&'static str, &'static str) {
        match self {
            Self::Today => ("Today", "dm:today"),
            Self::Past24Hours => ("24 hours", "dm:past24h"),
            Self::Past7Days => ("7 days", "dm:past7d"),
            Self::Past30Days => ("30 days", "dm:past30d"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DuplicateKind {
    SameName,
    SameSize,
}

impl DuplicateKind {
    pub fn spec(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::SameName => (
                "Same name",
                "dupe: file:",
                "Matches files sharing an identical filename (verify SHA-256 in Preview before trashing)",
            ),
            Self::SameSize => (
                "Same byte size",
                "sizedupe: file: size:>1kb",
                "Matches files >1 KB sharing an exact byte size (verify SHA-256 in Preview before trashing)",
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CategoryFilter {
    All,
    Files,
    Folders,
    Code,
    Docs,
    Media,
    Archives,
}

impl CategoryFilter {
    pub const ALL: [Self; 7] = [
        Self::All,
        Self::Files,
        Self::Folders,
        Self::Code,
        Self::Docs,
        Self::Media,
        Self::Archives,
    ];

    pub fn spec(self) -> (&'static str, &'static str) {
        match self {
            Self::All => ("All", ""),
            Self::Files => ("Files only", "file:"),
            Self::Folders => ("Folders", "folder:"),
            Self::Code => ("Code", "code:"),
            Self::Docs => ("Docs", "doc:"),
            Self::Media => ("Media", "<pic: | video: | audio:>"),
            Self::Archives => ("Archives", "zip:"),
        }
    }
}

#[derive(Clone)]
pub struct PaletteEntry {
    pub title: String,
    pub shortcut: &'static str,
    pub action: UiAction,
}

#[derive(Clone)]
pub struct FolderChoice {
    pub title: String,
    pub subtitle: String,
    pub scope: Option<String>,
    pub checked: bool,
}

#[derive(Clone)]
pub enum UiAction {
    Open {
        path: String,
        name: String,
    },
    OpenAtLine {
        path: String,
        line: usize,
    },
    Reveal(String),
    OpenTerminal(String),
    CopyText {
        text: String,
        toast: String,
    },
    CopySelectedPaths,
    CopySelectedFiles,
    CopyImage {
        path: String,
        name: String,
    },
    CompareSelectedFiles,
    SetScope(Option<String>),
    ScopeBack,
    ScopeForward,
    SelectRedundantDuplicates,
    InspectFileFromFolderPreview {
        path: String,
    },
    EnterFolder(String),
    OpenFolderPicker,
    BrowseFolderDialog,
    SetLens(Lens),
    SetDuplicates(DuplicateKind),
    TogglePreview,
    ToggleContentBar,
    ToggleCase,
    TogglePathMode,
    ToggleWholeWord,
    ToggleRegex,
    ToggleDiacritics,
    ToggleHidden,
    ToggleSkipIgnored,
    CycleTheme,
    ToggleBookmarkCurrent,
    ApplyBookmark {
        query: String,
        scope: Option<String>,
    },
    ExportCsv,
    TriggerReindex,
    SetWatchLimit(&'static str),
    OpenHelp,
    AskTrash(Vec<String>),
    AskTrashSelected,
}

/// Builds an inspectable entry from what is already known, without touching the filesystem.
pub(crate) fn hit_from_fallback(path: &Path, size: u64, mtime_sec: i64) -> SearchHit {
    let full = path.to_string_lossy().into_owned();
    let name = path
        .file_name()
        .map_or_else(|| full.clone(), |n| n.to_string_lossy().into_owned());
    let parent = path
        .parent()
        .map(|d| d.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/".into());

    SearchHit {
        path: full,
        name,
        parent,
        size,
        mtime_sec,
        is_dir: false,
        is_symlink: false,
        match_start: None,
        match_end: None,
    }
}

pub struct RowDisplay {
    pub short_parent: String,
    pub size_str: String,
    pub mtime_str: String,
    pub dup_run_len: u32,
    pub dup_sizes_differ: bool,
}

#[inline]
pub fn mtime_date_slice(mtime_str: &str) -> &str {
    &mtime_str[..mtime_str.floor_char_boundary(10.min(mtime_str.len()))]
}

pub struct CachedCodePreview {
    pub key: u64,
    pub gutter_galley: Arc<egui::Galley>,
    pub code_galley: Arc<egui::Galley>,
}

#[derive(Clone)]
pub struct Toast {
    pub message: String,
    pub is_warning: bool,
    pub created_at: Instant,
}

#[derive(Clone, Default)]
pub struct AppLaunchOpts {
    pub initial_query: String,
    pub initial_scope: Option<String>,
    pub initial_lens: Option<Lens>,
    pub theme_override: Option<ThemeMode>,
    pub preview_override: Option<bool>,
    pub cli_size_override: Option<[f32; 2]>,
    pub open_help: bool,
    pub open_palette: bool,
    pub open_folder_picker: bool,
    pub screenshot_out: Option<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct CompareVerdict {
    pub paths: Vec<String>,
    pub summary: String,
    pub identical: bool,
}

#[inline]
pub(crate) fn bump_seq(seq: &mut u64, latest: &AtomicU64) -> u64 {
    *seq += 1;
    latest.store(*seq, Ordering::Release);
    *seq
}

#[inline]
pub fn clamp_cursor(cursor: &mut usize, len: usize) {
    *cursor = if len == 0 { 0 } else { (*cursor).min(len - 1) };
}

pub(crate) fn hits_unchanged(a: &[SearchHit], b: &[SearchHit]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(x, y)| {
            x.path == y.path
                && (x.size, x.mtime_sec, x.is_dir, x.is_symlink)
                    == (y.size, y.mtime_sec, y.is_dir, y.is_symlink)
        })
}

pub fn build_row_display(h: &SearchHit, home_prefix: &str, scope_dir: Option<&str>) -> RowDisplay {
    RowDisplay {
        short_parent: format_folder_column(&h.parent, home_prefix, scope_dir, 56),
        size_str: if h.is_dir {
            "Folder".into()
        } else {
            format_bytes(h.size)
        },
        mtime_str: format_timestamp(h.mtime_sec),
        dup_run_len: 0,
        dup_sizes_differ: false,
    }
}

pub fn extract_leading_scope(raw: &str) -> (Option<String>, String) {
    let Some(rest) = raw.trim_start().strip_prefix("in:") else {
        return (None, raw.to_string());
    };
    let parsed = if let Some(quoted) = rest.strip_prefix('"') {
        // A quote inside the folder name is written twice.
        let mut from = 0;
        loop {
            let Some(at) = quoted[from..].find('"').map(|i| from + i) else {
                break None;
            };
            let tail = &quoted[at + 1..];
            if !tail.starts_with('"') {
                break Some((quoted[..at].replace("\"\"", "\""), tail));
            }
            from = at + 2;
        }
    } else {
        let (dir, tail) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        Some((dir.to_string(), tail))
    };
    match parsed {
        Some((dir, tail)) if dir.starts_with('/') => (Some(dir), tail.trim_start().to_string()),
        _ => (None, raw.to_string()),
    }
}

pub fn format_index_age(built_unix_sec: i64) -> String {
    if built_unix_sec <= 0 {
        return "cached".into();
    }
    let now = zenfind_core::now_unix_sec();
    if (now - built_unix_sec).max(0) < 60 {
        "just now".into()
    } else {
        zenfind_core::format_relative_age(built_unix_sec)
    }
}

pub fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let (hb, nb) = (haystack.as_bytes(), needle.as_bytes());
    nb.is_empty() || hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb))
}

fn match_unquoted_token_ci(query: &str, pat: &str, exact_end: bool) -> bool {
    let (qb, pb) = (query.as_bytes(), pat.as_bytes());
    if pb.is_empty() || pb.len() > qb.len() {
        return false;
    }
    let mut in_quotes = false;
    for i in 0..qb.len() {
        if qb[i] == b'"' {
            in_quotes = !in_quotes;
            continue;
        }
        let end = i + pb.len();
        if !in_quotes
            && end <= qb.len()
            && (i == 0
                || qb[i - 1].is_ascii_whitespace()
                || matches!(qb[i - 1], b'|' | b'<' | b'(' | b'!'))
            && (!exact_end
                || end == qb.len()
                || qb[end].is_ascii_whitespace()
                || matches!(qb[end], b'|' | b'>' | b')'))
            && qb[i..end].eq_ignore_ascii_case(pb)
        {
            return true;
        }
    }
    false
}

pub fn has_query_token_prefix_ci(query: &str, prefix: &str) -> bool {
    match_unquoted_token_ci(query, prefix, false)
}

pub fn has_query_token_exact_ci(query: &str, token: &str) -> bool {
    match_unquoted_token_ci(query, token, true)
}

pub fn query_mentions_folder_kind(query: &str) -> bool {
    [
        "folder:",
        "folders:",
        "dir:",
        "dirs:",
        "child:",
        "childcount:",
        "childfilecount:",
        "childfoldercount:",
        "empty:",
    ]
    .into_iter()
    .any(|pfx| has_query_token_prefix_ci(query, pfx))
        || [
            "type:d",
            "type:dir",
            "type:dirs",
            "type:directory",
            "type:directories",
            "type:folder",
            "type:folders",
            "type:\"d\"",
            "type:\"dir\"",
            "type:\"directory\"",
            "type:\"folder\"",
            "attrib:d",
        ]
        .into_iter()
        .any(|tok| has_query_token_exact_ci(query, tok))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_leading_folder_filter_is_split_from_the_query() {
        for (raw, dir, rest) in [
            ("in:/w/docs *.md", Some("/w/docs"), "*.md"),
            ("in:\"/w/my docs\"  a b", Some("/w/my docs"), "a b"),
            (
                "in:\"/w/the \"\"best\"\" é\" x",
                Some("/w/the \"best\" é"),
                "x",
            ),
            (
                "in:\"/w/ends in quote\"\"\"",
                Some("/w/ends in quote\""),
                "",
            ),
            ("in:\"/w/never closed", None, "in:\"/w/never closed"),
            ("in:relative x", None, "in:relative x"),
            ("in:", None, "in:"),
        ] {
            let got = extract_leading_scope(raw);
            assert_eq!((got.0.as_deref(), got.1.as_str()), (dir, rest), "{raw}");
        }
    }
}
