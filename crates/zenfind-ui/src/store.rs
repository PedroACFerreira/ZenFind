//! Private atomic persistence for preferences, named bookmarks, search history, and window layout.

use std::fs;
use zenfind_core::paths::{user_config_dir, write_private_file};
use zenfind_core::query::SortBy;

use crate::theme::ThemeMode;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bookmark {
    pub label: String,
    pub query: String,
    pub scope: Option<String>,
}

#[derive(Clone, Debug)]
pub struct UserPrefs {
    pub theme_mode: ThemeMode,
    pub show_preview: bool,
    pub include_hidden: bool,
    pub skip_ignored: bool,
    pub content_regex: bool,
    pub sort: SortBy,
    pub window_w: f32,
    pub window_h: f32,
    pub name_col_w: f32,
    pub preview_w: f32,
}

impl Default for UserPrefs {
    fn default() -> Self {
        Self {
            theme_mode: ThemeMode::Dark,
            show_preview: false,
            include_hidden: true,
            skip_ignored: false,
            content_regex: false,
            sort: SortBy::Relevance,
            window_w: 1180.0,
            window_h: 720.0,
            name_col_w: 280.0,
            preview_w: 350.0,
        }
    }
}

pub fn sanitize_tsv_field(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\t' | '\r' | '\n' => ' ',
            _ => c,
        })
        .collect::<String>()
        .trim()
        .to_string()
}

pub fn load_prefs() -> UserPrefs {
    let mut prefs = UserPrefs::default();
    if let Ok(raw) = fs::read_to_string(user_config_dir().join("prefs.tsv")) {
        for line in raw.lines() {
            if let Some((k, v)) = line.split_once('\t') {
                let v = v.trim();
                match k.trim() {
                    "theme" => {
                        if let Some(m) = ThemeMode::from_str_opt(v) {
                            prefs.theme_mode = m;
                        }
                    }
                    "preview" => prefs.show_preview = v == "1",
                    "hidden" => prefs.include_hidden = v != "0",
                    "skip_ignored" => prefs.skip_ignored = v == "1",
                    "content_regex" => prefs.content_regex = v == "1",
                    "sort" => prefs.sort = parse_sort(v),
                    "window_w" => {
                        if let Ok(x) = v.parse::<f32>() {
                            prefs.window_w = x.clamp(780.0, 3840.0);
                        }
                    }
                    "window_h" => {
                        if let Ok(x) = v.parse::<f32>() {
                            prefs.window_h = x.clamp(460.0, 2400.0);
                        }
                    }
                    "name_col_w" => {
                        if let Ok(x) = v.parse::<f32>() {
                            prefs.name_col_w = x.clamp(130.0, 800.0);
                        }
                    }
                    "preview_w" => {
                        if let Ok(x) = v.parse::<f32>() {
                            prefs.preview_w = x.clamp(240.0, 900.0);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    prefs
}

pub fn save_prefs(prefs: &UserPrefs) {
    let content = format!(
        "theme\t{}\npreview\t{}\nhidden\t{}\nskip_ignored\t{}\ncontent_regex\t{}\nsort\t{}\nwindow_w\t{:.0}\nwindow_h\t{:.0}\nname_col_w\t{:.0}\npreview_w\t{:.0}\n",
        prefs.theme_mode.as_str(),
        u8::from(prefs.show_preview),
        u8::from(prefs.include_hidden),
        u8::from(prefs.skip_ignored),
        u8::from(prefs.content_regex),
        sort_to_str(prefs.sort),
        prefs.window_w.clamp(780.0, 3840.0),
        prefs.window_h.clamp(460.0, 2400.0),
        prefs.name_col_w.clamp(130.0, 800.0),
        prefs.preview_w.clamp(240.0, 900.0),
    );
    write_private_config("prefs.tsv", &content);
}

fn sort_to_str(s: SortBy) -> &'static str {
    match s {
        SortBy::Relevance => "relevance",
        SortBy::NameAsc => "name_asc",
        SortBy::NameDesc => "name_desc",
        SortBy::PathAsc => "path_asc",
        SortBy::PathDesc => "path_desc",
        SortBy::SizeAsc => "size_asc",
        SortBy::SizeDesc => "size_desc",
        SortBy::ModifiedAsc => "modified_asc",
        SortBy::ModifiedDesc => "modified_desc",
    }
}

fn parse_sort(s: &str) -> SortBy {
    match s {
        "name_asc" => SortBy::NameAsc,
        "name_desc" => SortBy::NameDesc,
        "path_asc" => SortBy::PathAsc,
        "path_desc" => SortBy::PathDesc,
        "size_asc" => SortBy::SizeAsc,
        "size_desc" => SortBy::SizeDesc,
        "modified_asc" => SortBy::ModifiedAsc,
        "modified_desc" => SortBy::ModifiedDesc,
        _ => SortBy::Relevance,
    }
}

pub fn default_bookmarks() -> Vec<Bookmark> {
    [
        ("Modified today", "dm:today"),
        ("Large files (>100 MB)", "size:>100mb"),
        ("Rust projects", "child:Cargo.toml"),
        ("Duplicate PDFs (>1 MB)", "dupe: *.pdf size:>1mb"),
        ("Empty folders", "empty: folder:"),
    ]
    .into_iter()
    .map(|(label, query)| Bookmark {
        label: label.into(),
        query: query.into(),
        scope: None,
    })
    .collect()
}

/// Distinguishes missing `bookmarks.tsv` (seeds defaults) from an intentionally cleared empty file.
pub fn load_bookmarks() -> Vec<Bookmark> {
    let path = user_config_dir().join("bookmarks.tsv");
    let Ok(raw) = fs::read_to_string(&path) else {
        return default_bookmarks();
    };
    let mut out = Vec::new();
    for line in raw.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(3, '\t');
        let Some(label) = parts.next() else {
            continue;
        };
        let Some(query) = parts.next() else {
            continue;
        };
        let scope = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let label = label.trim();
        let query = query.trim();
        if !label.is_empty() && (!query.is_empty() || scope.is_some()) {
            out.push(Bookmark {
                label: label.to_string(),
                query: query.to_string(),
                scope,
            });
        }
    }
    out
}

pub fn save_bookmarks(list: &[Bookmark]) {
    if list.is_empty() {
        // Keep a header comment so reload knows the user intentionally cleared all bookmarks.
        write_private_config("bookmarks.tsv", "# zenfind bookmarks (empty)\n");
        return;
    }
    let mut out = String::new();
    for b in list {
        let lbl = sanitize_tsv_field(&b.label);
        let q = sanitize_tsv_field(&b.query);
        let sc = b
            .scope
            .as_deref()
            .map(sanitize_tsv_field)
            .unwrap_or_default();
        out.push_str(&format!("{lbl}\t{q}\t{sc}\n"));
    }
    write_private_config("bookmarks.tsv", &out);
}

pub fn load_history() -> Vec<String> {
    fs::read_to_string(user_config_dir().join("history.txt"))
        .map(|s| {
            s.lines()
                .map(sanitize_tsv_field)
                .filter(|l| !l.is_empty())
                .take(64)
                .collect()
        })
        .unwrap_or_default()
}

pub fn save_history(list: &[String]) {
    let cleaned: Vec<String> = list
        .iter()
        .map(|s| sanitize_tsv_field(s))
        .filter(|s| !s.is_empty())
        .collect();
    write_private_config("history.txt", &cleaned.join("\n"));
}

fn write_private_config(filename: &str, content: &str) {
    let _ = write_private_file(&user_config_dir().join(filename), content.as_bytes());
}
