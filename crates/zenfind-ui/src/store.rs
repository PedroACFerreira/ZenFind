//! Private atomic persistence for preferences, named bookmarks, search history, and window layout.

use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use zenfind_core::paths::{user_config_dir, write_private_file};
use zenfind_core::query::SortBy;

use crate::theme::ThemeMode;

/// A file of the user's that is only overwritten once what could not be read from it is backed up.
struct ConfigFile {
    name: &'static str,
    /// The last read failed although the file is there, so what is in it was never shown.
    unread: AtomicBool,
}

static PREFS: ConfigFile = ConfigFile::new("prefs.tsv");
static BOOKMARKS: ConfigFile = ConfigFile::new("bookmarks.tsv");
static HISTORY: ConfigFile = ConfigFile::new("history.txt");

impl ConfigFile {
    const fn new(name: &'static str) -> Self {
        Self {
            name,
            unread: AtomicBool::new(false),
        }
    }

    fn load(&self, dir: &Path) -> io::Result<String> {
        let read = fs::read_to_string(dir.join(self.name));
        let unread = matches!(&read, Err(e) if e.kind() != io::ErrorKind::NotFound);
        self.unread.store(unread, Ordering::Relaxed);
        read
    }

    fn save(&self, dir: &Path, content: &[u8]) -> io::Result<()> {
        let path = dir.join(self.name);
        if self.unread.load(Ordering::Relaxed) {
            match fs::copy(&path, dir.join(format!("{}.bak", self.name))) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => {
                    return Err(io::Error::new(
                        e.kind(),
                        format!("{} is unreadable and was left as it is: {e}", self.name),
                    ));
                }
                _ => self.unread.store(false, Ordering::Relaxed),
            }
        }
        write_private_file(&path, content)
    }

    /// For what is saved in passing, where nobody is told of a failure.
    fn save_quietly(&self, content: &str) {
        if let Err(e) = self.save(&user_config_dir(), content.as_bytes()) {
            eprintln!("[zenfind-ui] could not save {}: {e}", self.name);
        }
    }
}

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

const SORT_NAMES: &[(SortBy, &str)] = &[
    (SortBy::Relevance, "relevance"),
    (SortBy::NameAsc, "name_asc"),
    (SortBy::NameDesc, "name_desc"),
    (SortBy::PathAsc, "path_asc"),
    (SortBy::PathDesc, "path_desc"),
    (SortBy::SizeAsc, "size_asc"),
    (SortBy::SizeDesc, "size_desc"),
    (SortBy::ModifiedAsc, "modified_asc"),
    (SortBy::ModifiedDesc, "modified_desc"),
];

pub fn sanitize_tsv_field(s: &str) -> String {
    s.chars()
        .map(|c| {
            if matches!(c, '\t' | '\r' | '\n') {
                ' '
            } else {
                c
            }
        })
        .collect::<String>()
        .trim()
        .to_string()
}

fn parse_clamped(v: &str, out: &mut f32, min: f32, max: f32) {
    if let Ok(x) = v.parse::<f32>()
        && !x.is_nan()
    {
        *out = x.clamp(min, max);
    }
}

pub fn load_prefs() -> UserPrefs {
    let mut prefs = UserPrefs::default();
    let Ok(raw) = PREFS.load(&user_config_dir()) else {
        return prefs;
    };
    for (k, v) in raw.lines().filter_map(|l| l.split_once('\t')) {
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
            "sort" => {
                prefs.sort = SORT_NAMES
                    .iter()
                    .find_map(|&(s, name)| (name == v).then_some(s))
                    .unwrap_or(SortBy::Relevance);
            }
            "window_w" => parse_clamped(v, &mut prefs.window_w, 780.0, 3840.0),
            "window_h" => parse_clamped(v, &mut prefs.window_h, 460.0, 2400.0),
            "name_col_w" => parse_clamped(v, &mut prefs.name_col_w, 130.0, 800.0),
            "preview_w" => parse_clamped(v, &mut prefs.preview_w, 240.0, 900.0),
            _ => {}
        }
    }
    prefs
}

pub fn save_prefs(prefs: &UserPrefs) {
    let sort_str = SORT_NAMES
        .iter()
        .find_map(|&(s, name)| (s == prefs.sort).then_some(name))
        .unwrap_or("relevance");
    let content = format!(
        "theme\t{}\npreview\t{}\nhidden\t{}\nskip_ignored\t{}\ncontent_regex\t{}\nsort\t{}\nwindow_w\t{:.0}\nwindow_h\t{:.0}\nname_col_w\t{:.0}\npreview_w\t{:.0}\n",
        prefs.theme_mode.as_str(),
        u8::from(prefs.show_preview),
        u8::from(prefs.include_hidden),
        u8::from(prefs.skip_ignored),
        u8::from(prefs.content_regex),
        sort_str,
        prefs.window_w.clamp(780.0, 3840.0),
        prefs.window_h.clamp(460.0, 2400.0),
        prefs.name_col_w.clamp(130.0, 800.0),
        prefs.preview_w.clamp(240.0, 900.0),
    );
    PREFS.save_quietly(&content);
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

fn escape_bookmark_label(s: &str) -> String {
    let clean = sanitize_tsv_field(s);
    if clean.starts_with('#') || clean.starts_with('\\') {
        format!("\\{clean}")
    } else {
        clean
    }
}

fn unescape_bookmark_label(s: &str) -> String {
    if let Some(rest) = s.strip_prefix('\\')
        && (rest.starts_with('#') || rest.starts_with('\\'))
    {
        rest.to_string()
    } else {
        s.to_string()
    }
}

/// Distinguishes missing `bookmarks.tsv` (seeds defaults ONLY on `ErrorKind::NotFound`)
/// from an intentionally cleared empty file or transient read error (never overwrites user file).
pub fn load_bookmarks() -> Vec<Bookmark> {
    let raw = match BOOKMARKS.load(&user_config_dir()) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return default_bookmarks(),
        Err(_) => return Vec::new(),
    };
    raw.lines()
        .filter(|l| {
            let trimmed = l.trim();
            !trimmed.is_empty()
                && !trimmed.starts_with("# zenfind")
                && !(trimmed.starts_with('#') && !l.contains('\t'))
        })
        .filter_map(|line| {
            let mut parts = line.splitn(3, '\t');
            let label = unescape_bookmark_label(parts.next()?.trim());
            let query = parts.next()?.trim();
            let scope = parts
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);
            (!label.is_empty() && (!query.is_empty() || scope.is_some())).then(|| Bookmark {
                label,
                query: query.to_string(),
                scope,
            })
        })
        .collect()
}

pub fn save_bookmarks(list: &[Bookmark]) -> io::Result<()> {
    let mut out = String::new();
    if list.is_empty() {
        // Keep a header comment so reload knows the user intentionally cleared all bookmarks.
        out.push_str("# zenfind bookmarks (empty)\n");
    }
    for b in list {
        let sc = b
            .scope
            .as_deref()
            .map(sanitize_tsv_field)
            .unwrap_or_default();
        out.push_str(&format!(
            "{}\t{}\t{sc}\n",
            escape_bookmark_label(&b.label),
            sanitize_tsv_field(&b.query),
        ));
    }
    BOOKMARKS.save(&user_config_dir(), out.as_bytes())
}

pub fn load_history() -> Vec<String> {
    HISTORY
        .load(&user_config_dir())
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
    HISTORY.save_quietly(&cleaned.join("\n"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_that_could_not_be_read_is_backed_up_or_left_alone() {
        let dir = zenfind_core::TestScratchDir::new("zf-ui-store", "unread");
        fs::create_dir_all(&dir).unwrap();
        let (path, bak) = (dir.join("history.txt"), dir.join("history.txt.bak"));
        let file = ConfigFile::new("history.txt");
        fs::write(&path, b"old \xff search").unwrap();
        assert!(file.load(&dir).is_err());

        // A folder in place of the backup makes it fail, whoever runs this.
        fs::create_dir(&bak).unwrap();
        assert!(file.save(&dir, b"new").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"old \xff search");

        fs::remove_dir(&bak).unwrap();
        file.save(&dir, b"new").unwrap();
        assert_eq!(fs::read(&bak).unwrap(), b"old \xff search");
        assert_eq!(file.load(&dir).unwrap(), "new");

        // Gone meanwhile: nothing to back up, nothing in the way.
        fs::write(&path, b"\xff").unwrap();
        assert!(file.load(&dir).is_err());
        fs::remove_file(&path).unwrap();
        file.save(&dir, b"newer").unwrap();
        assert_eq!(file.load(&dir).unwrap(), "newer");
    }
}
