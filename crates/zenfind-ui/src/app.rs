//! Core `ZenFindApp` state machine, Lenses (`Files | Storage | Recent | Duplicates`),
//! per-view sort memory, non-jarring background refresh, auto-upgrade from initial `Recent` on typing,
//! `inspected_override`, SHA-256 cache & multi-file compare, and live reindex tracking.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use eframe::egui::{self, TextureHandle, TextureOptions};
use zenfind_core::paths::home_dir;
use zenfind_core::protocol::DaemonStatus;
use zenfind_core::query::{ParsedQuery, QueryModes, SortBy, compose_filtered_query};
use zenfind_core::search::{DirStats, FileStat, SearchHit};
use zenfind_core::zengrep::ContentHit;
use zenfind_core::{format_bytes, format_count, format_timestamp};

use crate::desktop::{
    open_at_line, open_in_desktop_checked, open_terminal_at, resolve_export_dir,
    reveal_in_file_manager_checked, safe_csv_cell,
};
use crate::preview::{LoadedPreview, PreviewBody};
use crate::selection::SelectionState;
use crate::store::{
    Bookmark, UserPrefs, load_bookmarks, load_history, load_prefs, save_bookmarks, save_history,
    save_prefs,
};
use crate::theme::{Theme, ThemeMode, install_system_fonts};
use crate::widgets::{clean_entry_name, format_folder_column};
use crate::worker::{
    ContentJob, PreviewJob, ResultSource, SearchJob, StatsJob, StatusJob, WorkerEvt, WorkerKind,
    WorkerPool, probe_initial_source, spawn_compare_files, spawn_hash_check, validate_query_syntax,
};

pub const SEARCH_INPUT_ID: &str = "main_search_input";
pub const BOOKMARK_INPUT_ID: &str = "bookmark_name_input";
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
    Past7Days,
    Past30Days,
}

impl RecentRange {
    pub fn spec(self) -> (&'static str, &'static str) {
        match self {
            Self::Today => ("Today", "dm:today"),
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
            // Renamed from `"Files"` to `"Files only"` so Row 2 never reads `"Files | All Files"`!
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
    CompareSelectedFiles,
    SetScope(Option<String>),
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
    OpenHelp,
    AskTrash(Vec<String>),
    AskTrashSelected,
}

pub struct RowDisplay {
    pub short_parent: String,
    pub size_str: String,
    pub mtime_str: String,
    pub mtime_short: String,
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
    pub screenshot_out: Option<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct CompareVerdict {
    pub paths: Vec<String>,
    pub summary: String,
    pub identical: bool,
}

pub struct ZenFindApp {
    pub prefs: UserPrefs,
    pub cli_theme_override: Option<ThemeMode>,
    pub cli_preview_override: Option<bool>,
    pub cli_size_override: Option<[f32; 2]>,
    pub theme: Theme,
    pub home_prefix: String,

    pub lens: Lens,
    pub auto_opened_recent: bool,
    pub recent_range: RecentRange,
    pub dup_kind: DuplicateKind,
    pub scope_dir: Option<String>,
    pub query: String,
    pub content_query: String,
    pub content_regex: bool,
    pub modes: QueryModes,
    pub category: CategoryFilter,

    // Per-view sort memory!
    pub files_sort: SortBy,
    pub files_sort_override: Option<SortBy>,
    pub recent_sort: SortBy,
    pub dup_name_sort: SortBy,
    pub dup_size_sort: SortBy,

    pub include_hidden: bool,
    pub skip_ignored: bool,
    pub show_content_bar: bool,
    pub show_preview: bool,
    pub show_help_modal: bool,
    pub show_palette: bool,

    pub hits: Vec<SearchHit>,
    pub rows_display: Vec<RowDisplay>,
    pub total_matches: u64,
    pub indexed_total: u64,
    pub last_elapsed_us: u64,
    pub result_source: ResultSource,
    pub query_error: Option<String>,
    pub initial_response_received: bool,
    pub search_in_flight_since: Option<Instant>,
    pub in_flight_is_bg_refresh: bool,
    pub loading_more: bool,

    pub selection: SelectionState,
    pub list_active: bool,
    pub hovered_row: Option<usize>,
    pub scroll_to_selected: bool,
    pub scroll_to_top: bool,
    pub visible_page_rows: usize,
    pub context_menu_snapshot: Option<(SearchHit, usize)>,

    pub inspected_override: Option<SearchHit>,
    pub preview_seq: u64,
    pub preview_path: String,
    pub preview_focus_line: Option<usize>,
    pub preview_scroll_to_focus: bool,
    pub preview_loaded: Option<LoadedPreview>,
    pub preview_texture: Option<TextureHandle>,
    pub preview_loading: bool,
    pub previewed_sig: Option<(u64, i64)>,

    pub sha256_cache: HashMap<(String, u64, i64), String>,
    pub hash_computing: bool,
    pub hash_job_id: u64,
    pub hash_cancel: Option<Arc<AtomicBool>>,
    pub compare_computing: bool,
    pub compare_job_id: u64,
    pub compare_cancel: Option<Arc<AtomicBool>>,
    pub compare_verdict: Option<CompareVerdict>,

    pub storage_seq: u64,
    pub storage_stats: Option<DirStats>,
    pub stats_loading: bool,
    pub stats_error: Option<String>,
    pub storage_cursor: usize,

    pub content_hits: Vec<ContentHit>,
    pub content_meta: String,
    pub content_is_error: bool,
    pub content_searching: bool,
    pub content_input_focused: bool,
    pub focus_content_box: bool,

    pub palette_query: String,
    pub palette_cursor: usize,
    pub focus_palette_input: bool,
    pub palette_scroll_to_cursor: bool,

    pub bookmark_name_draft: String,
    pub history: Vec<String>,
    pub history_pos: Option<usize>,
    pub history_draft: String,
    pub bookmarks: Vec<Bookmark>,

    pub pending_trash: Option<Vec<String>>,
    pub focus_trash_keep: bool,
    pub trash_in_flight: bool,

    pub daemon_status: Option<DaemonStatus>,
    pub daemon_busy: bool,
    pub offline_built_sec: i64,
    pub was_indexing: bool,
    pub reindex_pending: bool,
    pub reindex_baseline: Option<(Instant, Option<i64>)>,
    pub last_live_events_seen: u64,
    pub last_user_activity: Instant,
    pub toast: Option<Toast>,

    pub search_seq: u64,
    pub displayed_seq: u64,
    pub last_dispatched_signature: String,
    pub pending_enter: Option<(u64, bool)>,
    pub content_seq: u64,
    pub pending_content_at: Option<Instant>,
    pub focus_search_box: bool,
    pub select_all_search: bool,
    pub last_status_poll: Instant,

    pub screenshot_out: Option<PathBuf>,
    pub screenshot_requested: bool,
    pub frames_after_results: u32,

    pub workers: WorkerPool,
}

impl ZenFindApp {
    pub fn new(cc: &eframe::CreationContext<'_>, opts: AppLaunchOpts) -> Self {
        install_system_fonts(&cc.egui_ctx);
        let prefs = load_prefs();
        let eff_theme_mode = opts.theme_override.unwrap_or(prefs.theme_mode);
        let use_dark = eff_theme_mode.resolve_dark(&cc.egui_ctx);
        let theme = Theme::for_dark(use_dark);
        theme.apply(&cc.egui_ctx);

        let show_preview = opts.preview_override.unwrap_or(prefs.show_preview);
        let workers = WorkerPool::spawn(cc.egui_ctx.clone());
        let initial_source = probe_initial_source();

        let home_prefix = home_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();

        let (extracted_scope, clean_query) = if opts.initial_scope.is_some() {
            (opts.initial_scope, opts.initial_query)
        } else {
            extract_leading_scope(&opts.initial_query)
        };

        let auto_opened_recent = opts.initial_lens.is_none()
            && clean_query.trim().is_empty()
            && extracted_scope.is_none();
        let default_lens = if let Some(l) = opts.initial_lens {
            l
        } else if auto_opened_recent {
            Lens::Recent
        } else {
            Lens::Files
        };

        let now = Instant::now();
        let mut app = Self {
            cli_theme_override: opts.theme_override,
            cli_preview_override: opts.preview_override,
            cli_size_override: opts.cli_size_override,
            theme,
            home_prefix,
            lens: default_lens,
            auto_opened_recent,
            recent_range: RecentRange::Today,
            dup_kind: DuplicateKind::SameName,
            scope_dir: extracted_scope,
            query: clean_query,
            content_query: String::new(),
            content_regex: prefs.content_regex,
            modes: QueryModes::default(),
            category: CategoryFilter::All,
            files_sort: prefs.sort,
            files_sort_override: None,
            recent_sort: SortBy::ModifiedDesc,
            dup_name_sort: SortBy::NameAsc,
            dup_size_sort: SortBy::SizeDesc,
            include_hidden: prefs.include_hidden,
            skip_ignored: prefs.skip_ignored,
            show_content_bar: false,
            show_preview,
            show_help_modal: opts.open_help,
            show_palette: opts.open_palette,
            prefs,
            hits: Vec::new(),
            rows_display: Vec::new(),
            total_matches: 0,
            indexed_total: 0,
            last_elapsed_us: 0,
            result_source: initial_source,
            query_error: None,
            initial_response_received: false,
            search_in_flight_since: None,
            in_flight_is_bg_refresh: false,
            loading_more: false,
            selection: SelectionState::default(),
            list_active: false,
            hovered_row: None,
            scroll_to_selected: false,
            scroll_to_top: false,
            visible_page_rows: 20,
            context_menu_snapshot: None,
            inspected_override: None,
            preview_seq: 0,
            preview_path: String::new(),
            preview_focus_line: None,
            preview_scroll_to_focus: false,
            preview_loaded: None,
            preview_texture: None,
            preview_loading: false,
            previewed_sig: None,
            sha256_cache: HashMap::new(),
            hash_computing: false,
            hash_job_id: 0,
            hash_cancel: None,
            compare_computing: false,
            compare_job_id: 0,
            compare_cancel: None,
            compare_verdict: None,
            storage_seq: 0,
            storage_stats: None,
            stats_loading: false,
            stats_error: None,
            storage_cursor: 0,
            content_hits: Vec::new(),
            content_meta: String::new(),
            content_is_error: false,
            content_searching: false,
            content_input_focused: false,
            focus_content_box: false,
            palette_query: String::new(),
            palette_cursor: 0,
            focus_palette_input: opts.open_palette,
            palette_scroll_to_cursor: false,
            bookmark_name_draft: String::new(),
            history: load_history(),
            history_pos: None,
            history_draft: String::new(),
            bookmarks: load_bookmarks(),
            pending_trash: None,
            focus_trash_keep: false,
            trash_in_flight: false,
            daemon_status: None,
            daemon_busy: false,
            offline_built_sec: 0,
            was_indexing: false,
            reindex_pending: false,
            reindex_baseline: None,
            last_live_events_seen: 0,
            last_user_activity: now - Duration::from_secs(5),
            toast: None,
            search_seq: 0,
            displayed_seq: 0,
            last_dispatched_signature: String::new(),
            pending_enter: None,
            content_seq: 0,
            pending_content_at: None,
            focus_search_box: !opts.open_palette && !opts.open_help,
            select_all_search: false,
            last_status_poll: now,
            screenshot_out: opts.screenshot_out,
            screenshot_requested: false,
            frames_after_results: 0,
            workers,
        };
        let _ = app.workers.status_tx.send(StatusJob::Refresh);
        app.dispatch_user_active_lens();
        app
    }

    pub fn note_user_activity(&mut self) {
        self.last_user_activity = Instant::now();
    }

    pub fn persist_prefs(&mut self) {
        if self.cli_preview_override.is_none() {
            self.prefs.show_preview = self.show_preview;
        }
        self.prefs.include_hidden = self.include_hidden;
        self.prefs.skip_ignored = self.skip_ignored;
        self.prefs.content_regex = self.content_regex;
        self.prefs.sort = self.files_sort;
        self.prefs.preview_w = self.prefs.preview_w.clamp(240.0, 900.0);
        self.prefs.name_col_w = self.prefs.name_col_w.clamp(130.0, 800.0);
        save_prefs(&self.prefs);
    }

    pub fn primary_selected_hit(&self) -> Option<&SearchHit> {
        if self.lens == Lens::Storage {
            return None;
        }
        self.selection
            .primary(self.hits.len())
            .and_then(|i| self.hits.get(i))
    }

    pub fn inspected_hit(&self) -> Option<&SearchHit> {
        if self.lens == Lens::Storage {
            return self.inspected_override.as_ref();
        }
        self.inspected_override
            .as_ref()
            .or_else(|| self.primary_selected_hit())
    }

    /// Unified target resolution for Copy / Trash / Command Palette:
    /// - In `Storage`, ONLY acts on an explicitly picked `inspected_override` file (never hidden list rows!).
    /// - When `inspected_override` is active in any lens, acts on `[override.path]`.
    /// - Otherwise acts on visible selected table rows.
    pub fn action_target_paths(&self) -> Vec<String> {
        if self.lens == Lens::Storage {
            return self
                .inspected_override
                .as_ref()
                .map(|h| vec![h.path.clone()])
                .unwrap_or_default();
        }
        if let Some(ref ov) = self.inspected_override {
            return vec![ov.path.clone()];
        }
        self.selection.selected_paths_vec(&self.hits)
    }

    pub fn selected_regular_file_paths(&self) -> Vec<String> {
        if self.lens == Lens::Storage {
            return Vec::new();
        }
        self.selection
            .selected
            .iter()
            .filter_map(|&i| self.hits.get(i))
            .filter(|h| !h.is_dir)
            .map(|h| h.path.clone())
            .collect()
    }

    pub fn selected_regular_file_count(&self) -> usize {
        if self.lens == Lens::Storage {
            return 0;
        }
        self.selection
            .selected
            .iter()
            .filter_map(|&i| self.hits.get(i))
            .filter(|h| !h.is_dir)
            .count()
    }

    pub fn sync_compare_verdict_to_selection(&mut self) {
        if let Some(ref v) = self.compare_verdict
            && v.paths != self.selected_regular_file_paths()
        {
            self.compare_verdict = None;
        }
    }

    pub fn shorten_path(&self, path: &str) -> String {
        if !self.home_prefix.is_empty()
            && let Some(rest) = path.strip_prefix(&self.home_prefix)
        {
            if rest.is_empty() {
                return "~".into();
            }
            if rest.starts_with('/') {
                return format!("~{rest}");
            }
        }
        path.to_string()
    }

    pub fn effective_storage_root(&self) -> String {
        if let Some(ref sc) = self.scope_dir
            && !sc.is_empty()
        {
            return sc.clone();
        }
        if !self.home_prefix.is_empty() {
            self.home_prefix.clone()
        } else {
            "/".into()
        }
    }

    pub fn storage_step_up_action(&self) -> Option<UiAction> {
        let cur = self.effective_storage_root();
        let home_trimmed = self.home_prefix.trim_end_matches('/');
        let under_home = !home_trimmed.is_empty()
            && (cur == home_trimmed
                || cur
                    .strip_prefix(home_trimmed)
                    .is_some_and(|r| r.starts_with('/')));
        let can_step = if under_home {
            cur != home_trimmed
        } else {
            cur != "/"
        };
        if can_step && let Some(parent) = std::path::Path::new(&cur).parent() {
            let p_str = parent.to_string_lossy().into_owned();
            Some(UiAction::SetScope(Some(if p_str.is_empty() {
                "/".into()
            } else {
                p_str
            })))
        } else {
            None
        }
    }

    pub fn storage_drill_cursor_action(&self) -> Option<UiAction> {
        let st = self.storage_stats.as_ref()?;
        let sub = st.top_subdirs.get(self.storage_cursor)?;
        let child = if st.path == "/" {
            format!("/{}", sub.name)
        } else {
            format!("{}/{}", st.path.trim_end_matches('/'), sub.name)
        };
        Some(UiAction::SetScope(Some(child)))
    }

    /// Composes `(effective_query_string, effective_modes)` cleanly:
    /// When `self.modes.regex_mode` is active and extra lens/scope/category clauses exist,
    /// wraps the user's regex inside `regex:"..."` and clears `regex_mode` on `QueryModes`
    /// so `foo|bar` stays a single regex alternation instead of splitting at `|`!
    pub fn compose_query_and_modes(&self) -> (String, QueryModes) {
        let mut clauses: Vec<String> = Vec::with_capacity(4);
        if let Some(ref dir) = self.scope_dir
            && !dir.is_empty()
            && dir != "/"
        {
            let escaped = dir.replace('"', "\"\"");
            if dir.contains([' ', '"', '|', '<', '>']) {
                clauses.push(format!("in:\"{escaped}\""));
            } else {
                clauses.push(format!("in:{dir}"));
            }
        }
        match self.lens {
            Lens::Files | Lens::Storage => {}
            Lens::Recent => clauses.push(self.recent_range.spec().1.to_string()),
            Lens::Duplicates => clauses.push(self.dup_kind.spec().1.to_string()),
        }
        let (_, cat_frag) = self.category.spec();
        if !cat_frag.is_empty() {
            clauses.push(cat_frag.to_string());
        }

        let trimmed = self.query.trim();
        if self.modes.regex_mode && !trimmed.is_empty() && !clauses.is_empty() {
            let escaped_pat = trimmed.replace('"', "\"\"");
            let mut full = format!("regex:\"{escaped_pat}\"");
            for c in &clauses {
                full.push(' ');
                full.push_str(c);
            }
            let mut m = self.modes;
            m.regex_mode = false;
            return (full, m);
        }

        let refs: Vec<&str> = clauses.iter().map(String::as_str).collect();
        let q = compose_filtered_query(&self.query, &refs);
        (q, self.modes)
    }

    pub fn current_view_sort(&self) -> SortBy {
        match self.lens {
            Lens::Recent => self.recent_sort,
            Lens::Duplicates => match self.dup_kind {
                DuplicateKind::SameName => self.dup_name_sort,
                DuplicateKind::SameSize => self.dup_size_sort,
            },
            Lens::Files | Lens::Storage => self.files_sort_override.unwrap_or(self.files_sort),
        }
    }

    pub fn set_current_view_sort(&mut self, s: SortBy) {
        match self.lens {
            Lens::Recent => self.recent_sort = s,
            Lens::Duplicates => match self.dup_kind {
                DuplicateKind::SameName => self.dup_name_sort = s,
                DuplicateKind::SameSize => self.dup_size_sort = s,
            },
            Lens::Files | Lens::Storage => {
                self.files_sort_override = None;
                self.files_sort = s;
                self.persist_prefs();
            }
        }
    }

    pub fn effective_sort(&self, eff_query: &str) -> SortBy {
        let base = self.current_view_sort();
        if base == SortBy::Relevance && eff_query.trim().is_empty() {
            SortBy::ModifiedDesc
        } else {
            base
        }
    }

    pub fn active_match_count(&self) -> usize {
        usize::from(self.modes.match_case)
            + usize::from(self.modes.match_path)
            + usize::from(self.modes.whole_word)
            + usize::from(self.modes.regex_mode)
            + usize::from(self.modes.match_diacritics)
    }

    pub fn active_view_departures(&self) -> usize {
        usize::from(!self.include_hidden) + usize::from(self.skip_ignored)
    }

    pub fn has_active_filters(&self) -> bool {
        self.category != CategoryFilter::All
            || self.scope_dir.is_some()
            || self.active_match_count() > 0
            || self.active_view_departures() > 0
    }

    pub fn reset_filters(&mut self) {
        self.category = CategoryFilter::All;
        self.scope_dir = None;
        self.modes = QueryModes::default();
        self.include_hidden = true;
        self.skip_ignored = false;
        self.persist_prefs();
        self.focus_search_box = true;
        self.dispatch_user_active_lens();
    }

    pub fn open_palette(&mut self) {
        self.show_palette = true;
        self.palette_query.clear();
        self.palette_cursor = 0;
        self.focus_palette_input = true;
    }

    pub fn close_palette_and_refocus(&mut self) {
        self.show_palette = false;
        self.palette_query.clear();
        self.focus_search_box = true;
    }

    pub fn close_help_and_refocus(&mut self) {
        self.show_help_modal = false;
        self.focus_search_box = true;
    }

    pub fn close_content_bar(&mut self) {
        self.show_content_bar = false;
        self.content_input_focused = false;
        self.pending_content_at = None;
        self.bump_content_seq();
        self.content_searching = false;
        self.focus_search_box = true;
    }

    pub fn bump_content_seq(&mut self) {
        self.content_seq += 1;
        self.workers
            .latest_content_seq
            .store(self.content_seq, Ordering::Release);
    }

    pub fn set_show_preview(&mut self, show: bool) {
        self.cli_preview_override = None;
        self.show_preview = show;
        self.persist_prefs();
        if self.show_preview {
            self.maybe_load_preview();
        } else {
            self.inspected_override = None;
            self.clear_preview();
        }
    }

    pub fn inspect_storage_file(&mut self, f: FileStat) {
        let p = std::path::Path::new(&f.path);
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| f.path.clone());
        let parent = p
            .parent()
            .map(|d| d.to_string_lossy().into_owned())
            .unwrap_or_else(|| "/".into());
        let mtime_sec = fs::symlink_metadata(&f.path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let is_symlink = fs::symlink_metadata(&f.path).is_ok_and(|m| m.file_type().is_symlink());
        self.inspected_override = Some(SearchHit {
            path: f.path.clone(),
            name,
            parent,
            size: f.size,
            mtime_sec,
            is_dir: false,
            is_symlink,
            match_start: None,
            match_end: None,
        });
        self.show_preview = true;
        self.load_explicit_preview(f.path, None);
    }

    pub fn inspect_content_hit(&mut self, path: String, line: usize) {
        if let Some(pos) = self.hits.iter().position(|h| h.path == path) {
            self.inspected_override = None;
            self.selection.select_single(pos, &self.hits);
            self.scroll_to_selected = true;
        } else {
            let p = std::path::Path::new(&path);
            let meta = fs::symlink_metadata(&path).ok();
            let size = meta.as_ref().map_or(0, |m| m.len());
            let mtime_sec = meta
                .as_ref()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs() as i64);
            let is_symlink = meta.is_some_and(|m| m.file_type().is_symlink());
            self.inspected_override = Some(SearchHit {
                name: p
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.clone()),
                parent: p
                    .parent()
                    .map(|d| d.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "/".into()),
                path: path.clone(),
                size,
                mtime_sec,
                is_dir: false,
                is_symlink,
                match_start: None,
                match_end: None,
            });
        }
        self.show_preview = true;
        self.load_explicit_preview(path, Some(line));
    }

    fn clear_preview(&mut self) {
        self.preview_path.clear();
        self.preview_focus_line = None;
        self.preview_scroll_to_focus = false;
        self.preview_loaded = None;
        self.preview_texture = None;
        self.preview_loading = false;
        self.previewed_sig = None;
    }

    pub fn maybe_load_preview(&mut self) {
        if !self.show_preview {
            return;
        }
        if let Some(hit) = self.inspected_hit()
            && (hit.path != self.preview_path || self.preview_loaded.is_none())
        {
            let path = hit.path.clone();
            let line = self.preview_focus_line;
            self.previewed_sig = Some((hit.size, hit.mtime_sec));
            self.load_explicit_preview(path, line);
        }
    }

    pub fn reload_preview_if_changed(&mut self) {
        if !self.show_preview || self.preview_path.is_empty() {
            return;
        }
        if let Some(hit) = self.inspected_hit()
            && hit.path == self.preview_path
        {
            let cur_sig = (hit.size, hit.mtime_sec);
            if self.previewed_sig != Some(cur_sig) {
                self.previewed_sig = Some(cur_sig);
                let p = self.preview_path.clone();
                let line = self.preview_focus_line;
                self.load_explicit_preview(p, line);
            }
        }
    }

    pub fn load_explicit_preview(&mut self, path: String, focus_line: Option<usize>) {
        self.preview_seq += 1;
        self.workers
            .latest_preview_seq
            .store(self.preview_seq, Ordering::Release);
        self.preview_path = path.clone();
        self.preview_focus_line = focus_line;
        self.preview_scroll_to_focus = focus_line.is_some();
        self.preview_loaded = None;
        self.preview_texture = None;
        self.preview_loading = true;
        let _ = self.workers.preview_tx.send(PreviewJob {
            seq: self.preview_seq,
            path,
            focus_line,
            include_hidden: self.include_hidden,
            skip_ignored: self.skip_ignored,
        });
    }

    pub fn cancel_hash_check(&mut self) {
        if let Some(ref c) = self.hash_cancel {
            c.store(true, Ordering::Relaxed);
        }
        self.hash_cancel = None;
        self.hash_computing = false;
    }

    pub fn cancel_compare_check(&mut self) {
        if let Some(ref c) = self.compare_cancel {
            c.store(true, Ordering::Relaxed);
        }
        self.compare_cancel = None;
        self.compare_computing = false;
    }

    pub fn start_hash_check(&mut self, key: (String, u64, i64), ctx: &egui::Context) {
        self.cancel_hash_check();
        self.hash_job_id += 1;
        let job_id = self.hash_job_id;
        let cancel = Arc::new(AtomicBool::new(false));
        self.hash_cancel = Some(Arc::clone(&cancel));
        self.hash_computing = true;
        spawn_hash_check(
            job_id,
            key,
            cancel,
            self.workers.evt_tx.clone(),
            ctx.clone(),
        );
    }

    pub fn start_compare_selected(&mut self, ctx: &egui::Context) {
        if self.lens == Lens::Storage {
            return;
        }
        let items: Vec<(String, u64, i64)> = self
            .selection
            .selected
            .iter()
            .filter_map(|&i| self.hits.get(i))
            .filter(|h| !h.is_dir)
            .map(|h| (h.path.clone(), h.size, h.mtime_sec))
            .collect();
        if items.len() < 2 {
            return;
        }
        self.cancel_compare_check();
        self.compare_job_id += 1;
        let job_id = self.compare_job_id;
        let cancel = Arc::new(AtomicBool::new(false));
        self.compare_cancel = Some(Arc::clone(&cancel));
        self.compare_computing = true;
        self.compare_verdict = None;
        spawn_compare_files(
            job_id,
            items,
            cancel,
            self.workers.evt_tx.clone(),
            ctx.clone(),
        );
    }

    pub fn dispatch_user_active_lens(&mut self) {
        if self.lens == Lens::Storage {
            self.dispatch_storage_stats();
        } else {
            self.dispatch_user_search();
        }
    }

    pub fn dispatch_search(&mut self) {
        self.dispatch_search_impl(false, false);
    }

    pub fn dispatch_user_search(&mut self) {
        self.dispatch_search_impl(true, false);
    }

    pub fn dispatch_storage_stats(&mut self) {
        self.storage_seq += 1;
        self.workers
            .latest_stats_seq
            .store(self.storage_seq, Ordering::Release);
        self.stats_loading = true;
        self.stats_error = None;
        let root_dir = self.effective_storage_root();
        let _ = self.workers.stats_tx.send(StatsJob {
            seq: self.storage_seq,
            root_dir,
            include_hidden: self.include_hidden,
            skip_ignored: self.skip_ignored,
        });
    }

    /// Background refresh: never interrupts active modals/trash/popups/Duplicates,
    /// preserves current scrolled row depth (`self.hits.len().max(PAGE_SIZE)`), and avoids row churn!
    pub fn maybe_dispatch_background_refresh(&mut self, any_popup_open: bool) -> bool {
        if self.search_in_flight_since.is_some()
            || self.pending_trash.is_some()
            || self.show_palette
            || self.show_help_modal
            || any_popup_open
            || self.last_user_activity.elapsed() < Duration::from_millis(1_500)
        {
            return false;
        }
        if self.lens == Lens::Storage {
            self.dispatch_storage_stats();
            true
        } else if self.lens != Lens::Duplicates {
            self.dispatch_search_impl(false, true);
            true
        } else {
            false
        }
    }

    fn dispatch_search_impl(&mut self, from_user_edit: bool, is_bg_refresh: bool) {
        if from_user_edit {
            self.files_sort_override = None;
        }
        // Immediate client-side syntax check!
        if let Some(syntax_err) = validate_query_syntax(&self.query, self.modes) {
            self.initial_response_received = true;
            self.search_seq += 1;
            self.displayed_seq = self.search_seq;
            self.workers
                .latest_search_seq
                .store(self.search_seq, Ordering::Release);
            self.search_in_flight_since = None;
            self.loading_more = false;
            self.query_error = Some(syntax_err);
            self.hits.clear();
            self.rows_display.clear();
            self.total_matches = 0;
            self.compare_verdict = None;
            return;
        }

        let (eff, eff_modes) = self.compose_query_and_modes();
        let eff_sort = self.effective_sort(&eff);
        let is_heavy_dupe = self.lens == Lens::Duplicates
            || contains_ascii_ci(&eff, "dupe:")
            || contains_ascii_ci(&eff, "sizedupe:");

        self.search_seq += 1;
        self.workers
            .latest_search_seq
            .store(self.search_seq, Ordering::Release);
        self.loading_more = false;
        self.in_flight_is_bg_refresh = is_bg_refresh;
        if !is_bg_refresh {
            self.search_in_flight_since = Some(Instant::now());
            self.compare_verdict = None;
        }

        // Include `eff_sort` in signature!
        let sig = format!(
            "{eff}|{eff_modes:?}|{eff_sort:?}|{}|{}",
            self.include_hidden, self.skip_ignored
        );
        if sig != self.last_dispatched_signature {
            if self.show_content_bar && !self.content_query.trim().is_empty() {
                self.pending_content_at = Some(Instant::now() + Duration::from_millis(220));
            } else {
                self.content_hits.clear();
                self.content_meta.clear();
            }
        }

        let req_limit = if is_bg_refresh {
            self.hits.len().max(PAGE_SIZE)
        } else {
            PAGE_SIZE
        };

        let _ = self.workers.search_tx.send(SearchJob {
            seq: self.search_seq,
            query: eff.clone(),
            modes: eff_modes,
            sort: eff_sort,
            limit: req_limit,
            offset: 0,
            append: false,
            is_heavy_dupe,
            include_hidden: self.include_hidden,
            skip_ignored: self.skip_ignored,
        });

        // Only auto-open `Inside files` from inline `content:` when the user edited the query.
        if from_user_edit
            && (contains_ascii_ci(&eff, "content:") || contains_ascii_ci(&eff, "zrg:"))
            && let Some(pat) = ParsedQuery::parse_with_modes(&eff, eff_modes).content_pattern
        {
            self.show_content_bar = true;
            if self.content_query != pat {
                self.content_query = pat;
            }
            self.pending_content_at = Some(Instant::now() + Duration::from_millis(220));
        }
    }

    pub fn request_next_page(&mut self) {
        if self.loading_more
            || self.displayed_seq != self.search_seq
            || (self.hits.len() as u64) >= self.total_matches
        {
            return;
        }
        self.loading_more = true;
        let (eff, eff_modes) = self.compose_query_and_modes();
        let eff_sort = self.effective_sort(&eff);
        let is_heavy_dupe = self.lens == Lens::Duplicates
            || contains_ascii_ci(&eff, "dupe:")
            || contains_ascii_ci(&eff, "sizedupe:");
        let _ = self.workers.search_tx.send(SearchJob {
            seq: self.search_seq,
            query: eff,
            modes: eff_modes,
            sort: eff_sort,
            limit: PAGE_SIZE,
            offset: self.hits.len(),
            append: true,
            is_heavy_dupe,
            include_hidden: self.include_hidden,
            skip_ignored: self.skip_ignored,
        });
    }

    pub fn dispatch_content_search(&mut self) {
        self.pending_content_at = None;
        let pat = self.content_query.trim().to_string();
        self.bump_content_seq();
        if pat.is_empty() {
            self.content_hits.clear();
            self.content_meta.clear();
            self.content_is_error = false;
            self.content_searching = false;
            return;
        }
        self.content_searching = true;
        self.content_is_error = false;
        let (eff, eff_modes) = self.compose_query_and_modes();
        let _ = self.workers.content_tx.send(ContentJob {
            seq: self.content_seq,
            query: eff,
            modes: eff_modes,
            pattern: pat,
            is_regex: self.content_regex,
            include_hidden: self.include_hidden,
            skip_ignored: self.skip_ignored,
        });
    }

    pub fn push_history(&mut self) {
        let q = self.query.trim().to_string();
        if !q.is_empty() && self.history.last().map(String::as_str) != Some(&q) {
            self.history.push(q);
            if self.history.len() > 64 {
                self.history.remove(0);
            }
            save_history(&self.history);
        }
        self.history_pos = None;
    }

    pub fn set_info_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some(Toast {
            message: msg.into(),
            is_warning: false,
            created_at: Instant::now(),
        });
    }

    pub fn set_warn_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some(Toast {
            message: msg.into(),
            is_warning: true,
            created_at: Instant::now(),
        });
    }

    pub fn is_indexing(&self) -> bool {
        self.reindex_pending
            || self
                .daemon_status
                .as_ref()
                .is_some_and(|s| s.indexing_in_progress)
    }

    pub fn build_enter_action(&self, ctrl_reveal: bool) -> Option<UiAction> {
        let hit = self.inspected_hit()?;
        let name = clean_entry_name(hit, &self.home_prefix).into_owned();
        if ctrl_reveal {
            Some(UiAction::Reveal(hit.path.clone()))
        } else {
            Some(UiAction::Open {
                path: hit.path.clone(),
                name,
            })
        }
    }

    pub fn execute_action(&mut self, ctx: &egui::Context, action: UiAction) {
        match action {
            UiAction::Open { path, name } => {
                self.push_history();
                let multi_count = self.selection.selected.len();
                let evt_tx = self.workers.evt_tx.clone();
                let ctx_c = ctx.clone();
                let res = open_in_desktop_checked(
                    &path,
                    Some(Box::new(move |err| {
                        let _ = evt_tx.send(WorkerEvt::ActionWarning(err));
                        ctx_c.request_repaint();
                    })),
                );
                match res {
                    Ok(()) => {
                        if multi_count > 1 {
                            self.set_info_toast(format!(
                                "Opened {name} (primary of {multi_count} selected)"
                            ));
                        } else {
                            self.set_info_toast(format!("Opened {name}"));
                        }
                    }
                    Err(e) => self.set_warn_toast(e),
                }
                self.focus_search_box = true;
            }
            UiAction::OpenAtLine { path, line } => {
                self.push_history();
                match open_at_line(&path, line) {
                    Ok(msg) => self.set_info_toast(msg),
                    Err(e) => self.set_warn_toast(e),
                }
                self.focus_search_box = true;
            }
            UiAction::Reveal(path) => {
                self.push_history();
                let evt_tx = self.workers.evt_tx.clone();
                let ctx_c = ctx.clone();
                let res = reveal_in_file_manager_checked(
                    &path,
                    Some(Box::new(move |err| {
                        let _ = evt_tx.send(WorkerEvt::ActionWarning(err));
                        ctx_c.request_repaint();
                    })),
                );
                match res {
                    Ok(()) => self.set_info_toast("Revealed in folder"),
                    Err(e) => self.set_warn_toast(e),
                }
                self.focus_search_box = true;
            }
            UiAction::OpenTerminal(dir) => {
                match open_terminal_at(&dir) {
                    Ok(()) => self.set_info_toast("Opened terminal"),
                    Err(e) => self.set_warn_toast(e),
                }
                self.focus_search_box = true;
            }
            UiAction::CopyText { text, toast } => {
                ctx.copy_text(text);
                self.set_info_toast(toast);
                self.focus_search_box = true;
            }
            UiAction::CopySelectedPaths => {
                let targets = self.action_target_paths();
                if !targets.is_empty() {
                    let count = targets.len();
                    ctx.copy_text(targets.join("\n"));
                    let toast = if count > 1 {
                        format!("Copied {count} paths")
                    } else {
                        "Copied path".into()
                    };
                    self.set_info_toast(toast);
                }
            }
            UiAction::CompareSelectedFiles => {
                self.show_preview = true;
                self.start_compare_selected(ctx);
            }
            UiAction::SetScope(new_scope) => {
                self.inspected_override = None;
                // Keep `Some("/")` in `Storage` so clicking `/` inspects all drives!
                self.scope_dir = match new_scope {
                    Some(s) if s == "/" && self.lens == Lens::Storage => Some("/".into()),
                    Some(s) if !s.is_empty() && s != "/" => Some(s),
                    _ => None,
                };
                self.storage_cursor = 0;
                self.focus_search_box = true;
                self.dispatch_user_active_lens();
            }
            UiAction::SetLens(lens) => {
                self.auto_opened_recent = false;
                if self.lens != lens {
                    self.inspected_override = None;
                    if self.lens == Lens::Storage && self.scope_dir.as_deref() == Some("/") {
                        self.scope_dir = None;
                    }
                    self.lens = lens;
                    self.focus_search_box = true;
                    self.dispatch_user_active_lens();
                }
            }
            UiAction::SetDuplicates(kind) => {
                self.auto_opened_recent = false;
                self.inspected_override = None;
                self.lens = Lens::Duplicates;
                self.dup_kind = kind;
                self.focus_search_box = true;
                self.dispatch_user_search();
            }
            UiAction::TogglePreview => {
                self.set_show_preview(!self.show_preview);
                self.focus_search_box = true;
            }
            UiAction::ToggleContentBar => {
                if self.show_content_bar {
                    self.close_content_bar();
                } else {
                    self.show_content_bar = true;
                    self.focus_content_box = true;
                    // Below 540px height, hide bottom preview so two bottom drawers never crush the table!
                    let screen = ctx.content_rect();
                    if screen.width() < 900.0 && screen.height() < 540.0 && self.show_preview {
                        self.show_preview = false;
                    }
                    if !self.content_query.trim().is_empty() {
                        self.dispatch_content_search();
                    }
                }
            }
            UiAction::ToggleCase => {
                self.modes.match_case = !self.modes.match_case;
                self.dispatch_search();
            }
            UiAction::TogglePathMode => {
                self.modes.match_path = !self.modes.match_path;
                self.dispatch_search();
            }
            UiAction::ToggleWholeWord => {
                self.modes.whole_word = !self.modes.whole_word;
                self.dispatch_search();
            }
            UiAction::ToggleRegex => {
                self.modes.regex_mode = !self.modes.regex_mode;
                self.dispatch_search();
            }
            UiAction::ToggleDiacritics => {
                self.modes.match_diacritics = !self.modes.match_diacritics;
                self.dispatch_search();
            }
            UiAction::ToggleHidden => {
                self.include_hidden = !self.include_hidden;
                self.persist_prefs();
                self.dispatch_user_active_lens();
            }
            UiAction::ToggleSkipIgnored => {
                self.skip_ignored = !self.skip_ignored;
                self.persist_prefs();
                self.dispatch_user_active_lens();
            }
            UiAction::CycleTheme => {
                self.cli_theme_override = None;
                self.prefs.theme_mode = self.prefs.theme_mode.cycle();
                let dark = self.prefs.theme_mode.resolve_dark(ctx);
                self.theme = Theme::for_dark(dark);
                self.theme.apply(ctx);
                self.persist_prefs();
                self.set_info_toast(self.prefs.theme_mode.label());
            }
            UiAction::ToggleBookmarkCurrent => {
                self.toggle_bookmark(None);
            }
            UiAction::ApplyBookmark { query, scope } => {
                self.push_history();
                self.auto_opened_recent = false;
                self.inspected_override = None;
                // Always run bookmarks in `Files` + `All`!
                self.lens = Lens::Files;
                self.category = CategoryFilter::All;
                self.query = query;
                self.scope_dir = scope;
                self.focus_search_box = true;
                self.dispatch_user_search();
            }
            UiAction::ExportCsv => self.export_csv(),
            UiAction::TriggerReindex => {
                if !self.is_indexing() {
                    self.reindex_pending = true;
                    let base_built = self.daemon_status.as_ref().map(|s| s.built_unix_sec);
                    self.reindex_baseline = Some((Instant::now(), base_built));
                    let _ = self.workers.status_tx.send(StatusJob::TriggerReindex);
                }
            }
            UiAction::OpenHelp => {
                self.show_help_modal = true;
            }
            UiAction::AskTrash(paths) => {
                if self.trash_in_flight {
                    self.set_info_toast("Previous Trash move still finishing…");
                } else if !paths.is_empty() {
                    self.pending_trash = Some(paths);
                    self.focus_trash_keep = true;
                }
            }
            UiAction::AskTrashSelected => {
                if self.trash_in_flight {
                    self.set_info_toast("Previous Trash move still finishing…");
                } else {
                    let paths = self.action_target_paths();
                    if !paths.is_empty() {
                        self.pending_trash = Some(paths);
                        self.focus_trash_keep = true;
                    }
                }
            }
        }
    }

    pub fn toggle_bookmark(&mut self, custom_label: Option<String>) {
        let q = self.query.trim().to_string();
        if q.is_empty() && self.scope_dir.is_none() {
            self.set_info_toast("Type a search or set a folder scope to bookmark");
            return;
        }
        if let Some(pos) = self
            .bookmarks
            .iter()
            .position(|b| b.query == q && b.scope == self.scope_dir)
        {
            self.bookmarks.remove(pos);
            save_bookmarks(&self.bookmarks);
            self.set_info_toast("Removed bookmark");
        } else {
            let default_lbl = match (&self.scope_dir, q.is_empty()) {
                (Some(sc), true) => format!("In {}", self.shorten_path(sc)),
                (Some(sc), false) => format!("{q} in {}", self.shorten_path(sc)),
                (None, _) => q.clone(),
            };
            let label = custom_label
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or(default_lbl);
            self.bookmarks.push(Bookmark {
                label,
                query: q,
                scope: self.scope_dir.clone(),
            });
            save_bookmarks(&self.bookmarks);
            self.bookmark_name_draft.clear();
            self.set_info_toast("Saved bookmark");
        }
    }

    /// Dispatches non-blocking Trash execution on `zf-ui-trash`.
    pub fn perform_trash(&mut self, paths: &[String], _ctx: &egui::Context) {
        if paths.is_empty() || self.trash_in_flight {
            return;
        }
        self.trash_in_flight = true;
        self.set_info_toast("Moving to desktop Trash…");
        let _ = self
            .workers
            .status_tx
            .send(StatusJob::TrashPaths(paths.to_vec()));
    }

    fn export_csv(&mut self) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        // Support CSV export in `Storage` lens too!
        if self.lens == Lens::Storage {
            let Some(ref st) = self.storage_stats else {
                self.set_info_toast("No storage breakdown to export yet");
                return;
            };
            let dest = resolve_export_dir().join(format!("zenfind-storage-{ts}.csv"));
            let mut out = String::from("Section,Name,Path,Files,Folders,Bytes\n");
            for s in &st.top_subdirs {
                let child = if st.path == "/" {
                    format!("/{}", s.name)
                } else {
                    format!("{}/{}", st.path.trim_end_matches('/'), s.name)
                };
                out.push_str(&format!(
                    "Subfolder,{},{},{},{},{}\n",
                    safe_csv_cell(&s.name),
                    safe_csv_cell(&child),
                    s.files,
                    s.dirs,
                    s.bytes
                ));
            }
            for e in &st.top_extensions {
                out.push_str(&format!(
                    "Extension,{},,{},0,{}\n",
                    safe_csv_cell(&e.ext),
                    e.files,
                    e.bytes
                ));
            }
            for f in &st.largest_files {
                out.push_str(&format!(
                    "LargestFile,,{},1,0,{}\n",
                    safe_csv_cell(&f.path),
                    f.size
                ));
            }
            match fs::write(&dest, out) {
                Ok(()) => self.set_info_toast(format!(
                    "Exported storage report to {}",
                    self.shorten_path(&dest.to_string_lossy())
                )),
                Err(e) => self.set_warn_toast(format!("Export failed: {e}")),
            }
            return;
        }

        if self.hits.is_empty() {
            self.set_info_toast("Nothing to export");
            return;
        }
        let dest = resolve_export_dir().join(format!("zenfind-results-{ts}.csv"));
        let mut out = String::from("Name,Folder,Path,Size,Modified,Type\n");
        for (h, disp) in self.hits.iter().zip(&self.rows_display) {
            out.push_str(&format!(
                "{},{},{},{},{},{}\n",
                safe_csv_cell(&clean_entry_name(h, &self.home_prefix)),
                safe_csv_cell(&h.parent),
                safe_csv_cell(&h.path),
                h.size,
                safe_csv_cell(&disp.mtime_str),
                if h.is_dir { "Folder" } else { "File" }
            ));
        }
        match fs::write(&dest, out) {
            Ok(()) => {
                let suffix = if self.total_matches > self.hits.len() as u64 {
                    format!(" (of {} total matches)", format_count(self.total_matches))
                } else {
                    String::new()
                };
                let rnoun = if self.hits.len() == 1 { "row" } else { "rows" };
                self.set_info_toast(format!(
                    "Exported {} {rnoun}{suffix} to {}",
                    format_count(self.hits.len() as u64),
                    self.shorten_path(&dest.to_string_lossy())
                ));
            }
            Err(e) => self.set_warn_toast(format!("Export failed: {e}")),
        }
    }

    pub fn rebuild_row_displays(&mut self) {
        let scope_ref = self.scope_dir.as_deref();
        self.rows_display = self
            .hits
            .iter()
            .map(|h| build_row_display(h, &self.home_prefix, scope_ref))
            .collect();
    }

    pub fn drain_events(&mut self, ctx: &egui::Context) {
        while let Ok(evt) = self.workers.evt_rx.try_recv() {
            match evt {
                WorkerEvt::SearchResult {
                    seq,
                    append,
                    response,
                    source,
                    query_error,
                } if seq == self.search_seq => {
                    self.initial_response_received = true;
                    let was_bg = self.in_flight_is_bg_refresh && !append;
                    self.search_in_flight_since = None;
                    self.in_flight_is_bg_refresh = false;
                    self.loading_more = false;
                    self.displayed_seq = seq;
                    self.result_source = source;
                    self.query_error = query_error;
                    self.total_matches = response.total_matches;
                    self.last_elapsed_us = response.elapsed_us;
                    if response.indexed_total > 0 {
                        self.indexed_total = response.indexed_total;
                    }

                    let (eff, eff_modes) = self.compose_query_and_modes();
                    let eff_sort = self.effective_sort(&eff);
                    let eff_sig = format!(
                        "{eff}|{eff_modes:?}|{eff_sort:?}|{}|{}",
                        self.include_hidden, self.skip_ignored
                    );
                    let same_query = append || was_bg || eff_sig == self.last_dispatched_signature;
                    self.last_dispatched_signature = eff_sig;

                    if append {
                        let scope_ref = self.scope_dir.as_deref();
                        for h in response.hits {
                            self.rows_display.push(build_row_display(
                                &h,
                                &self.home_prefix,
                                scope_ref,
                            ));
                            self.hits.push(h);
                        }
                    } else if was_bg && hits_unchanged(&self.hits, &response.hits) {
                        // Zero UI churn when live background events didn't affect visible hits!
                    } else {
                        self.hits = response.hits;
                        self.rebuild_row_displays();
                        self.selection.on_new_hits(&self.hits, same_query);
                        self.sync_compare_verdict_to_selection();
                        if !same_query {
                            self.scroll_to_top = true;
                            self.preview_focus_line = None;
                            self.inspected_override = None;
                        }
                        if was_bg {
                            self.reload_preview_if_changed();
                        } else {
                            self.maybe_load_preview();
                        }
                    }

                    if let Some((wanted_seq, ctrl_reveal)) = self.pending_enter
                        && wanted_seq == seq
                    {
                        self.pending_enter = None;
                        if let Some(act) = self.build_enter_action(ctrl_reveal) {
                            self.execute_action(ctx, act);
                        }
                    }
                }
                WorkerEvt::StatsResult {
                    seq,
                    result,
                    source,
                } if seq == self.storage_seq => {
                    self.initial_response_received = true;
                    self.stats_loading = false;
                    self.result_source = source;
                    match result {
                        Ok(st) => {
                            self.last_elapsed_us = st.elapsed_us;
                            self.storage_stats = Some(st);
                            self.stats_error = None;
                        }
                        Err(e) => {
                            self.stats_error = Some(e);
                        }
                    }
                }
                WorkerEvt::ContentResult { seq, result } if seq == self.content_seq => {
                    self.content_searching = false;
                    match result {
                        Ok(res) => {
                            self.content_is_error = false;
                            let cap_note = if res.truncated
                                || res.searched_files >= 1_200
                                || res.hits.len() >= 300
                            {
                                " · limit reached, narrow file filter for more"
                            } else {
                                ""
                            };
                            let mnoun = if res.hits.len() == 1 {
                                "match"
                            } else {
                                "matches"
                            };
                            let fnoun = if res.searched_files == 1 {
                                "file"
                            } else {
                                "files"
                            };
                            self.content_meta = format!(
                                "{} {mnoun} across {} {fnoun} ({:.1} ms){cap_note}",
                                format_count(res.hits.len() as u64),
                                format_count(res.searched_files as u64),
                                res.elapsed_us as f64 / 1000.0,
                            );
                            self.content_hits = res.hits;
                        }
                        Err(e) => {
                            self.content_hits.clear();
                            self.content_is_error = true;
                            self.content_meta = e;
                        }
                    }
                }
                WorkerEvt::PreviewLoaded {
                    seq,
                    path,
                    focus_line,
                    loaded,
                } if seq == self.preview_seq && path == self.preview_path => {
                    self.preview_loading = false;
                    self.preview_focus_line = focus_line;
                    self.preview_scroll_to_focus = focus_line.is_some();
                    if let PreviewBody::Image { ref image, .. } = loaded.body {
                        self.preview_texture = Some(ctx.load_texture(
                            format!("preview:{seq}:{path}"),
                            image.clone(),
                            TextureOptions::LINEAR,
                        ));
                    } else {
                        self.preview_texture = None;
                    }
                    self.preview_loaded = Some(loaded);
                }
                WorkerEvt::HashComputed {
                    job_id,
                    key,
                    result,
                } => {
                    if job_id == self.hash_job_id {
                        self.hash_computing = false;
                    }
                    match result {
                        Ok((_, hex)) => {
                            if self.sha256_cache.len() >= 256 {
                                self.sha256_cache.clear();
                            }
                            self.sha256_cache.insert(key, hex);
                        }
                        Err(e) => self.set_warn_toast(e),
                    }
                }
                WorkerEvt::HashCached { key, hex } => {
                    if self.sha256_cache.len() >= 256 {
                        self.sha256_cache.clear();
                    }
                    self.sha256_cache.insert(key, hex);
                }
                WorkerEvt::CompareComputed {
                    job_id,
                    paths,
                    summary,
                    identical,
                } => {
                    if job_id == self.compare_job_id {
                        self.compare_computing = false;
                        self.compare_verdict = Some(CompareVerdict {
                            paths,
                            summary,
                            identical,
                        });
                        self.sync_compare_verdict_to_selection();
                    }
                }
                WorkerEvt::TrashFinished(outcome) => {
                    self.trash_in_flight = false;
                    if !outcome.moved.is_empty() {
                        let removed: HashSet<&str> =
                            outcome.moved.iter().map(String::as_str).collect();
                        if self
                            .inspected_override
                            .as_ref()
                            .is_some_and(|h| removed.contains(h.path.as_str()))
                        {
                            self.inspected_override = None;
                        }
                        self.hits.retain(|h| !removed.contains(h.path.as_str()));
                        self.rebuild_row_displays();
                        self.total_matches = self
                            .total_matches
                            .saturating_sub(outcome.moved.len() as u64);
                        self.selection.on_new_hits(&self.hits, true);
                        self.sync_compare_verdict_to_selection();
                        self.maybe_load_preview();
                    }
                    if outcome.failed.is_empty() {
                        let n = outcome.moved.len();
                        self.set_info_toast(if n == 1 {
                            "Moved 1 item to Trash (restore anytime from desktop Trash)".into()
                        } else {
                            format!("Moved {n} items to Trash (restore anytime from desktop Trash)")
                        });
                    } else if outcome.moved.is_empty() {
                        self.set_warn_toast(outcome.failed[0].1.clone());
                    } else {
                        self.set_warn_toast(format!(
                            "Moved {} to Trash; {} could not be moved ({})",
                            outcome.moved.len(),
                            outcome.failed.len(),
                            outcome.failed[0].1
                        ));
                    }
                    self.focus_search_box = true;
                }
                WorkerEvt::Status {
                    daemon,
                    daemon_busy,
                    offline_entries,
                    offline_built_sec,
                } => {
                    self.initial_response_received = true;
                    let any_popup_open = egui::Popup::is_any_open(ctx);
                    let had_daemon = self.daemon_status.is_some();
                    self.daemon_busy = daemon_busy;

                    // If the daemon socket accepted `connect()` and simply timed out under heavy load,
                    // keep our last known `daemon_status` rather than flashing "Offline index"!
                    if daemon.is_none() && daemon_busy && had_daemon {
                        continue;
                    }

                    let now_indexing = daemon.as_ref().is_some_and(|s| s.indexing_in_progress);

                    if self.reindex_pending {
                        match &daemon {
                            Some(st) if !st.indexing_in_progress => {
                                let built_advanced =
                                    self.reindex_baseline.is_some_and(|(t0, prev_b)| {
                                        Some(st.built_unix_sec) != prev_b
                                            || t0.elapsed() >= Duration::from_millis(1_400)
                                    });
                                if self.was_indexing || built_advanced {
                                    self.reindex_pending = false;
                                    self.reindex_baseline = None;
                                    self.set_info_toast("Index refreshed");
                                    self.dispatch_user_active_lens();
                                }
                            }
                            None if had_daemon && !daemon_busy => {
                                self.reindex_pending = false;
                                self.reindex_baseline = None;
                                self.set_warn_toast(
                                    "Daemon disconnected during reindex; using offline index",
                                );
                            }
                            _ => {}
                        }
                    } else if self.was_indexing && !now_indexing {
                        self.set_info_toast("Index refreshed");
                        self.dispatch_user_active_lens();
                    }
                    self.was_indexing = now_indexing;

                    if let Some(ref st) = daemon {
                        self.indexed_total = st.entry_count;
                        if !had_daemon {
                            self.last_live_events_seen = st.live_events_total;
                            let _ = self.maybe_dispatch_background_refresh(any_popup_open);
                        } else if st.live_events_total != self.last_live_events_seen
                            && self.maybe_dispatch_background_refresh(any_popup_open)
                        {
                            self.last_live_events_seen = st.live_events_total;
                        }
                    } else if offline_entries > 0 {
                        self.indexed_total = offline_entries;
                        self.offline_built_sec = offline_built_sec;
                    }
                    self.daemon_status = daemon;
                }
                WorkerEvt::ReindexStarted { message } => {
                    self.reindex_pending = true;
                    self.set_info_toast(message);
                }
                WorkerEvt::ReindexFinished { ok, message } => {
                    self.reindex_pending = false;
                    self.reindex_baseline = None;
                    if ok {
                        self.set_info_toast(message);
                        let _ = self.workers.status_tx.send(StatusJob::Refresh);
                        self.dispatch_user_active_lens();
                    } else {
                        self.set_warn_toast(message);
                    }
                }
                WorkerEvt::ActionWarning(w) => {
                    self.set_warn_toast(w);
                }
                WorkerEvt::WorkerPanic { kind, seq, message } => {
                    match kind {
                        WorkerKind::Search if seq == self.search_seq => {
                            self.search_in_flight_since = None;
                            self.loading_more = false;
                        }
                        WorkerKind::Stats if seq == self.storage_seq => {
                            self.stats_loading = false;
                        }
                        WorkerKind::Preview if seq == self.preview_seq => {
                            self.preview_loading = false;
                        }
                        WorkerKind::Content if seq == self.content_seq => {
                            self.content_searching = false;
                        }
                        _ => {}
                    }
                    self.set_warn_toast(message);
                }
                _ => {}
            }
        }
    }
}

fn hits_unchanged(a: &[SearchHit], b: &[SearchHit]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(x, y)| x.path == y.path && x.size == y.size && x.mtime_sec == y.mtime_sec)
}

pub fn build_row_display(h: &SearchHit, home_prefix: &str, scope_dir: Option<&str>) -> RowDisplay {
    let full_ts = format_timestamp(h.mtime_sec);
    let short_ts = full_ts
        .split_whitespace()
        .next()
        .unwrap_or(&full_ts)
        .to_string();
    RowDisplay {
        short_parent: format_folder_column(&h.parent, home_prefix, scope_dir, 56),
        size_str: if h.is_dir {
            "Folder".into()
        } else {
            format_bytes(h.size)
        },
        mtime_str: full_ts,
        mtime_short: short_ts,
    }
}

pub fn extract_leading_scope(raw: &str) -> (Option<String>, String) {
    let trimmed = raw.trim_start();
    let Some(rest) = trimmed.strip_prefix("in:") else {
        return (None, raw.to_string());
    };
    if let Some(quoted) = rest.strip_prefix('"') {
        if let Some(end_q) = quoted.find('"') {
            let dir = quoted[..end_q].to_string();
            let tail = quoted[end_q + 1..].trim_start().to_string();
            if dir.starts_with('/') {
                return (Some(dir), tail);
            }
        }
        return (None, raw.to_string());
    }
    let (dir, tail) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
    if dir.starts_with('/') {
        (Some(dir.to_string()), tail.trim_start().to_string())
    } else {
        (None, raw.to_string())
    }
}

pub fn format_index_age(built_unix_sec: i64) -> String {
    if built_unix_sec <= 0 {
        return "cached".into();
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(built_unix_sec);
    let secs = (now - built_unix_sec).max(0);
    if secs < 60 {
        "just now".into()
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86_400 {
        format!("{}h ago", secs / 3600)
    } else {
        format!("{}d ago", secs / 86_400)
    }
}

pub fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    nb.is_empty() || hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb))
}
