//! Core `ZenFindApp` state machine, Lenses (`Files | Storage | Recent | Duplicates`),
//! per-view sort memory, non-jarring background refresh, auto-upgrade from initial `Recent` on typing,
//! `inspected_override`, SHA-256 cache & multi-file compare, and live reindex tracking.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use eframe::egui::{self, TextureHandle, TextureOptions};
use zenfind_core::paths::{home_dir, str_is_under_dir};
use zenfind_core::protocol::DaemonStatus;
use zenfind_core::query::{ParsedQuery, QueryModes, SortBy, compose_filtered_query};
use zenfind_core::search::{DirStats, FileStat, SearchHit};
use zenfind_core::zengrep::ContentHit;
use zenfind_core::{csv_escape, format_bytes, format_count, format_timestamp};

use crate::desktop::{
    TrashGuard, open_at_line, open_in_desktop_checked, open_terminal_at,
    reveal_in_file_manager_checked,
};
use crate::drag_out::{DragOutManager, DragRequest};
use crate::preview::{LoadedPreview, PreviewBody};
use crate::selection::SelectionState;
use crate::store::{
    Bookmark, UserPrefs, load_bookmarks, load_history, load_prefs, sanitize_tsv_field,
    save_bookmarks, save_history, save_prefs,
};
use crate::theme::{Theme, ThemeMode, install_system_fonts};
use crate::widgets::{
    clean_entry_name, count_label, format_folder_column, join_child_path, path_leaf_or, step_up_dir,
};
use crate::worker::{
    CONTENT_MAX_FILES, CONTENT_MAX_HITS, ContentJob, FolderSuggestJob, PathCheckJob, PreviewJob,
    ResultSource, SearchJob, StatsJob, StatusJob, TrashGuards, WorkerEvt, WorkerKind, WorkerPool,
    spawn_common_folders, spawn_compare_files, spawn_encode_clipboard_png, spawn_export_csv,
    spawn_hash_check, spawn_native_folder_dialog, spawn_trash_guards, spawn_verify_redundant,
    validate_query_syntax,
};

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
fn hit_from_fallback(path: &Path, size: u64, mtime_sec: i64) -> SearchHit {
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
fn bump_seq(seq: &mut u64, latest: &AtomicU64) -> u64 {
    *seq += 1;
    latest.store(*seq, Ordering::Release);
    *seq
}

#[inline]
pub fn clamp_cursor(cursor: &mut usize, len: usize) {
    *cursor = if len == 0 { 0 } else { (*cursor).min(len - 1) };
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
    pub scope_back: Vec<Option<String>>,
    pub scope_fwd: Vec<Option<String>>,
    pub common_user_folders: Vec<(String, String)>,
    /// Last path-like query and whether the path worker found a folder there (`None` = no answer yet).
    pub pasted_check: Option<(String, Option<bool>)>,
    pub path_check_seq: u64,
    pub query: String,
    pub content_query: String,
    pub content_regex: bool,
    pub modes: QueryModes,
    pub category: CategoryFilter,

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
    /// Points the open Help list still has to scroll for keys pressed this frame (positive = down).
    pub help_scroll_delta: f32,
    pub show_palette: bool,
    pub show_folder_picker: bool,
    pub folder_picker_anchor: egui::Pos2,
    pub folder_query: String,
    pub folder_cursor: usize,
    pub folder_seq: u64,
    pub folder_displayed_seq: u64,
    pub folder_suggestions: Vec<String>,
    /// `Enter` pressed before suggestions for this `folder_seq` arrived; runs once they do.
    pub pending_folder_enter: Option<u64>,
    pub focus_folder_input: bool,
    pub folder_scroll_to_cursor: bool,

    pub drag_out: DragOutManager,
    pub os_drag_started_for_gesture: bool,
    pub release_primary_next_frame: bool,

    pub hits: Vec<SearchHit>,
    pub rows_display: Vec<RowDisplay>,
    pub dup_runs_sig: Option<(Lens, DuplicateKind, bool)>,
    pub total_matches: u64,
    pub indexed_total: u64,
    pub last_elapsed_us: u64,
    pub result_source: ResultSource,
    pub query_error: Option<String>,
    pub initial_response_received: bool,
    pub search_in_flight_since: Option<Instant>,
    pub in_flight_is_bg_refresh: bool,
    pub bg_refresh_not_before: Option<Instant>,
    pub bg_delta_not_before: Option<Instant>,
    pub last_bg_refresh_at: Option<Instant>,
    pub loading_more: bool,
    pub has_more: bool,
    pub next_offset: usize,

    pub selection: SelectionState,
    pub list_active: bool,
    pub hovered_row: Option<usize>,
    pub scroll_to_selected: bool,
    pub scroll_to_top: bool,
    pub visible_page_rows: usize,
    pub name_col_shown_w: f32,
    /// The Name column was just auto-sized by a double-click; keep that width next frame.
    pub adopt_name_col_w: bool,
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
    /// Last frame's Preview used its short one-row header, which has no room for a verdict.
    pub preview_header_compact: bool,
    pub cached_code_preview: RefCell<Option<CachedCodePreview>>,
    pub cached_trash_protected: RefCell<Option<(String, bool)>>,

    pub sha256_cache: HashMap<(String, u64, i64), String>,
    pub hash_computing_path: Option<String>,
    pub hash_job_id: u64,
    pub hash_cancel: Option<Arc<AtomicBool>>,
    pub compare_computing: bool,
    pub compare_job_id: u64,
    pub compare_cancel: Option<Arc<AtomicBool>>,
    pub compare_paths: Vec<String>,
    pub compare_verdict: Option<CompareVerdict>,
    pub redundant_computing: bool,
    pub redundant_job_id: u64,
    pub redundant_cancel: Option<Arc<AtomicBool>>,
    pub redundant_guards: HashMap<String, TrashGuard>,

    pub storage_seq: u64,
    pub storage_stats: Option<DirStats>,
    pub stats_loading: bool,
    pub stats_is_bg_refresh: bool,
    pub stats_error: Option<String>,
    pub storage_cursor: usize,
    pub storage_scroll_to_cursor: bool,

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
    pub frame_palette_entries: Vec<PaletteEntry>,
    pub frame_folder_choices: Vec<FolderChoice>,

    pub bookmark_name_draft: String,
    pub history: Vec<String>,
    pub history_pos: Option<usize>,
    pub history_draft: String,
    pub bookmarks: Vec<Bookmark>,

    pub pending_trash: Option<Vec<String>>,
    pub pending_trash_guards: HashMap<String, TrashGuard>,
    /// Confirm stays disabled until the guard worker has snapshotted every pending path.
    pub pending_trash_guards_ready: bool,
    pub trash_guard_seq: u64,
    pub trash_guard_cancel: Option<Arc<AtomicBool>>,
    pub pending_trash_prompt: String,
    pub focus_trash_keep: bool,
    pub trash_in_flight: bool,

    pub daemon_status: Option<DaemonStatus>,
    pub daemon_busy: bool,
    pub offline_built_sec: i64,
    pub was_indexing: bool,
    pub indexing_baseline: Option<(u64, i64)>,
    pub reindex_pending: bool,
    pub reindex_started_at: Option<Instant>,
    pub reindex_baseline: Option<(u64, i64)>,
    pub reindex_saw_in_progress: bool,
    pub last_live_index_sig: Option<(u64, u64, usize, u64, i64, u64)>,
    pub window_focused: bool,
    pub pending_live_refresh: bool,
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
        let theme = Theme::for_dark(eff_theme_mode.resolve_dark(&cc.egui_ctx));
        theme.apply(&cc.egui_ctx);

        let show_preview = opts.preview_override.unwrap_or(prefs.show_preview);
        let workers = WorkerPool::spawn(cc.egui_ctx.clone());
        let drag_out = DragOutManager::from_creation_context(cc);

        let home_prefix = home_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();

        let home = home_prefix.trim_end_matches('/');
        if !home.is_empty() {
            spawn_common_folders(home.into(), workers.evt_tx.clone(), cc.egui_ctx.clone());
        }

        let (extracted_scope, clean_query) = if opts.initial_scope.is_some() {
            (opts.initial_scope, opts.initial_query)
        } else {
            extract_leading_scope(&opts.initial_query)
        };

        let auto_opened_recent = opts.initial_lens.is_none()
            && clean_query.trim().is_empty()
            && extracted_scope.is_none();
        let default_lens = opts.initial_lens.unwrap_or(if auto_opened_recent {
            Lens::Recent
        } else {
            Lens::Files
        });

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
            scope_back: Vec::new(),
            scope_fwd: Vec::new(),
            common_user_folders: Vec::new(),
            pasted_check: None,
            path_check_seq: 0,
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
            help_scroll_delta: 0.0,
            show_palette: opts.open_palette,
            show_folder_picker: opts.open_folder_picker,
            folder_picker_anchor: egui::Pos2::new(14.0, 44.0),
            folder_query: String::new(),
            folder_cursor: 0,
            folder_seq: 0,
            folder_displayed_seq: 0,
            folder_suggestions: Vec::new(),
            pending_folder_enter: None,
            focus_folder_input: opts.open_folder_picker,
            folder_scroll_to_cursor: false,
            drag_out,
            os_drag_started_for_gesture: false,
            release_primary_next_frame: false,
            prefs,
            hits: Vec::new(),
            rows_display: Vec::new(),
            dup_runs_sig: None,
            total_matches: 0,
            indexed_total: 0,
            last_elapsed_us: 0,
            result_source: ResultSource::NoIndex,
            query_error: None,
            initial_response_received: false,
            search_in_flight_since: None,
            in_flight_is_bg_refresh: false,
            bg_refresh_not_before: None,
            bg_delta_not_before: None,
            last_bg_refresh_at: None,
            loading_more: false,
            has_more: false,
            next_offset: 0,
            selection: SelectionState::default(),
            list_active: false,
            hovered_row: None,
            scroll_to_selected: false,
            scroll_to_top: false,
            visible_page_rows: 20,
            name_col_shown_w: 0.0,
            adopt_name_col_w: false,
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
            preview_header_compact: false,
            cached_code_preview: RefCell::new(None),
            cached_trash_protected: RefCell::new(None),
            sha256_cache: HashMap::new(),
            hash_computing_path: None,
            hash_job_id: 0,
            hash_cancel: None,
            compare_computing: false,
            compare_job_id: 0,
            compare_cancel: None,
            compare_paths: Vec::new(),
            compare_verdict: None,
            redundant_computing: false,
            redundant_job_id: 0,
            redundant_cancel: None,
            redundant_guards: HashMap::new(),
            storage_seq: 0,
            storage_stats: None,
            stats_loading: false,
            stats_is_bg_refresh: false,
            stats_error: None,
            storage_cursor: 0,
            storage_scroll_to_cursor: false,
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
            frame_palette_entries: Vec::new(),
            frame_folder_choices: Vec::new(),
            bookmark_name_draft: String::new(),
            history: load_history(),
            history_pos: None,
            history_draft: String::new(),
            bookmarks: load_bookmarks(),
            pending_trash: None,
            pending_trash_guards: HashMap::new(),
            pending_trash_guards_ready: false,
            trash_guard_seq: 0,
            trash_guard_cancel: None,
            pending_trash_prompt: String::new(),
            focus_trash_keep: false,
            trash_in_flight: false,
            daemon_status: None,
            daemon_busy: false,
            offline_built_sec: 0,
            was_indexing: false,
            indexing_baseline: None,
            reindex_pending: false,
            reindex_started_at: None,
            reindex_baseline: None,
            reindex_saw_in_progress: false,
            last_live_index_sig: None,
            window_focused: true,
            pending_live_refresh: false,
            last_user_activity: now.checked_sub(Duration::from_secs(5)).unwrap_or(now),
            toast: None,
            search_seq: 0,
            displayed_seq: 0,
            last_dispatched_signature: String::new(),
            pending_enter: None,
            content_seq: 0,
            pending_content_at: None,
            focus_search_box: !opts.open_palette && !opts.open_help && !opts.open_folder_picker,
            select_all_search: false,
            last_status_poll: now,
            screenshot_out: opts.screenshot_out,
            screenshot_requested: false,
            frames_after_results: 0,
            workers,
        };
        if app.show_folder_picker {
            app.folder_cursor = app.checked_folder_index();
        }
        let _ = app.workers.status_tx.send(StatusJob::Refresh);
        app.dispatch_user_active_lens();
        app
    }

    pub fn is_settled(&self) -> bool {
        let main_ready = if self.lens == Lens::Storage {
            self.initial_response_received && !self.stats_loading
        } else {
            self.initial_response_received && self.search_in_flight_since.is_none()
        };
        main_ready
            && !self.redundant_computing
            && self.pending_content_at.is_none()
            && !self.content_searching
            && (!self.show_preview || !self.preview_loading)
    }

    pub fn note_user_activity(&mut self) {
        let now = Instant::now();
        self.last_user_activity = now;
        if now.duration_since(self.last_status_poll) >= Duration::from_secs(3) {
            self.last_status_poll = now;
            let _ = self.workers.status_tx.send(StatusJob::Kick);
        }
    }

    fn leave_storage_root_scope(&mut self) {
        if self.lens == Lens::Storage && self.scope_dir.as_deref() == Some("/") {
            self.scope_dir = None;
        }
    }

    pub fn upgrade_lens_on_query_edit(&mut self) {
        if self.auto_opened_recent {
            self.auto_opened_recent = false;
            if self.lens == Lens::Recent {
                self.lens = Lens::Files;
            }
        }
        if self.lens == Lens::Storage {
            self.leave_storage_root_scope();
            self.lens = Lens::Files;
        }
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
        (self.lens != Lens::Storage)
            .then(|| {
                self.selection
                    .primary(self.hits.len())
                    .and_then(|i| self.hits.get(i))
            })
            .flatten()
    }

    pub fn inspected_hit(&self) -> Option<&SearchHit> {
        if self.lens == Lens::Storage {
            self.inspected_override.as_ref()
        } else {
            self.inspected_override
                .as_ref()
                .or_else(|| self.primary_selected_hit())
        }
    }

    /// Uses the preview worker's verdict when it has one; until then a lexical check with no
    /// filesystem access, which is never cached.
    pub fn is_inspected_trash_protected(&self, path: &str) -> bool {
        match *self.cached_trash_protected.borrow() {
            Some((ref cached_path, protected)) if cached_path == path => protected,
            _ => crate::desktop::is_protected_trash_lexical(path),
        }
    }

    pub fn action_target_paths(&self) -> Vec<String> {
        if let Some(ref ov) = self.inspected_override {
            return vec![ov.path.clone()];
        }
        if self.lens == Lens::Storage {
            Vec::new()
        } else {
            self.selection.selected_paths_vec(&self.hits)
        }
    }

    pub fn action_target_count(&self) -> usize {
        if self.inspected_override.is_some() {
            1
        } else if self.lens == Lens::Storage {
            0
        } else {
            self.selection
                .selected
                .iter()
                .filter(|&&k| k < self.hits.len())
                .count()
        }
    }

    /// Files the Preview "Compare" button would act on. Zero while Preview shows an item from
    /// outside the selection, so the button never counts files the pane is not about.
    pub fn selected_regular_file_count(&self) -> usize {
        let inspecting_outside = self.inspected_override.as_ref().is_some_and(|ov| {
            !self
                .selection
                .selected
                .iter()
                .any(|&i| self.hits.get(i).is_some_and(|h| h.path == ov.path))
        });
        if self.lens == Lens::Storage || inspecting_outside {
            0
        } else {
            self.selection.selected_file_count
        }
    }

    pub fn selected_regular_files_match(&self, paths: &[String]) -> bool {
        if self.lens == Lens::Storage {
            return paths.is_empty();
        }
        self.selection
            .selected
            .iter()
            .filter_map(|&i| self.hits.get(i))
            .filter(|h| !h.is_dir)
            .map(|h| h.path.as_str())
            .eq(paths.iter().map(String::as_str))
    }

    pub fn sync_compare_verdict_to_selection(&mut self) {
        if let Some(ref v) = self.compare_verdict
            && !self.selected_regular_files_match(&v.paths)
        {
            self.compare_verdict = None;
        }
        if self.compare_computing && !self.selected_regular_files_match(&self.compare_paths) {
            self.compare_job_id = self.compare_job_id.wrapping_add(1);
            if let Some(prev) = self.compare_cancel.take() {
                prev.store(true, Ordering::Relaxed);
            }
            self.compare_computing = false;
            self.compare_paths.clear();
        }
    }

    pub fn on_list_selection_changed(&mut self) {
        self.list_active = true;
        self.inspected_override = None;
        self.sync_compare_verdict_to_selection();
        self.preview_focus_line = None;
        self.maybe_load_preview();
    }

    pub fn is_under_home(&self, path: &str) -> bool {
        let h = self.home_prefix.trim_end_matches('/');
        !h.is_empty() && str_is_under_dir(path, h)
    }

    pub fn shorten_path(&self, path: &str) -> String {
        let h = self.home_prefix.trim_end_matches('/');
        if self.is_under_home(path) {
            return match path.strip_prefix(h).unwrap_or("") {
                "" => "~".into(),
                rest => format!("~{rest}"),
            };
        }
        path.to_string()
    }

    /// Whether Preview sits beside the results instead of below them. Short windows need every row
    /// they can get, so they dock right too.
    pub fn preview_docks_right(&self, viewport: egui::Vec2) -> bool {
        viewport.x >= 880.0 || viewport.y < 560.0 || self.show_content_bar
    }

    pub fn effective_storage_root(&self) -> String {
        if let Some(ref sc) = self.scope_dir
            && !sc.is_empty()
        {
            sc.clone()
        } else if !self.home_prefix.is_empty() {
            self.home_prefix.clone()
        } else {
            "/".into()
        }
    }

    pub fn storage_parent_dir(&self) -> Option<String> {
        let cur = self.effective_storage_root();
        let home_trimmed = self.home_prefix.trim_end_matches('/');
        if self.is_under_home(&cur) && cur == home_trimmed {
            return None;
        }
        step_up_dir(&cur)
    }

    pub fn storage_step_up_action(&self) -> Option<UiAction> {
        self.storage_parent_dir()
            .map(|p| UiAction::SetScope(Some(p)))
    }

    pub fn storage_drill_cursor_action(&self) -> Option<UiAction> {
        let st = self.storage_stats.as_ref()?;
        (st.path == self.effective_storage_root()).then_some(())?;
        let sub = st.top_subdirs.get(self.storage_cursor)?;
        Some(UiAction::SetScope(Some(join_child_path(
            &st.path, &sub.name,
        ))))
    }

    pub fn change_scope_with_history(&mut self, next: Option<String>) {
        if self.scope_dir != next {
            self.scope_back.push(self.scope_dir.clone());
            if self.scope_back.len() > 64 {
                self.scope_back.remove(0);
            }
            self.scope_fwd.clear();
            self.scope_dir = next;
        }
    }

    fn finish_scope_transition(&mut self) {
        self.show_folder_picker = false;
        self.inspected_override = None;
        self.storage_cursor = 0;
        self.focus_search_box = true;
        self.dispatch_user_active_lens();
    }

    pub fn duplicate_group_key(&self, hit: &SearchHit) -> String {
        match self.dup_kind {
            DuplicateKind::SameName if self.modes.match_case => hit.name.clone(),
            DuplicateKind::SameName => hit.name.to_ascii_lowercase(),
            DuplicateKind::SameSize => hit.size.to_string(),
        }
    }

    pub fn same_duplicate_group(&self, a: &SearchHit, b: &SearchHit) -> bool {
        match self.dup_kind {
            DuplicateKind::SameName if self.modes.match_case => a.name == b.name,
            DuplicateKind::SameName => a.name.eq_ignore_ascii_case(&b.name),
            DuplicateKind::SameSize => a.size == b.size,
        }
    }

    pub fn ensure_dup_runs(&mut self) {
        if self.dup_runs_sig != Some((self.lens, self.dup_kind, self.modes.match_case)) {
            self.recompute_dup_runs();
        }
    }

    pub fn recompute_dup_runs(&mut self) {
        self.dup_runs_sig = Some((self.lens, self.dup_kind, self.modes.match_case));
        if self.lens != Lens::Duplicates {
            for r in &mut self.rows_display {
                (r.dup_run_len, r.dup_sizes_differ) = (0, false);
            }
            return;
        }
        let mut groups: HashMap<String, (u32, u64, bool)> = HashMap::new();
        for h in self.hits.iter().filter(|h| !h.is_dir) {
            let g = groups
                .entry(self.duplicate_group_key(h))
                .or_insert((0, h.size, false));
            g.0 += 1;
            g.2 |= g.1 != h.size;
        }
        for i in 0..self.hits.len().min(self.rows_display.len()) {
            let h = &self.hits[i];
            let (count, differ) =
                if h.is_dir || (i > 0 && self.same_duplicate_group(&self.hits[i - 1], h)) {
                    (0, false)
                } else {
                    match groups.get(&self.duplicate_group_key(h)) {
                        Some(&(c, _, d)) if c >= 2 => (c, d),
                        _ => (0, false),
                    }
                };
            self.rows_display[i].dup_run_len = count;
            self.rows_display[i].dup_sizes_differ = differ;
        }
    }

    fn build_candidate_duplicate_groups(&self) -> Vec<Vec<usize>> {
        let mut groups: HashMap<(String, u64), Vec<usize>> = HashMap::new();
        for (idx, hit) in self
            .hits
            .iter()
            .enumerate()
            .filter(|(_, h)| !h.is_dir && !h.is_symlink && h.size > 0)
        {
            groups
                .entry((self.duplicate_group_key(hit), hit.size))
                .or_default()
                .push(idx);
        }
        let mut ordered = Vec::new();
        for mut indices in groups.into_values().filter(|v| v.len() >= 2) {
            indices.sort_by(|&a, &b| {
                let (ha, hb) = (&self.hits[a], &self.hits[b]);
                ha.path
                    .len()
                    .cmp(&hb.path.len())
                    .then_with(|| hb.mtime_sec.cmp(&ha.mtime_sec))
                    .then_with(|| ha.path.cmp(&hb.path))
            });
            ordered.push(indices);
        }
        ordered.sort_by_key(|g| g[0]);
        ordered
    }

    fn apply_redundant_selection(&mut self, picked: Vec<usize>) -> usize {
        self.selection.select_indices(picked, &self.hits);
        if !self.selection.selected.is_empty() {
            self.inspected_override = None;
            self.sync_compare_verdict_to_selection();
            self.maybe_load_preview();
        }
        self.selection.selected.len()
    }

    /// Stops a running duplicate check. `redundant_guards` stay: the rows they protect may still be
    /// selected.
    fn cancel_redundant_check(&mut self) {
        self.redundant_job_id = self.redundant_job_id.wrapping_add(1);
        Self::abort_token(&mut self.redundant_cancel);
        self.redundant_computing = false;
    }

    /// Drops the selection together with its duplicate guards. Resetting the whole selection also
    /// forgets the remembered paths, so a later refresh cannot reselect a row without its guard.
    fn drop_selection_and_guards(&mut self) {
        self.selection = SelectionState::default();
        self.redundant_guards.clear();
    }

    fn trigger_select_redundant(&mut self, ctx: &egui::Context) {
        self.cancel_redundant_check();
        let candidate_groups = self.build_candidate_duplicate_groups();
        if candidate_groups.is_empty() {
            self.drop_selection_and_guards();
            self.set_info_toast(
                "No non-empty regular duplicate candidates with matching size in current results",
            );
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.redundant_cancel = Some(Arc::clone(&cancel));
        self.redundant_computing = true;
        let path_groups: Vec<Vec<String>> = candidate_groups
            .into_iter()
            .map(|g| g.into_iter().map(|i| self.hits[i].path.clone()).collect())
            .collect();
        self.set_info_toast("Verifying byte-identical contents…");
        spawn_verify_redundant(
            self.redundant_job_id,
            path_groups,
            cancel,
            self.workers.evt_tx.clone(),
            ctx.clone(),
        );
    }

    fn lens_and_category_clauses<'a>(&'a self, out: &mut Vec<&'a str>) {
        match self.lens {
            Lens::Files | Lens::Storage => {}
            Lens::Recent => {
                out.push(self.recent_range.spec().1);
                if self.category != CategoryFilter::Folders
                    && !query_mentions_folder_kind(&self.query)
                {
                    out.push("file:");
                }
            }
            Lens::Duplicates => out.push(self.dup_kind.spec().1),
        }
        let (_, cat_frag) = self.category.spec();
        if !cat_frag.is_empty() {
            out.push(cat_frag);
        }
    }

    pub fn compose_query_and_modes(&self) -> (String, QueryModes) {
        let scope_clause = self
            .scope_dir
            .as_deref()
            .filter(|dir| !dir.is_empty() && *dir != "/")
            .map(|dir| {
                if dir.contains(|c: char| c.is_whitespace() || "\"|<>()".contains(c)) {
                    format!("in:\"{}\"", dir.replace('"', "\"\""))
                } else {
                    format!("in:{dir}")
                }
            });
        let mut clauses: Vec<&str> = Vec::with_capacity(4);
        if let Some(ref sc) = scope_clause {
            clauses.push(sc);
        }
        self.lens_and_category_clauses(&mut clauses);

        let trimmed = self.query.trim();
        if self.modes.regex_mode && !trimmed.is_empty() && !clauses.is_empty() {
            let mut full = format!("regex:\"{}\"", trimmed.replace('"', "\"\""));
            for c in &clauses {
                full.push(' ');
                full.push_str(c);
            }
            return (
                full,
                QueryModes {
                    regex_mode: false,
                    ..self.modes
                },
            );
        }
        (compose_filtered_query(&self.query, &clauses), self.modes)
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

    fn effective_search_params(&self) -> (String, QueryModes, SortBy, bool, String) {
        let (eff, eff_modes) = self.compose_query_and_modes();
        let eff_sort = self.effective_sort(&eff);
        let is_heavy_dupe = self.lens == Lens::Duplicates
            || contains_ascii_ci(&eff, "dupe:")
            || contains_ascii_ci(&eff, "sizedupe:");
        let sig = format!(
            "{eff}|{eff_modes:?}|{eff_sort:?}|{}|{}",
            self.include_hidden, self.skip_ignored
        );
        (eff, eff_modes, eff_sort, is_heavy_dupe, sig)
    }

    pub fn active_match_count(&self) -> usize {
        [
            self.modes.match_case,
            self.modes.match_path,
            self.modes.whole_word,
            self.modes.regex_mode,
            self.modes.match_diacritics,
        ]
        .into_iter()
        .filter(|&b| b)
        .count()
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
        self.change_scope_with_history(None);
        self.modes = QueryModes::default();
        self.include_hidden = true;
        self.skip_ignored = false;
        self.persist_prefs();
        self.focus_search_box = true;
        self.dispatch_user_active_lens();
    }

    pub fn open_palette(&mut self) {
        self.show_folder_picker = false;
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

    pub fn open_folder_picker(&mut self) {
        self.show_palette = false;
        self.show_help_modal = false;
        self.show_folder_picker = true;
        self.folder_query.clear();
        self.folder_suggestions.clear();
        self.pending_folder_enter = None;
        self.folder_cursor = self.checked_folder_index();
        self.focus_folder_input = true;
    }

    fn checked_folder_index(&self) -> usize {
        self.build_folder_choices()
            .iter()
            .position(|c| c.checked)
            .unwrap_or(0)
    }

    /// Opens the folder choice at `idx`, clamped to `choices`.
    pub fn run_folder_choice_from(
        &mut self,
        ctx: &egui::Context,
        choices: &[FolderChoice],
        idx: usize,
    ) {
        if let Some(chosen) = choices.get(idx.min(choices.len().saturating_sub(1))) {
            let scope = chosen.scope.clone();
            self.close_folder_picker_and_refocus();
            self.execute_action(ctx, UiAction::SetScope(scope));
        }
    }

    pub fn close_folder_picker_and_refocus(&mut self) {
        self.show_folder_picker = false;
        self.pending_folder_enter = None;
        self.folder_query.clear();
        self.folder_suggestions.clear();
        self.focus_search_box = true;
    }

    pub fn dispatch_folder_suggest(&mut self) {
        let seq = bump_seq(&mut self.folder_seq, &self.workers.latest_folder_seq);
        self.pending_folder_enter = None;
        let needle = self.folder_query.trim().to_string();
        if needle.is_empty() {
            self.folder_displayed_seq = seq;
            self.folder_suggestions.clear();
            self.folder_cursor = 0;
            return;
        }
        let _ = self.workers.folder_tx.send(FolderSuggestJob {
            seq,
            needle,
            include_hidden: self.include_hidden,
            skip_ignored: self.skip_ignored,
        });
    }

    pub fn build_folder_choices(&self) -> Vec<FolderChoice> {
        let mut out: Vec<FolderChoice> = Vec::with_capacity(20);
        let mut seen: HashSet<String> = HashSet::new();
        let trimmed = self.folder_query.trim();

        if trimmed.is_empty() {
            out.push(FolderChoice {
                title: "All folders".into(),
                subtitle: "Every indexed drive".into(),
                scope: (self.lens == Lens::Storage).then(|| "/".into()),
                checked: self.scope_dir.is_none()
                    || (self.lens != Lens::Storage && self.scope_dir.as_deref() == Some("/")),
            });
        }

        let mut push_unique = |path: &str, title: String, subtitle: String, checked: bool| {
            if seen.insert(path.to_string()) {
                out.push(FolderChoice {
                    title,
                    subtitle,
                    scope: Some(path.to_string()),
                    checked,
                });
            }
        };

        if trimmed.is_empty() {
            if let Some(ref cur_scope) = self.scope_dir
                && !cur_scope.is_empty()
                && cur_scope != "/"
            {
                push_unique(
                    cur_scope,
                    path_leaf_or(cur_scope, cur_scope).to_string(),
                    format!("{} · active", self.shorten_path(cur_scope)),
                    true,
                );

                let home_trimmed = self.home_prefix.trim_end_matches('/');
                let scope_under_home = self.is_under_home(cur_scope);
                let mut cur = Path::new(cur_scope.as_str());
                while let Some(parent) = cur.parent() {
                    let p_str = parent.to_string_lossy();
                    if p_str.is_empty()
                        || p_str == "/"
                        || (scope_under_home && p_str.len() < home_trimmed.len())
                    {
                        break;
                    }
                    let pleaf = if !home_trimmed.is_empty() && p_str == home_trimmed {
                        "Home"
                    } else {
                        path_leaf_or(&p_str, &p_str)
                    };
                    push_unique(
                        &p_str,
                        format!("↑ {pleaf}"),
                        self.shorten_path(&p_str),
                        false,
                    );
                    cur = parent;
                }
            }

            for (lbl, full) in &self.common_user_folders {
                push_unique(full, lbl.clone(), self.shorten_path(full), false);
            }
            if let Some(ref st) = self.daemon_status {
                for r in &st.roots {
                    if r.path != "/" && r.path != "/home" {
                        push_unique(
                            &r.path,
                            path_leaf_or(&r.path, &r.path).to_string(),
                            r.path.clone(),
                            false,
                        );
                    }
                }
            }
        } else {
            // The folder worker already puts an existing exact path first.
            for p in &self.folder_suggestions {
                push_unique(
                    p,
                    path_leaf_or(p, "/").to_string(),
                    self.shorten_path(p),
                    self.scope_dir.as_deref() == Some(p.as_str()),
                );
            }
        }
        out
    }

    pub fn detected_pasted_folder(&mut self) -> Option<String> {
        let trimmed = self.query.trim();
        if trimmed.is_empty()
            || trimmed.contains(' ')
            || !(trimmed.starts_with('/') || trimmed.starts_with("~/"))
        {
            return None;
        }
        let expanded = zenfind_core::index::expand_tilde(trimmed);
        let clean = expanded.trim_end_matches('/').to_string();
        if clean.is_empty() || self.scope_dir.as_deref() == Some(clean.as_str()) {
            return None;
        }
        if let Some((ref asked, answer)) = self.pasted_check
            && *asked == clean
        {
            return (answer == Some(true)).then_some(clean);
        }
        // First sight of this path: ask the path worker and show nothing until it answers.
        let seq = bump_seq(
            &mut self.path_check_seq,
            &self.workers.latest_path_check_seq,
        );
        self.pasted_check = Some((clean.clone(), None));
        let _ = self
            .workers
            .path_check_tx
            .send(PathCheckJob { seq, path: clean });
        None
    }

    pub fn start_os_file_drag(
        &mut self,
        ctx: &egui::Context,
        paths: Vec<String>,
        badge_label: String,
        is_dir: bool,
    ) {
        if self.os_drag_started_for_gesture || paths.is_empty() {
            return;
        }
        self.os_drag_started_for_gesture = true;
        let count = paths.len();
        let req = DragRequest {
            paths,
            badge_label: badge_label.clone(),
            is_dir,
            dark: self.theme.dark,
        };
        let res = self.drag_out.start_drag(req).map(|()| {
            ctx.stop_dragging();
            self.release_primary_next_frame = true;
            ctx.request_repaint();
            if count > 1 {
                format!("Dragging {count} items — drop into Slack, browser, or folder")
            } else {
                format!("Dragging \"{badge_label}\" — drop into Slack, browser, or folder")
            }
        });
        self.set_toast_res(res);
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

    /// Cancels the running content search and leaves the pattern in place.
    pub fn stop_content_search(&mut self) {
        self.pending_content_at = None;
        self.bump_content_seq();
        self.content_searching = false;
        self.content_is_error = false;
        self.content_hits.clear();
        self.content_meta = "Search stopped".into();
    }

    pub fn bump_content_seq(&mut self) {
        bump_seq(&mut self.content_seq, &self.workers.latest_content_seq);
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
        self.inspect_path_explicit(f.path, f.size, f.mtime_sec, None, false);
    }

    pub fn inspect_content_hit(&mut self, path: String, line: usize) {
        self.inspect_path_explicit(path, 0, 0, Some(line), true);
    }

    pub(crate) fn inspect_path_explicit(
        &mut self,
        path: String,
        size: u64,
        mtime: i64,
        focus_line: Option<usize>,
        select_in_hits: bool,
    ) {
        if select_in_hits && let Some(pos) = self.hits.iter().position(|h| h.path == path) {
            self.inspected_override = None;
            self.selection.select_single(pos, &self.hits);
            self.sync_compare_verdict_to_selection();
            self.previewed_sig = Some((self.hits[pos].size, self.hits[pos].mtime_sec));
            self.scroll_to_selected = true;
        } else {
            // Prefer what the index already told us; `PreviewLoaded` fills in the rest.
            let hit = match self.hits.iter().find(|h| h.path == path) {
                Some(known) => SearchHit {
                    match_start: None,
                    match_end: None,
                    ..known.clone()
                },
                None => hit_from_fallback(Path::new(&path), size, mtime),
            };
            self.previewed_sig = Some((hit.size, hit.mtime_sec));
            self.inspected_override = Some(hit);
        }
        self.show_preview = true;
        self.load_explicit_preview(path, focus_line);
    }

    fn clear_preview(&mut self) {
        self.preview_path.clear();
        self.preview_focus_line = None;
        self.preview_scroll_to_focus = false;
        self.preview_loaded = None;
        self.preview_texture = None;
        self.preview_loading = false;
        self.previewed_sig = None;
        *self.cached_code_preview.borrow_mut() = None;
    }

    pub fn maybe_load_preview(&mut self) {
        if !self.show_preview {
            return;
        }
        if let Some(hit) = self.inspected_hit()
            && (hit.path != self.preview_path || self.preview_loaded.is_none())
        {
            let (path, line, sig) = (
                hit.path.clone(),
                self.preview_focus_line,
                (hit.size, hit.mtime_sec),
            );
            self.previewed_sig = Some(sig);
            self.load_explicit_preview(path, line);
        }
    }

    fn send_preview_job(&mut self) {
        let seq = bump_seq(&mut self.preview_seq, &self.workers.latest_preview_seq);
        self.preview_loading = true;
        let _ = self.workers.preview_tx.send(PreviewJob {
            seq,
            path: self.preview_path.clone(),
            focus_line: self.preview_focus_line,
            include_hidden: self.include_hidden,
            skip_ignored: self.skip_ignored,
        });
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
                self.send_preview_job();
            }
        }
    }

    pub fn load_explicit_preview(&mut self, path: String, focus_line: Option<usize>) {
        self.preview_path = path;
        self.preview_focus_line = focus_line;
        self.preview_scroll_to_focus = focus_line.is_some();
        self.preview_loaded = None;
        self.preview_texture = None;
        *self.cached_code_preview.borrow_mut() = None;
        self.send_preview_job();
    }

    fn abort_token(slot: &mut Option<Arc<AtomicBool>>) {
        if let Some(c) = slot.take() {
            c.store(true, Ordering::Relaxed);
        }
    }

    fn arm_token(slot: &mut Option<Arc<AtomicBool>>, job_id: &mut u64) -> Arc<AtomicBool> {
        Self::abort_token(slot);
        *job_id += 1;
        let cancel = Arc::new(AtomicBool::new(false));
        *slot = Some(Arc::clone(&cancel));
        cancel
    }

    pub fn cancel_hash_check(&mut self) {
        Self::abort_token(&mut self.hash_cancel);
        self.hash_computing_path = None;
    }

    pub fn cancel_compare_check(&mut self) {
        Self::abort_token(&mut self.compare_cancel);
        self.compare_computing = false;
    }

    pub fn start_hash_check(&mut self, key: (String, u64, i64), ctx: &egui::Context) {
        let cancel = Self::arm_token(&mut self.hash_cancel, &mut self.hash_job_id);
        self.hash_computing_path = Some(key.0.clone());
        spawn_hash_check(
            self.hash_job_id,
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
        let paths: Vec<String> = self
            .selection
            .selected
            .iter()
            .filter_map(|&i| self.hits.get(i))
            .filter(|h| !h.is_dir)
            .map(|h| h.path.clone())
            .collect();
        if paths.len() < 2 {
            return;
        }
        let cancel = Self::arm_token(&mut self.compare_cancel, &mut self.compare_job_id);
        self.compare_computing = true;
        self.compare_paths = paths.clone();
        self.compare_verdict = None;
        spawn_compare_files(
            self.compare_job_id,
            paths,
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
        self.dispatch_storage_stats_impl(false);
    }

    fn dispatch_storage_stats_impl(&mut self, background: bool) {
        self.pending_live_refresh = false;
        // The result list is hidden in Storage, so a duplicate check must not finish there.
        self.cancel_redundant_check();
        let seq = bump_seq(&mut self.storage_seq, &self.workers.latest_stats_seq);
        self.stats_is_bg_refresh = background;
        if !background {
            self.stats_loading = true;
            self.stats_error = None;
        }
        let _ = self.workers.stats_tx.send(StatsJob {
            seq,
            root_dir: self.effective_storage_root(),
            include_hidden: self.include_hidden,
            skip_ignored: self.skip_ignored,
            background,
        });
    }

    pub fn maybe_dispatch_background_refresh(
        &mut self,
        any_popup_open: bool,
        ignore_activity_cooldown: bool,
    ) -> bool {
        if ignore_activity_cooldown {
            self.bg_delta_not_before = None;
        }
        let now = Instant::now();
        if !self.window_focused
            || self.search_in_flight_since.is_some()
            || self.stats_loading
            || self.bg_refresh_not_before.is_some_and(|until| now < until)
            || self.bg_delta_not_before.is_some_and(|until| now < until)
            || self.pending_trash.is_some()
            || self.show_palette
            || self.show_folder_picker
            || self.show_help_modal
            || any_popup_open
            || (!ignore_activity_cooldown
                && self.last_user_activity.elapsed() < Duration::from_millis(1_500))
        {
            self.pending_live_refresh = true;
            return false;
        }
        self.bg_refresh_not_before = None;
        self.bg_delta_not_before = None;
        match self.lens {
            Lens::Storage => {
                self.last_bg_refresh_at = Some(now);
                self.dispatch_storage_stats_impl(true);
                true
            }
            Lens::Duplicates => {
                self.pending_live_refresh = false;
                false
            }
            _ => {
                self.last_bg_refresh_at = Some(now);
                self.dispatch_search_impl(false, true);
                true
            }
        }
    }

    fn clear_search_results_state(&mut self) {
        self.hits.clear();
        self.rows_display.clear();
        self.total_matches = 0;
        self.has_more = false;
        self.next_offset = 0;
        self.drop_selection_and_guards();
    }

    fn dispatch_search_impl(&mut self, from_user_edit: bool, is_bg_refresh: bool) {
        self.pending_live_refresh = false;
        if !is_bg_refresh {
            self.cancel_redundant_check();
        }
        if from_user_edit {
            self.files_sort_override = None;
        }
        if let Some(syntax_err) = validate_query_syntax(&self.query, self.modes) {
            self.initial_response_received = true;
            self.displayed_seq = bump_seq(&mut self.search_seq, &self.workers.latest_search_seq);
            self.search_in_flight_since = None;
            self.loading_more = false;
            self.query_error = Some(syntax_err);
            self.clear_search_results_state();
            self.compare_verdict = None;
            self.pending_enter = None;
            return;
        }

        let (eff, eff_modes, eff_sort, is_heavy_dupe, sig) = self.effective_search_params();
        let seq = bump_seq(&mut self.search_seq, &self.workers.latest_search_seq);
        self.loading_more = false;
        self.in_flight_is_bg_refresh = is_bg_refresh;
        if !is_bg_refresh {
            self.search_in_flight_since = Some(Instant::now());
            self.compare_verdict = None;
        }

        if sig != self.last_dispatched_signature {
            if self.show_content_bar && !self.content_query.trim().is_empty() {
                // Hang up on the search for the old file list now, not after the debounce.
                self.bump_content_seq();
                self.pending_content_at = Some(Instant::now() + Duration::from_millis(220));
            } else {
                self.content_hits.clear();
                self.content_meta.clear();
            }
        }

        let _ = self.workers.search_tx.send(SearchJob {
            seq,
            query: eff.clone(),
            modes: eff_modes,
            sort: eff_sort,
            limit: if is_bg_refresh {
                self.hits.len().max(PAGE_SIZE)
            } else {
                PAGE_SIZE
            },
            offset: 0,
            append: false,
            background_refresh: is_bg_refresh,
            is_heavy_dupe,
            include_hidden: self.include_hidden,
            skip_ignored: self.skip_ignored,
        });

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
        if !self.has_more || self.loading_more || self.displayed_seq != self.search_seq {
            return;
        }
        self.loading_more = true;
        let (eff, eff_modes, eff_sort, is_heavy_dupe, _) = self.effective_search_params();
        let _ = self.workers.search_tx.send(SearchJob {
            seq: self.search_seq,
            query: eff,
            modes: eff_modes,
            sort: eff_sort,
            limit: PAGE_SIZE,
            offset: self.next_offset,
            append: true,
            background_refresh: false,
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

    pub fn set_toast(&mut self, msg: impl Into<String>, is_warning: bool) {
        self.toast = Some(Toast {
            message: msg.into(),
            is_warning,
            created_at: Instant::now(),
        });
    }

    pub fn set_info_toast(&mut self, msg: impl Into<String>) {
        self.set_toast(msg, false);
    }

    pub fn set_warn_toast(&mut self, msg: impl Into<String>) {
        self.set_toast(msg, true);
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
        if ctrl_reveal {
            Some(UiAction::Reveal(hit.path.clone()))
        } else {
            Some(UiAction::Open {
                path: hit.path.clone(),
                name: clean_entry_name(hit, &self.home_prefix).into_owned(),
            })
        }
    }

    fn make_warn_cb(&self, ctx: &egui::Context) -> Option<Box<dyn FnOnce(String) + Send>> {
        let (evt_tx, ctx_c) = (self.workers.evt_tx.clone(), ctx.clone());
        Some(Box::new(move |err| {
            let _ = evt_tx.send(WorkerEvt::ActionWarning(err));
            ctx_c.request_repaint();
        }))
    }

    pub fn set_toast_res(&mut self, res: Result<impl Into<String>, String>) {
        match res {
            Ok(msg) => self.set_info_toast(msg),
            Err(e) => self.set_warn_toast(e),
        }
    }

    fn normalize_scope(&self, raw: Option<String>) -> Option<String> {
        match raw {
            Some(s) if s == "/" && self.lens == Lens::Storage => Some("/".into()),
            Some(s) if !s.is_empty() && s != "/" => Some(s),
            _ => None,
        }
    }

    fn arm_reindex_baseline(&mut self) {
        self.reindex_pending = true;
        self.reindex_started_at.get_or_insert_with(Instant::now);
        if self.reindex_baseline.is_none() {
            self.reindex_baseline = self
                .daemon_status
                .as_ref()
                .map(|s| (s.build_generation, s.built_unix_sec));
        }
    }

    fn finish_desktop_action(
        &mut self,
        with_history: bool,
        res: Result<impl Into<String>, String>,
    ) {
        if with_history {
            self.push_history();
        }
        self.set_toast_res(res);
        self.focus_search_box = true;
    }

    pub fn execute_action(&mut self, ctx: &egui::Context, action: UiAction) {
        match action {
            UiAction::Open { path, name } => {
                let n = self.action_target_count();
                let res = open_in_desktop_checked(&path, self.make_warn_cb(ctx)).map(|()| {
                    if n > 1 {
                        format!("Opened {name} (primary of {n} selected)")
                    } else {
                        format!("Opened {name}")
                    }
                });
                self.finish_desktop_action(true, res);
            }
            UiAction::OpenAtLine { path, line } => {
                self.finish_desktop_action(true, open_at_line(&path, line));
            }
            UiAction::Reveal(path) => {
                let res = reveal_in_file_manager_checked(&path, self.make_warn_cb(ctx))
                    .map(|()| "Revealed in folder");
                self.finish_desktop_action(true, res);
            }
            UiAction::OpenTerminal(dir) => {
                self.finish_desktop_action(
                    false,
                    open_terminal_at(&dir).map(|()| "Opened terminal"),
                );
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
                    self.set_info_toast(if count > 1 {
                        format!("Copied {count} paths")
                    } else {
                        "Copied path".into()
                    });
                }
            }
            UiAction::CopySelectedFiles => {
                let targets = self.action_target_paths();
                if !targets.is_empty() {
                    let count = targets.len();
                    let res = self.drag_out.copy_files(targets).map(|()| {
                        if count > 1 {
                            format!(
                                "Copied {count} files — paste with Ctrl+V in Slack or file manager"
                            )
                        } else {
                            "Copied file — paste with Ctrl+V in Slack or file manager".into()
                        }
                    });
                    self.set_toast_res(res);
                }
            }
            UiAction::CopyImage { path, name } => {
                self.set_info_toast(format!("Preparing \"{name}\" for image clipboard…"));
                spawn_encode_clipboard_png(path, name, self.workers.evt_tx.clone(), ctx.clone());
            }
            UiAction::CompareSelectedFiles => {
                self.set_show_preview(true);
                self.start_compare_selected(ctx);
            }
            UiAction::SetScope(new_scope) => {
                let resolved = self.normalize_scope(new_scope);
                self.change_scope_with_history(resolved);
                self.finish_scope_transition();
            }
            UiAction::ScopeBack | UiAction::ScopeForward => {
                let raw = if matches!(action, UiAction::ScopeBack) {
                    self.scope_back.pop()
                } else {
                    self.scope_fwd.pop()
                };
                if let Some(raw_target) = raw {
                    let target = self.normalize_scope(raw_target);
                    let prev = std::mem::replace(&mut self.scope_dir, target);
                    if matches!(action, UiAction::ScopeBack) {
                        self.scope_fwd.push(prev);
                    } else {
                        self.scope_back.push(prev);
                    }
                    self.finish_scope_transition();
                }
            }
            UiAction::SelectRedundantDuplicates => {
                self.trigger_select_redundant(ctx);
            }
            UiAction::InspectFileFromFolderPreview { path } => {
                self.inspect_path_explicit(path, 0, 0, None, false);
            }
            UiAction::EnterFolder(dir) => {
                self.auto_opened_recent = false;
                if self.lens == Lens::Recent {
                    self.lens = Lens::Files;
                }
                if self.category == CategoryFilter::Folders {
                    self.category = CategoryFilter::All;
                }
                let q_trim = self.query.trim();
                let leaf = path_leaf_or(&dir, "");
                if !q_trim.is_empty()
                    && (q_trim.eq_ignore_ascii_case(leaf)
                        || has_query_token_prefix_ci(q_trim, "folder:")
                        || has_query_token_prefix_ci(q_trim, "dir:")
                        || zenfind_core::index::expand_tilde(q_trim).trim_end_matches('/') == dir)
                {
                    self.push_history();
                    self.query.clear();
                }
                self.change_scope_with_history((!dir.is_empty() && dir != "/").then_some(dir));
                self.list_active = false;
                self.finish_scope_transition();
            }
            UiAction::OpenFolderPicker => {
                if self.show_folder_picker {
                    self.close_folder_picker_and_refocus();
                } else {
                    self.open_folder_picker();
                }
            }
            UiAction::BrowseFolderDialog => {
                self.show_folder_picker = false;
                spawn_native_folder_dialog(
                    self.scope_dir.clone(),
                    self.workers.evt_tx.clone(),
                    ctx.clone(),
                );
                self.focus_search_box = true;
            }
            UiAction::SetLens(lens) => {
                self.auto_opened_recent = false;
                if self.lens != lens {
                    self.inspected_override = None;
                    self.leave_storage_root_scope();
                    self.lens = lens;
                    self.focus_search_box = true;
                    self.dispatch_user_active_lens();
                }
            }
            UiAction::SetDuplicates(kind) => {
                self.auto_opened_recent = false;
                self.inspected_override = None;
                self.leave_storage_root_scope();
                self.lens = Lens::Duplicates;
                self.dup_kind = kind;
                self.focus_search_box = true;
                self.dispatch_user_search();
            }
            UiAction::TogglePreview => {
                if self.lens == Lens::Storage && self.inspected_override.is_none() {
                    self.set_info_toast("Select a file to preview");
                } else {
                    self.set_show_preview(!self.show_preview);
                }
                self.focus_search_box = true;
            }
            UiAction::ToggleContentBar => {
                if self.show_content_bar {
                    self.close_content_bar();
                } else {
                    self.show_content_bar = true;
                    self.focus_content_box = true;
                    if !self.content_query.trim().is_empty() {
                        self.dispatch_content_search();
                    }
                }
            }
            UiAction::ToggleCase
            | UiAction::TogglePathMode
            | UiAction::ToggleWholeWord
            | UiAction::ToggleRegex
            | UiAction::ToggleDiacritics => {
                let flag = match action {
                    UiAction::ToggleCase => &mut self.modes.match_case,
                    UiAction::TogglePathMode => &mut self.modes.match_path,
                    UiAction::ToggleWholeWord => &mut self.modes.whole_word,
                    UiAction::ToggleRegex => &mut self.modes.regex_mode,
                    _ => &mut self.modes.match_diacritics,
                };
                *flag = !*flag;
                self.dispatch_search();
            }
            UiAction::ToggleHidden | UiAction::ToggleSkipIgnored => {
                if matches!(action, UiAction::ToggleHidden) {
                    self.include_hidden = !self.include_hidden;
                } else {
                    self.skip_ignored = !self.skip_ignored;
                }
                self.persist_prefs();
                self.dispatch_user_active_lens();
            }
            UiAction::CycleTheme => {
                self.cli_theme_override = None;
                self.prefs.theme_mode = self.prefs.theme_mode.cycle();
                self.theme = Theme::for_dark(self.prefs.theme_mode.resolve_dark(ctx));
                self.theme.apply(ctx);
                self.persist_prefs();
                self.set_info_toast(self.prefs.theme_mode.label());
            }
            UiAction::ToggleBookmarkCurrent => self.toggle_bookmark(None),
            UiAction::ApplyBookmark { query, scope } => {
                self.push_history();
                self.auto_opened_recent = false;
                self.inspected_override = None;
                self.modes = QueryModes::default();
                self.lens = Lens::Files;
                self.category = CategoryFilter::All;
                self.query = query;
                self.change_scope_with_history(scope);
                self.focus_search_box = true;
                self.dispatch_user_search();
            }
            UiAction::ExportCsv => self.export_csv(ctx),
            UiAction::TriggerReindex => {
                if !self.is_indexing() {
                    self.reindex_started_at = None;
                    self.reindex_baseline = None;
                    self.reindex_saw_in_progress = false;
                    self.arm_reindex_baseline();
                    let _ = self.workers.status_tx.send(StatusJob::TriggerReindex);
                }
            }
            UiAction::SetWatchLimit(spec) => {
                let _ = self
                    .workers
                    .status_tx
                    .send(StatusJob::SetWatchLimit(spec.to_string()));
                self.focus_search_box = true;
            }
            UiAction::OpenHelp => self.show_help_modal = true,
            UiAction::AskTrash(paths) => self.request_trash_paths(paths, ctx),
            UiAction::AskTrashSelected => {
                let paths = self.action_target_paths();
                self.request_trash_paths(paths, ctx);
            }
        }
    }

    fn request_trash_paths(&mut self, paths: Vec<String>, ctx: &egui::Context) {
        if self.trash_in_flight {
            self.set_info_toast("Previous Trash move still finishing…");
        } else if !paths.is_empty() {
            self.arm_pending_trash(paths, ctx);
        }
    }

    /// Shows the Trash confirmation at once and snapshots the files on a worker. Confirm unlocks
    /// when the snapshots arrive.
    pub fn arm_pending_trash(&mut self, paths: Vec<String>, ctx: &egui::Context) {
        let known_dirs: HashSet<&str> = self
            .hits
            .iter()
            .chain(self.inspected_override.as_ref())
            .filter(|h| h.is_dir)
            .map(|h| h.path.as_str())
            .collect();
        let dir_count = paths
            .iter()
            .filter(|p| known_dirs.contains(p.as_str()))
            .count();
        self.pending_trash_prompt = self.trash_prompt(&paths, dir_count);
        self.pending_trash_guards.clear();
        self.pending_trash_guards_ready = false;
        let known: HashMap<String, TrashGuard> = paths
            .iter()
            .filter_map(|p| self.redundant_guards.get(p).map(|g| (p.clone(), g.clone())))
            .collect();
        let cancel = Self::arm_token(&mut self.trash_guard_cancel, &mut self.trash_guard_seq);
        spawn_trash_guards(
            self.trash_guard_seq,
            paths.clone(),
            known,
            cancel,
            self.workers.evt_tx.clone(),
            ctx.clone(),
        );
        self.pending_trash = Some(paths);
        self.focus_trash_keep = true;
    }

    pub fn cancel_pending_trash(&mut self) {
        Self::abort_token(&mut self.trash_guard_cancel);
        self.trash_guard_seq += 1;
        self.pending_trash = None;
        self.pending_trash_guards.clear();
        self.pending_trash_guards_ready = false;
    }

    fn on_trash_guards(&mut self, result: Result<TrashGuards, String>) {
        let Some(paths) = self.pending_trash.take() else {
            return;
        };
        match result {
            Ok(guards) => {
                self.pending_trash_prompt = self.trash_prompt(&paths, guards.dir_count);
                self.pending_trash_guards = guards.files;
                self.pending_trash_guards_ready = true;
                self.pending_trash = Some(paths);
            }
            Err(e) => {
                self.cancel_pending_trash();
                self.set_warn_toast(format!("Nothing was moved to Trash: {e}"));
            }
        }
    }

    fn trash_prompt(&self, paths: &[String], dir_count: usize) -> String {
        let desc = |raw: &str| -> (String, String) {
            let par = Path::new(raw)
                .parent()
                .map_or_else(|| "/".into(), |d| self.shorten_path(&d.to_string_lossy()));
            (path_leaf_or(raw, raw).to_string(), par)
        };
        if paths.len() == 1 {
            let (name, parent) = desc(&paths[0]);
            return if dir_count == 1 {
                format!(
                    "Move folder \"{name}\" (in {parent}) and all its contents to desktop Trash?"
                )
            } else {
                format!("Move \"{name}\" (in {parent}) to desktop Trash?")
            };
        }
        let preview = paths
            .iter()
            .take(3)
            .map(|p| {
                let (n, par) = desc(p);
                format!("\"{n}\" (in {par})")
            })
            .collect::<Vec<_>>()
            .join(", ");
        let extra = if paths.len() > 3 {
            format!(", +{} more", paths.len() - 3)
        } else {
            String::new()
        };
        if dir_count > 0 {
            let fnoun = if dir_count == 1 { "folder" } else { "folders" };
            format!(
                "Move {} items ({preview}{extra}; includes {dir_count} {fnoun}) to desktop Trash?",
                paths.len()
            )
        } else {
            format!(
                "Move {} files ({preview}{extra}) to desktop Trash?",
                paths.len()
            )
        }
    }

    fn persist_bookmarks_toast(&mut self, ok_msg: &'static str) {
        match save_bookmarks(&self.bookmarks) {
            Ok(()) => self.set_info_toast(ok_msg),
            Err(e) => self.set_warn_toast(format!("Failed saving bookmarks: {e}")),
        }
    }

    pub fn remove_bookmark_at(&mut self, idx: usize) {
        if idx < self.bookmarks.len() {
            self.bookmarks.remove(idx);
            self.persist_bookmarks_toast("Removed bookmark");
        }
    }

    /// Position of the saved bookmark that matches the current view, if any.
    pub fn current_bookmark_index(&self) -> Option<usize> {
        let q = self.composed_bookmark_query();
        self.bookmarks
            .iter()
            .position(|b| b.query == q && b.scope == self.scope_dir)
    }

    pub fn can_bookmark_current(&self) -> bool {
        self.scope_dir.is_some() || !self.composed_bookmark_query().is_empty()
    }

    /// Query text that reproduces the current lens, category, and match modes from a bookmark.
    pub fn composed_bookmark_query(&self) -> String {
        let mut clauses: Vec<&str> = Vec::with_capacity(6);
        self.lens_and_category_clauses(&mut clauses);
        let trimmed = self.query.trim();
        let is_regex = self.modes.regex_mode && !trimmed.is_empty();
        if !trimmed.is_empty() || !clauses.is_empty() {
            for (on, token) in [
                (self.modes.match_case && !is_regex, "case:"),
                (self.modes.match_path, "path:"),
                (self.modes.whole_word, "ww:"),
                (self.modes.match_diacritics, "diacritics:"),
            ] {
                if on {
                    clauses.push(token);
                }
            }
        }
        let base_q = if is_regex {
            let pfx = if self.modes.match_case {
                "case:regex:"
            } else {
                "regex:"
            };
            format!("{pfx}\"{}\"", trimmed.replace('"', "\"\""))
        } else {
            trimmed.to_string()
        };
        sanitize_tsv_field(&compose_filtered_query(&base_q, &clauses))
    }

    pub fn toggle_bookmark(&mut self, custom_label: Option<String>) {
        if !self.can_bookmark_current() {
            self.set_info_toast("Type a search or set a folder scope to bookmark");
            return;
        }
        if let Some(pos) = self.current_bookmark_index() {
            self.remove_bookmark_at(pos);
            return;
        }
        let q = self.composed_bookmark_query();
        let disp_q = if self.query.trim().is_empty() {
            &q
        } else {
            self.query.trim()
        };
        let default_lbl = match (&self.scope_dir, disp_q.is_empty()) {
            (Some(sc), true) => format!("In {}", self.shorten_path(sc)),
            (Some(sc), false) => format!("{disp_q} in {}", self.shorten_path(sc)),
            (None, _) => disp_q.to_string(),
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
        self.bookmark_name_draft.clear();
        self.persist_bookmarks_toast("Saved bookmark");
    }

    pub fn perform_trash(&mut self, paths: &[String], _ctx: &egui::Context) {
        if paths.is_empty() || self.trash_in_flight {
            return;
        }
        if !self.pending_trash_guards_ready {
            self.set_info_toast("Still checking the selected items…");
            return;
        }
        self.pending_trash_guards_ready = false;
        self.trash_in_flight = true;
        self.set_info_toast("Moving to desktop Trash…");
        let guards = std::mem::take(&mut self.pending_trash_guards);
        let job = StatusJob::TrashPaths {
            paths: paths.to_vec(),
            guards,
        };
        if self.workers.status_tx.send(job).is_err() {
            self.trash_in_flight = false;
            self.set_warn_toast("Could not move to Trash; restart ZenFind and try again");
        }
    }

    fn export_csv(&mut self, ctx: &egui::Context) {
        use std::fmt::Write as _;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let (dest_name, out, ok_prefix) = if self.lens == Lens::Storage {
            let Some(ref st) = self.storage_stats else {
                return self.set_info_toast("No storage breakdown to export yet");
            };
            let mut out = String::from("Section,Name,Path,Files,Folders,Bytes\n");
            for s in &st.top_subdirs {
                let child = join_child_path(&st.path, &s.name);
                let _ = writeln!(
                    out,
                    "Subfolder,{},{},{},{},{}",
                    csv_escape(&s.name),
                    csv_escape(&child),
                    s.files,
                    s.dirs,
                    s.bytes
                );
            }
            for e in &st.top_extensions {
                let _ = writeln!(
                    out,
                    "Extension,{},,{},0,{}",
                    csv_escape(&e.ext),
                    e.files,
                    e.bytes
                );
            }
            for f in &st.largest_files {
                let _ = writeln!(out, "LargestFile,,{},1,0,{}", csv_escape(&f.path), f.size);
            }
            (
                format!("zenfind-storage-{ts}.csv"),
                out,
                "Exported storage report".into(),
            )
        } else {
            if self.hits.is_empty() {
                return self.set_info_toast("Nothing to export");
            }
            let mut out = String::from("Name,Folder,Path,Size,Modified,Type\n");
            for (h, d) in self.hits.iter().zip(&self.rows_display) {
                let kind = if h.is_dir { "Folder" } else { "File" };
                let _ = writeln!(
                    out,
                    "{},{},{},{},{},{kind}",
                    csv_escape(&clean_entry_name(h, &self.home_prefix)),
                    csv_escape(&h.parent),
                    csv_escape(&h.path),
                    h.size,
                    csv_escape(&d.mtime_str)
                );
            }
            let n = self.hits.len() as u64;
            let sfx = if self.total_matches > n {
                format!(" (of {} total matches)", format_count(self.total_matches))
            } else {
                String::new()
            };
            (
                format!("zenfind-results-{ts}.csv"),
                out,
                format!("Exported {}{sfx}", count_label(n, "row")),
            )
        };
        spawn_export_csv(
            dest_name,
            out,
            ok_prefix,
            self.workers.evt_tx.clone(),
            ctx.clone(),
        );
    }

    pub fn rebuild_row_displays(&mut self) {
        let scope_ref = self.scope_dir.as_deref();
        self.rows_display = self
            .hits
            .iter()
            .map(|h| build_row_display(h, &self.home_prefix, scope_ref))
            .collect();
        self.recompute_dup_runs();
    }

    fn clear_reindex_tracking(&mut self) {
        self.reindex_pending = false;
        self.reindex_started_at = None;
        self.reindex_baseline = None;
        self.reindex_saw_in_progress = false;
    }

    fn fail_content_search(&mut self, err: String) {
        self.content_searching = false;
        self.content_hits.clear();
        self.content_is_error = true;
        self.content_meta = err;
    }

    fn finish_search_inflight(&mut self, seq: u64, indexed_total: u64) {
        self.initial_response_received = true;
        self.search_in_flight_since = None;
        self.in_flight_is_bg_refresh = false;
        self.loading_more = false;
        self.displayed_seq = seq;
        if indexed_total > 0 {
            self.indexed_total = indexed_total;
        }
    }

    fn cache_sha256(&mut self, key: (String, u64, i64), hex: String) {
        if self.sha256_cache.len() >= 256 {
            self.sha256_cache.clear();
        }
        self.sha256_cache.insert(key, hex);
    }

    pub fn drain_events(&mut self, ctx: &egui::Context) {
        while let Ok(evt) = self.workers.evt_rx.try_recv() {
            match evt {
                WorkerEvt::SearchResult {
                    seq,
                    append,
                    background_refresh,
                    response,
                    source,
                } if seq == self.search_seq => {
                    self.on_search_result(ctx, seq, append, background_refresh, response, source);
                }
                WorkerEvt::SearchError {
                    seq,
                    append,
                    background_refresh,
                    source,
                    indexed_total,
                    message,
                } if seq == self.search_seq => {
                    self.on_search_error(
                        seq,
                        append,
                        background_refresh,
                        source,
                        indexed_total,
                        message,
                    );
                }
                WorkerEvt::BackgroundRefreshDeferred { seq, is_stats } => {
                    let matched = if is_stats && seq == self.storage_seq {
                        (self.stats_loading, self.stats_is_bg_refresh) = (false, false);
                        true
                    } else if !is_stats && seq == self.search_seq {
                        self.finish_search_inflight(seq, 0);
                        true
                    } else {
                        false
                    };
                    if matched {
                        self.bg_refresh_not_before = Some(Instant::now() + Duration::from_secs(2));
                        self.pending_live_refresh = true;
                    }
                }
                WorkerEvt::StatsResult {
                    seq,
                    result,
                    source,
                } if seq == self.storage_seq => {
                    self.initial_response_received = true;
                    let was_bg_stats = self.stats_is_bg_refresh;
                    self.stats_loading = false;
                    self.stats_is_bg_refresh = false;
                    self.result_source = source;
                    match result {
                        Ok(mut st) => {
                            st.top_extensions.sort_by(|a, b| {
                                b.bytes.cmp(&a.bytes).then_with(|| b.files.cmp(&a.files))
                            });
                            self.last_elapsed_us = st.elapsed_us;
                            self.storage_stats = Some(st);
                            self.stats_error = None;
                        }
                        Err(e) if !(was_bg_stats && self.storage_stats.is_some()) => {
                            self.stats_error = Some(e);
                        }
                        Err(_) => {}
                    }
                }
                WorkerEvt::ContentResult { seq, result } if seq == self.content_seq => {
                    self.content_searching = false;
                    match result {
                        Ok(res) => {
                            self.content_is_error = false;
                            let capped = res.truncated
                                || res.searched_files >= CONTENT_MAX_FILES
                                || res.hits.len() >= CONTENT_MAX_HITS;
                            let shown = format_count(res.hits.len() as u64);
                            let mnoun = if res.hits.len() == 1 {
                                "match"
                            } else {
                                "matches"
                            };
                            let files = count_label(res.searched_files as u64, "file");
                            let ms = res.elapsed_us as f64 / 1000.0;
                            self.content_meta = match (capped, res.hits.is_empty()) {
                                (true, true) => {
                                    format!("No matches in the first {files} ({ms:.1} ms)")
                                }
                                (true, false) => format!(
                                    "Showing first {shown} {mnoun} across {files} ({ms:.1} ms)"
                                ),
                                _ => format!("{shown} {mnoun} across {files} ({ms:.1} ms)"),
                            };
                            self.content_hits = res.hits;
                        }
                        Err(e) => self.fail_content_search(e),
                    }
                }
                WorkerEvt::PreviewLoaded {
                    seq,
                    path,
                    focus_line,
                    loaded,
                    image,
                } if seq == self.preview_seq && path == self.preview_path => {
                    self.preview_loading = false;
                    self.preview_focus_line = focus_line;
                    self.preview_scroll_to_focus =
                        focus_line.is_some() && self.preview_loaded.is_none();
                    *self.cached_code_preview.borrow_mut() = None;
                    let protected = loaded.meta.trash_protected
                        || crate::desktop::is_protected_trash_lexical(&path);
                    *self.cached_trash_protected.borrow_mut() = Some((path.clone(), protected));
                    if let Some(ov) = self.inspected_override.as_mut()
                        && ov.path == path
                        && let Some(mtime_sec) = loaded.meta.mtime_sec
                    {
                        ov.mtime_sec = mtime_sec;
                        ov.size = loaded.meta.exact_bytes.unwrap_or(0);
                        ov.is_symlink = loaded.meta.is_symlink;
                        ov.is_dir = matches!(loaded.body, PreviewBody::Folder { .. });
                        self.previewed_sig = Some((ov.size, ov.mtime_sec));
                    }
                    self.preview_texture = image.map(|img| {
                        ctx.load_texture(
                            format!("preview:{seq}:{path}"),
                            img,
                            TextureOptions::LINEAR,
                        )
                    });
                    self.preview_loaded = Some(loaded);
                }
                WorkerEvt::HashComputed {
                    job_id,
                    key,
                    result,
                } => {
                    if job_id == self.hash_job_id {
                        self.hash_computing_path = None;
                    }
                    match result {
                        Ok((bytes_hashed, hex)) if bytes_hashed == key.1 => {
                            self.cache_sha256(key, hex)
                        }
                        Ok(_) if job_id == self.hash_job_id => {
                            self.set_warn_toast("File changed while computing SHA-256; try again")
                        }
                        Err(e) if job_id == self.hash_job_id => self.set_warn_toast(e),
                        _ => {}
                    }
                }
                WorkerEvt::CompareComputed {
                    job_id,
                    paths,
                    summary,
                    identical,
                } if job_id == self.compare_job_id => {
                    self.compare_computing = false;
                    self.compare_paths.clear();
                    let toast_summary = summary.clone();
                    self.compare_verdict = Some(CompareVerdict {
                        paths,
                        summary,
                        identical,
                    });
                    self.sync_compare_verdict_to_selection();
                    if !self.show_preview || self.preview_header_compact {
                        self.set_toast(toast_summary, !identical);
                    }
                }
                WorkerEvt::RedundantVerified {
                    job_id,
                    redundant_paths,
                    verified_guards,
                    group_count,
                    error,
                } if job_id == self.redundant_job_id => {
                    self.redundant_computing = false;
                    self.redundant_cancel = None;
                    if let Some(err) = error {
                        self.set_warn_toast(format!("Duplicate content check stopped: {err}"));
                    } else {
                        self.redundant_guards = verified_guards;
                        let path_set: HashSet<&str> =
                            redundant_paths.iter().map(String::as_str).collect();
                        let picked: Vec<usize> = self
                            .hits
                            .iter()
                            .enumerate()
                            .filter_map(|(i, h)| path_set.contains(h.path.as_str()).then_some(i))
                            .collect();
                        let selected_n = self.apply_redundant_selection(picked);
                        self.set_info_toast(if selected_n > 0 {
                            format!("Selected {selected_n} byte-identical redundant copies across {group_count} groups (1 primary kept per group)")
                        } else {
                            "No byte-identical redundant copies found (files with matching name/size had different contents)".into()
                        });
                    }
                }
                WorkerEvt::TrashGuardsReady { seq, result } if seq == self.trash_guard_seq => {
                    self.on_trash_guards(result)
                }
                WorkerEvt::TrashFinished(outcome) => self.on_trash_finished(outcome),
                WorkerEvt::Status {
                    daemon,
                    daemon_busy,
                    offline_entries,
                    offline_built_sec,
                } => {
                    self.on_status_evt(
                        ctx,
                        daemon,
                        daemon_busy,
                        offline_entries,
                        offline_built_sec,
                    );
                }
                WorkerEvt::ReindexStarted { message } => {
                    self.arm_reindex_baseline();
                    self.set_info_toast(message);
                }
                WorkerEvt::ReindexFinished { ok, message } => {
                    self.clear_reindex_tracking();
                    self.set_toast(message, !ok);
                    if ok {
                        let _ = self.workers.status_tx.send(StatusJob::Refresh);
                        self.dispatch_user_active_lens();
                    }
                }
                WorkerEvt::WatchLimitUpdated { ok, message } => self.set_toast(message, !ok),
                WorkerEvt::ActionWarning(w) => self.set_warn_toast(w),
                WorkerEvt::FolderSuggestions { seq, paths } if seq == self.folder_seq => {
                    self.folder_displayed_seq = seq;
                    self.folder_suggestions = paths;
                    let choices = self.build_folder_choices();
                    clamp_cursor(&mut self.folder_cursor, choices.len());
                    if self.pending_folder_enter.take() == Some(seq) && self.show_folder_picker {
                        self.run_folder_choice_from(ctx, &choices, self.folder_cursor);
                    }
                }
                WorkerEvt::PathChecked { seq, path, is_dir } if seq == self.path_check_seq => {
                    self.pasted_check = Some((path, Some(is_dir)));
                }
                WorkerEvt::FolderPicked(dir) => {
                    self.execute_action(ctx, UiAction::EnterFolder(dir))
                }
                WorkerEvt::CommonFolders(found) => self.common_user_folders = found,
                WorkerEvt::ExportFinished(res) => {
                    let msg =
                        res.map(|(what, dest)| format!("{what} to {}", self.shorten_path(&dest)));
                    self.set_toast_res(msg);
                }
                WorkerEvt::ClipboardPngReady(res) => {
                    let msg = res.and_then(|(name, bytes)| {
                        self.drag_out.copy_image_png(bytes).map(|()| {
                            format!(
                                "Copied \"{name}\" image — paste with Ctrl+V in Slack or browser"
                            )
                        })
                    });
                    self.set_toast_res(msg);
                }
                WorkerEvt::WorkerPanic { kind, seq, message } => {
                    match kind {
                        WorkerKind::Search if seq == self.search_seq => self.on_search_error(
                            seq,
                            self.loading_more,
                            self.in_flight_is_bg_refresh,
                            self.result_source,
                            0,
                            message.clone(),
                        ),
                        WorkerKind::Stats if seq == self.storage_seq => {
                            self.stats_loading = false;
                            self.stats_is_bg_refresh = false;
                            if self.storage_stats.is_none() {
                                self.stats_error = Some(message.clone());
                            }
                        }
                        WorkerKind::Preview if seq == self.preview_seq => {
                            self.preview_loading = false;
                            self.preview_loaded = Some(LoadedPreview {
                                meta: crate::preview::PreviewMeta::default(),
                                body: PreviewBody::Special("Preview unavailable.".into()),
                            });
                        }
                        WorkerKind::Content if seq == self.content_seq => {
                            self.fail_content_search(message.clone());
                        }
                        _ => {}
                    }
                    self.set_warn_toast(message);
                }
                _ => {}
            }
        }
    }

    fn on_search_result(
        &mut self,
        ctx: &egui::Context,
        seq: u64,
        append: bool,
        background_refresh: bool,
        response: zenfind_core::search::SearchResponse,
        source: ResultSource,
    ) {
        let was_bg = (background_refresh || self.in_flight_is_bg_refresh) && !append;
        self.finish_search_inflight(seq, response.indexed_total);
        self.result_source = source;
        self.query_error = None;
        self.total_matches = response.total_matches;
        self.last_elapsed_us = response.elapsed_us;

        let (_, _, _, _, eff_sig) = self.effective_search_params();
        let same_query = append || was_bg || eff_sig == self.last_dispatched_signature;
        self.last_dispatched_signature = eff_sig;

        if append {
            let raw_len = response.hits.len();
            self.next_offset = self.next_offset.saturating_add(raw_len);
            if raw_len > 0 {
                let mut seen: HashSet<String> = self.hits.iter().map(|h| h.path.clone()).collect();
                let scope_ref = self.scope_dir.as_deref();
                for h in response.hits {
                    if seen.insert(h.path.clone()) {
                        self.rows_display
                            .push(build_row_display(&h, &self.home_prefix, scope_ref));
                        self.hits.push(h);
                    }
                }
                self.recompute_dup_runs();
            }
            self.has_more = raw_len > 0 && (self.next_offset as u64) < self.total_matches;
        } else {
            self.next_offset = response.hits.len();
            self.has_more =
                !response.hits.is_empty() && (self.next_offset as u64) < self.total_matches;
            if !(was_bg && hits_unchanged(&self.hits, &response.hits)) {
                if same_query {
                    self.selection.snapshot_paths(&self.hits);
                }
                self.hits = response.hits;
                self.rebuild_row_displays();
                self.selection.on_new_hits(&self.hits, same_query);
                self.sync_compare_verdict_to_selection();
                if !same_query {
                    self.redundant_guards.clear();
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

    fn on_search_error(
        &mut self,
        seq: u64,
        append: bool,
        background_refresh: bool,
        source: ResultSource,
        indexed_total: u64,
        message: String,
    ) {
        let was_bg = background_refresh || (self.in_flight_is_bg_refresh && !append);
        self.finish_search_inflight(seq, indexed_total);
        self.pending_enter = None;
        if append || (was_bg && !self.hits.is_empty()) {
            if append {
                self.has_more = false;
            }
            self.query_error = Some(message);
            return;
        }
        self.result_source = source;
        self.query_error = Some(message);
        self.clear_search_results_state();
        self.sync_compare_verdict_to_selection();
    }

    fn on_trash_finished(&mut self, outcome: crate::desktop::TrashOutcome) {
        self.trash_in_flight = false;
        if !outcome.moved.is_empty() {
            for p in &outcome.moved {
                self.redundant_guards.remove(p);
            }
            let removed: HashSet<&Path> = outcome
                .moved
                .iter()
                .filter_map(|s| {
                    let trimmed = s.trim_end_matches('/');
                    (!trimmed.is_empty()).then(|| Path::new(trimmed))
                })
                .collect();
            let is_removed_or_child =
                |path: &str| Path::new(path).ancestors().any(|anc| removed.contains(anc));
            if self
                .inspected_override
                .as_ref()
                .is_some_and(|h| is_removed_or_child(h.path.as_str()))
            {
                self.inspected_override = None;
            }
            self.selection.snapshot_paths(&self.hits);
            let before_len = self.hits.len();
            self.hits.retain(|h| !is_removed_or_child(h.path.as_str()));
            let pruned = before_len - self.hits.len();
            self.next_offset = self.next_offset.saturating_sub(pruned);
            self.rebuild_row_displays();
            self.total_matches = self.total_matches.saturating_sub(pruned as u64);
            self.has_more = !self.hits.is_empty() && (self.next_offset as u64) < self.total_matches;
            self.selection.on_new_hits(&self.hits, true);
            self.sync_compare_verdict_to_selection();
            self.maybe_load_preview();
            if matches!(self.lens, Lens::Storage | Lens::Duplicates) {
                self.dispatch_user_active_lens();
            }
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
        if !self.show_palette
            && !self.show_folder_picker
            && !self.show_help_modal
            && !self.content_input_focused
        {
            self.focus_search_box = true;
        }
    }

    fn on_status_evt(
        &mut self,
        ctx: &egui::Context,
        daemon: Option<DaemonStatus>,
        daemon_busy: bool,
        offline_entries: u64,
        offline_built_sec: i64,
    ) {
        self.initial_response_received = true;
        let any_popup_open = egui::Popup::is_any_open(ctx);
        let had_daemon = self.daemon_status.is_some();
        self.daemon_busy = daemon_busy;
        if daemon.is_none() && daemon_busy && had_daemon {
            return;
        }

        let now_indexing = daemon.as_ref().is_some_and(|s| s.indexing_in_progress);
        if now_indexing && !self.was_indexing {
            self.indexing_baseline = daemon
                .as_ref()
                .map(|s| (s.build_generation, s.built_unix_sec));
        }
        if self.reindex_pending {
            match &daemon {
                Some(st) if st.indexing_in_progress => {
                    self.reindex_saw_in_progress = true;
                    if self.reindex_baseline.is_none() {
                        self.reindex_baseline = Some((st.build_generation, st.built_unix_sec));
                    }
                }
                Some(st) => {
                    let elapsed = self
                        .reindex_started_at
                        .map_or(Duration::ZERO, |t0| t0.elapsed());
                    let refreshed = self.reindex_baseline.is_some_and(|(pg, pb)| {
                        st.build_generation != pg || st.built_unix_sec != pb
                    });
                    let timeout_s = if self.reindex_baseline.is_some() {
                        5
                    } else {
                        180
                    };
                    if refreshed {
                        self.clear_reindex_tracking();
                        self.set_info_toast("Index refreshed");
                        self.dispatch_user_active_lens();
                    } else if self.was_indexing
                        || self.reindex_saw_in_progress
                        || elapsed >= Duration::from_secs(timeout_s)
                    {
                        self.clear_reindex_tracking();
                        self.set_warn_toast("Rebuild did not complete");
                    }
                }
                None if had_daemon && !daemon_busy => {
                    self.clear_reindex_tracking();
                    self.set_warn_toast("Daemon disconnected during reindex; using offline index");
                }
                _ => {}
            }
        } else if self.was_indexing
            && !now_indexing
            && let (Some(st), Some((prev_gen, prev_built))) = (&daemon, self.indexing_baseline)
            && (st.build_generation != prev_gen || st.built_unix_sec != prev_built)
        {
            self.set_info_toast("Index refreshed");
            self.dispatch_user_active_lens();
        }
        if !now_indexing {
            self.indexing_baseline = None;
        }
        self.was_indexing = now_indexing;

        if let Some(ref st) = daemon {
            self.indexed_total = st.entry_count;
            let live_sig = (
                st.entry_count,
                st.dir_count,
                st.live_delta_entries,
                st.live_events_total,
                st.built_unix_sec,
                st.build_generation,
            );
            if !had_daemon || self.last_live_index_sig != Some(live_sig) {
                let prev_sig = self.last_live_index_sig;
                self.last_live_index_sig = Some(live_sig);
                let delta_only =
                    had_daemon && prev_sig.is_some_and(|p| p.4 == live_sig.4 && p.5 == live_sig.5);
                if delta_only
                    && let Some(last_t) = self.last_bg_refresh_at
                    && last_t.elapsed() < Duration::from_secs(10)
                {
                    let rem = Duration::from_secs(10).saturating_sub(last_t.elapsed());
                    self.bg_delta_not_before = Some(Instant::now() + rem);
                    self.pending_live_refresh = true;
                    ctx.request_repaint_after(rem);
                } else {
                    self.bg_delta_not_before = None;
                    let _ = self.maybe_dispatch_background_refresh(any_popup_open, false);
                }
            }
        } else if offline_entries > 0 {
            self.indexed_total = offline_entries;
            self.offline_built_sec = offline_built_sec;
        }
        self.daemon_status = daemon;
    }
}

fn hits_unchanged(a: &[SearchHit], b: &[SearchHit]) -> bool {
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
