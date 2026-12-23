//! Top bar, menus, status footer, Inside-files drawer, virtualized results table,
//! and `eframe::App::ui` shell for `ZenFindApp`.

use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Color32, CornerRadius, CursorIcon, Frame, Key, Layout, Margin, Pos2, Rect,
    RichText, Sense, Stroke, TextEdit, Vec2,
    text::{CCursor, CCursorRange},
};
use egui_extras::{Column, TableBuilder};
use zenfind_core::query::{QueryModes, SortBy};
use zenfind_core::{format_bytes, format_count};

use crate::app::{
    BOOKMARK_INPUT_ID, CategoryFilter, DuplicateKind, Lens, RecentRange, SEARCH_INPUT_ID, UiAction,
    ZenFindApp, format_index_age,
};
use crate::input::handle_shortcuts;
use crate::store::save_bookmarks;
use crate::theme::{Theme, ThemeMode, font_lg, font_md, font_sm, mono_sm};
use crate::view_inspector::render_inspector_contents;
use crate::view_modals::{render_command_palette, render_help_modal, render_trash_confirm_bar};
use crate::view_storage::render_storage_lens;
use crate::widgets::{
    action_button, build_highlighted_name, clean_entry_name, cycle_sort, draw_cross,
    draw_entry_icon, elide_filename_middle, filter_pill, icon_close_button, menu_button,
    sort_header,
};
use crate::worker::{ResultSource, StatusJob};

impl ZenFindApp {
    pub fn render_top_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let t = self.theme;
        let is_indexing = self.is_indexing();
        let viewport_w = ctx.content_rect().width();

        egui::Panel::top("top_bar")
            .frame(
                Frame::new()
                    .fill(t.surface)
                    .inner_margin(Margin::symmetric(14, 9)),
            )
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing = Vec2::new(6.0, 7.0);

                // ---------- Row 1: Search Input + 4 Quiet Controls ----------
                ui.allocate_ui_with_layout(
                    Vec2::new(ui.available_width(), 30.0),
                    Layout::right_to_left(Align::Center),
                    |ui| {
                        if filter_pill(ui, "?", self.show_help_modal, false, t)
                            .on_hover_text("Search Reference & Shortcuts (F1)")
                            .clicked()
                        {
                            self.show_help_modal = !self.show_help_modal;
                        }

                        if filter_pill(ui, "Actions", self.show_palette, false, t)
                            .on_hover_text("Command Palette (Ctrl+K)")
                            .clicked()
                        {
                            if self.show_palette {
                                self.close_palette_and_refocus();
                            } else {
                                self.open_palette();
                            }
                        }

                        if filter_pill(ui, "Inside files", self.show_content_bar, false, t)
                            .on_hover_text("Search inside matched files (Ctrl+G)")
                            .clicked()
                        {
                            self.execute_action(ctx, UiAction::ToggleContentBar);
                        }

                        self.render_bookmarks_button(ui, ctx);

                        let rem_w = ui.available_width().max(160.0);
                        ui.allocate_ui_with_layout(
                            Vec2::new(rem_w, 30.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                self.render_scope_chip(ui, ctx);

                                let input_w = ui.available_width().max(110.0);
                                let search_id = egui::Id::unique(SEARCH_INPUT_ID);
                                let right_pad = if self.query.is_empty() { 10 } else { 28 };
                                let hint = match self.lens {
                                    Lens::Storage => "Type to search all files, or browse folders below…",
                                    Lens::Recent if self.auto_opened_recent => {
                                        "Search all files and folders…"
                                    }
                                    Lens::Recent => "Filter recent files…",
                                    Lens::Duplicates => {
                                        "Filter duplicate candidates (e.g. *.pdf)…"
                                    }
                                    Lens::Files => "Search files and folders…",
                                };
                                let edit_out = TextEdit::singleline(&mut self.query)
                                    .id(search_id)
                                    .hint_text(RichText::new(hint).color(t.text_subtle))
                                    .font(font_lg())
                                    .margin(Margin {
                                        left: 10,
                                        right: right_pad,
                                        top: 5,
                                        bottom: 5,
                                    })
                                    .desired_width(input_w)
                                    .show(ui);
                                let resp = edit_out.response;
                                if self.focus_search_box {
                                    resp.request_focus();
                                    self.focus_search_box = false;
                                }
                                if self.select_all_search {
                                    let mut state = edit_out.state;
                                    state.cursor.set_char_range(Some(CCursorRange::two(
                                        CCursor::new(0),
                                        CCursor::new(self.query.chars().count()),
                                    )));
                                    state.store(ctx, search_id);
                                    self.select_all_search = false;
                                }
                                if resp.clicked() {
                                    self.list_active = false;
                                }
                                if resp.changed() {
                                    self.list_active = false;
                                    self.history_pos = None;
                                    // when opened empty on `Recent`, typing immediately upgrades to `Files`!
                                    if !self.query.trim().is_empty()
                                        && (self.lens == Lens::Storage
                                            || (self.lens == Lens::Recent
                                                && self.auto_opened_recent))
                                    {
                                        self.auto_opened_recent = false;
                                        if self.lens == Lens::Storage
                                            && self.scope_dir.as_deref() == Some("/")
                                        {
                                            self.scope_dir = None;
                                        }
                                        self.lens = Lens::Files;
                                    }
                                    self.dispatch_user_active_lens();
                                }
                                if !self.query.is_empty() {
                                    let clear_rect = Rect::from_center_size(
                                        Pos2::new(resp.rect.right() - 14.0, resp.rect.center().y),
                                        Vec2::splat(20.0),
                                    );
                                    let clear_resp = ui.interact(
                                        clear_rect,
                                        egui::Id::unique("clear_query_btn"),
                                        Sense::click(),
                                    );
                                    if clear_resp.hovered() {
                                        ctx.set_cursor_icon(CursorIcon::PointingHand);
                                        ui.painter().rect_filled(
                                            clear_rect,
                                            CornerRadius::same(4),
                                            t.btn_hover,
                                        );
                                    }
                                    draw_cross(
                                        ui.painter(),
                                        clear_rect.center(),
                                        3.4,
                                        if clear_resp.hovered() {
                                            t.text
                                        } else {
                                            t.text_muted
                                        },
                                    );
                                    if clear_resp.on_hover_text("Clear search (Esc)").clicked() {
                                        self.push_history();
                                        self.query.clear();
                                        self.focus_search_box = true;
                                        self.dispatch_user_active_lens();
                                    }
                                }
                            },
                        );
                    },
                );

                // ---------- Row 2: Lenses + Contextual Filters (left) & Match / View / Preview (right) ----------
                ui.allocate_ui_with_layout(
                    Vec2::new(ui.available_width(), 26.0),
                    Layout::right_to_left(Align::Center),
                    |ui| {
                        if filter_pill(ui, "Preview", self.show_preview, false, t)
                            .on_hover_text("Toggle Inspector & Preview pane (Alt+P)")
                            .clicked()
                        {
                            let next = !self.show_preview;
                            if next {
                                let sr = ctx.content_rect();
                                if sr.width() < 900.0 && sr.height() < 540.0 && self.show_content_bar
                                {
                                    self.show_content_bar = false;
                                }
                            }
                            self.set_show_preview(next);
                        }

                        self.render_view_menu(ui, ctx, is_indexing);
                        self.render_match_menu(ui);

                        let left_w = ui.available_width().max(120.0);
                        ui.allocate_ui_with_layout(
                            Vec2::new(left_w, 26.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                for lens in Lens::ALL {
                                    let is_default = lens == Lens::Files;
                                    if filter_pill(ui, lens.label(), self.lens == lens, is_default, t)
                                        .clicked()
                                    {
                                        self.execute_action(ctx, UiAction::SetLens(lens));
                                    }
                                }

                                if self.lens != Lens::Storage {
                                    ui.separator();
                                }

                                match self.lens {
                                    Lens::Storage => {}
                                    Lens::Recent => {
                                        for r in [
                                            RecentRange::Today,
                                            RecentRange::Past7Days,
                                            RecentRange::Past30Days,
                                        ] {
                                            let (lbl, _) = r.spec();
                                            if filter_pill(
                                                ui,
                                                lbl,
                                                self.recent_range == r,
                                                r == RecentRange::Today,
                                                t,
                                            )
                                            .clicked()
                                            {
                                                self.auto_opened_recent = false;
                                                self.recent_range = r;
                                                self.dispatch_search();
                                            }
                                        }
                                    }
                                    Lens::Duplicates => {
                                        for dk in [DuplicateKind::SameName, DuplicateKind::SameSize] {
                                            let (lbl, _, tip) = dk.spec();
                                            if filter_pill(
                                                ui,
                                                lbl,
                                                self.dup_kind == dk,
                                                dk == DuplicateKind::SameName,
                                                t,
                                            )
                                            .on_hover_text(tip)
                                            .clicked()
                                            {
                                                self.dup_kind = dk;
                                                self.dispatch_search();
                                            }
                                        }
                                    }
                                    Lens::Files => {
                                        if viewport_w >= 980.0 {
                                            for cat in CategoryFilter::ALL {
                                                let (lbl, _) = cat.spec();
                                                if filter_pill(
                                                    ui,
                                                    lbl,
                                                    self.category == cat,
                                                    cat == CategoryFilter::All,
                                                    t,
                                                )
                                                .clicked()
                                                {
                                                    self.category = cat;
                                                    self.dispatch_search();
                                                }
                                            }
                                        } else {
                                            self.render_compact_category_menu(ui);
                                        }
                                    }
                                }
                            },
                        );
                    },
                );

                if let Some(ref err) = self.query_error {
                    Frame::new()
                        .fill(t.status_warn_bg)
                        .stroke(Stroke::new(1.0, t.status_warn))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(10, 5))
                        .show(ui, |ui| {
                            ui.label(RichText::new(err).font(font_sm()).color(t.status_warn));
                        });
                }

                if self.show_content_bar {
                    ui.allocate_ui_with_layout(
                        Vec2::new(ui.available_width(), 28.0),
                        Layout::right_to_left(Align::Center),
                        |ui| {
                            let search_lbl = if self.content_searching {
                                "Searching…"
                            } else {
                                "Find"
                            };
                            let can_search =
                                !self.content_query.trim().is_empty() && !self.content_searching;
                            let run_clicked = action_button(ui, search_lbl, can_search, t).clicked();

                            if filter_pill(ui, ".*", self.content_regex, false, t)
                                .on_hover_text(
                                    "Use Regular Expression inside files (off = exact literal text)",
                                )
                                .clicked()
                            {
                                self.content_regex = !self.content_regex;
                                self.persist_prefs();
                                if !self.content_query.trim().is_empty() {
                                    self.dispatch_content_search();
                                }
                            }

                            let left_w = ui.available_width().max(140.0);
                            ui.allocate_ui_with_layout(
                                Vec2::new(left_w, 28.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.label(
                                        RichText::new("Inside files:")
                                            .font(font_sm())
                                            .color(t.text_muted),
                                    );
                                    let cw = ui.available_width().max(100.0);
                                    let hint = if self.content_regex {
                                        "Regular expression inside matched files (Enter)…"
                                    } else {
                                        "Exact text inside matched files (Enter)…"
                                    };
                                    let cresp = ui.add_sized(
                                        [cw, 26.0],
                                        TextEdit::singleline(&mut self.content_query)
                                            .hint_text(RichText::new(hint).color(t.text_subtle))
                                            .font(font_md())
                                            .margin(Margin::symmetric(8, 4)),
                                    );
                                    if self.focus_content_box {
                                        cresp.request_focus();
                                        self.focus_content_box = false;
                                    }
                                    let enter_submitted = cresp.lost_focus()
                                        && ui.input(|i| i.key_pressed(Key::Enter));
                                    if enter_submitted {
                                        // Keep focus inside the `Inside files` input on Enter!
                                        cresp.request_focus();
                                    }
                                    self.content_input_focused =
                                        cresp.has_focus() || enter_submitted;
                                    if (run_clicked && can_search) || enter_submitted {
                                        self.dispatch_content_search();
                                    }
                                },
                            );
                        },
                    );
                } else {
                    self.content_input_focused = false;
                }

                render_trash_confirm_bar(self, ui, ctx);

                let rect = ui.max_rect();
                ui.painter().line_segment(
                    [
                        Pos2::new(rect.left() - 14.0, rect.bottom() + 9.0),
                        Pos2::new(rect.right() + 14.0, rect.bottom() + 9.0),
                    ],
                    Stroke::new(1.0, t.border),
                );
            });
    }

    fn render_scope_chip(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let Some(scope) = self.scope_dir.clone() else {
            return;
        };
        if scope == "/" && self.lens != Lens::Storage {
            return;
        }
        let t = self.theme;
        let leaf = std::path::Path::new(&scope)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "/".into());
        let chip_label = elide_filename_middle(&leaf, 18);

        let mut next_scope: Option<Option<String>> = None;
        let pop_id = ui.make_persistent_id("scope_breadcrumb_popup");
        // `show_count_badge = false` so the scope chip never shows `"In: folder · 1"`!
        let chip_btn =
            menu_button(ui, &format!("In: {chip_label}"), 1, false, t).on_hover_text(format!(
                "Scoped to {}\nClick for parent folders",
                self.shorten_path(&scope)
            ));

        egui::Popup::from_toggle_button_response(&chip_btn)
            .id(pop_id)
            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
            .show(|ui| {
                ui.set_min_width(220.0);
                ui.set_max_width(280.0);
                ui.label(
                    RichText::new("Widen folder scope")
                        .font(font_sm())
                        .color(t.text_subtle),
                );
                ui.add_space(3.0);
                let mut cur = std::path::Path::new(&scope);
                while let Some(parent) = cur.parent() {
                    let p_str = parent.to_string_lossy().into_owned();
                    let shown = if p_str.is_empty() || p_str == "/" {
                        "/ (All drives)".into()
                    } else {
                        self.shorten_path(&p_str)
                    };
                    if menu_row(ui, &shown, false, "", t) {
                        next_scope = Some(if p_str.is_empty() || p_str == "/" {
                            if self.lens == Lens::Storage {
                                Some("/".into())
                            } else {
                                None
                            }
                        } else {
                            Some(p_str)
                        });
                        ui.close();
                        break;
                    }
                    if p_str.is_empty() || p_str == "/" {
                        break;
                    }
                    cur = parent;
                }
                ui.separator();
                if menu_row(ui, "Clear folder scope", false, "Backspace", t) {
                    next_scope = Some(None);
                    ui.close();
                }
            });

        if icon_close_button(ui, "clear_scope_chip", "Clear folder scope", t).clicked() {
            next_scope = Some(None);
        }

        if let Some(sc) = next_scope {
            self.execute_action(ctx, UiAction::SetScope(sc));
        }
    }

    fn render_bookmarks_button(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let t = self.theme;
        let mut pick: Option<(String, Option<String>)> = None;
        let mut save_now = false;
        let mut remove_idx: Option<usize> = None;

        let bm_id = ui.make_persistent_id("bookmarks_popup");
        let bm_btn = menu_button(ui, "Bookmarks", 0, false, t)
            .on_hover_text("Saved search bookmarks (Ctrl+D)");
        egui::Popup::from_toggle_button_response(&bm_btn)
            .id(bm_id)
            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
            .show(|ui| {
                ui.set_min_width(250.0);
                ui.set_max_width(330.0);
                let can_save = !self.query.trim().is_empty() || self.scope_dir.is_some();
                if can_save {
                    let already = self
                        .bookmarks
                        .iter()
                        .any(|b| b.query == self.query.trim() && b.scope == self.scope_dir);
                    if already {
                        if menu_row(ui, "Remove bookmark for current search", false, "Ctrl+D", t) {
                            save_now = true;
                            ui.close();
                        }
                    } else {
                        ui.horizontal(|ui| {
                            let b_resp = ui.add_sized(
                                [170.0, 24.0],
                                TextEdit::singleline(&mut self.bookmark_name_draft)
                                    .id(egui::Id::unique(BOOKMARK_INPUT_ID))
                                    .hint_text(
                                        RichText::new("Bookmark name (optional)")
                                            .color(t.text_subtle),
                                    )
                                    .font(font_sm()),
                            );
                            let enter_pressed =
                                b_resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                            if action_button(ui, "Save", true, t).clicked() || enter_pressed {
                                save_now = true;
                                ui.close();
                            }
                        });
                    }
                    if !self.bookmarks.is_empty() {
                        ui.separator();
                    }
                }

                if self.bookmarks.is_empty() {
                    ui.label(
                        RichText::new("No saved bookmarks yet.")
                            .font(font_sm())
                            .color(t.text_subtle),
                    );
                } else {
                    for (bi, bm) in self.bookmarks.iter().enumerate() {
                        ui.allocate_ui_with_layout(
                            Vec2::new(ui.available_width(), 24.0),
                            Layout::right_to_left(Align::Center),
                            |ui| {
                                if icon_close_button(ui, ("rm_bm", bi), "Remove bookmark", t)
                                    .clicked()
                                {
                                    remove_idx = Some(bi);
                                }
                                let lbl = elide_filename_middle(&bm.label, 30);
                                let tip = match &bm.scope {
                                    Some(sc) => {
                                        format!("{} (in {})", bm.query, self.shorten_path(sc))
                                    }
                                    None => bm.query.clone(),
                                };
                                if menu_row_width(ui, &lbl, false, "", ui.available_width(), t)
                                    .on_hover_text(tip)
                                    .clicked()
                                {
                                    pick = Some((bm.query.clone(), bm.scope.clone()));
                                    ui.close();
                                }
                            },
                        );
                    }
                }
            });

        if save_now {
            let custom = std::mem::take(&mut self.bookmark_name_draft);
            self.toggle_bookmark(Some(custom));
        }
        if let Some(ri) = remove_idx {
            self.bookmarks.remove(ri);
            save_bookmarks(&self.bookmarks);
            self.set_info_toast("Removed bookmark");
        }
        if let Some((query, scope)) = pick {
            self.execute_action(ctx, UiAction::ApplyBookmark { query, scope });
        }
    }

    fn render_match_menu(&mut self, ui: &mut egui::Ui) {
        let t = self.theme;
        let active = self.active_match_count();
        let pop_id = ui.make_persistent_id("match_options_popup");
        let btn = menu_button(ui, "Match", active, true, t)
            .on_hover_text("Case, full path, whole word, regex, and accent matching");
        let mut changed = false;
        egui::Popup::from_toggle_button_response(&btn)
            .id(pop_id)
            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
            .show(|ui| {
                ui.set_min_width(235.0);
                ui.set_max_width(260.0);
                for (label, shortcut, flag) in [
                    ("Match case", "Ctrl+I", &mut self.modes.match_case),
                    ("Match full path", "Ctrl+U", &mut self.modes.match_path),
                    ("Whole word", "Ctrl+B", &mut self.modes.whole_word),
                    ("Regular expression", "Ctrl+R", &mut self.modes.regex_mode),
                    ("Match accents", "Ctrl+M", &mut self.modes.match_diacritics),
                ] {
                    if menu_row(ui, label, *flag, shortcut, t) {
                        *flag = !*flag;
                        changed = true;
                    }
                }
                if active > 0 {
                    ui.separator();
                    if menu_row(ui, "Reset match options", false, "", t) {
                        self.modes = QueryModes::default();
                        changed = true;
                        ui.close();
                    }
                }
            });
        if changed {
            self.dispatch_search();
        }
    }

    fn render_view_menu(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, is_indexing: bool) {
        let t = self.theme;
        let active = self.active_view_departures();
        let pop_id = ui.make_persistent_id("view_options_popup");
        let btn = menu_button(ui, "View", active, true, t)
            .on_hover_text("Hidden files, build folders, theme, export, and reindex");
        let mut deferred: Option<UiAction> = None;
        egui::Popup::from_toggle_button_response(&btn)
            .id(pop_id)
            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
            .show(|ui| {
                ui.set_min_width(245.0);
                ui.set_max_width(270.0);
                if menu_row(ui, "Show hidden files", self.include_hidden, "", t) {
                    deferred = Some(UiAction::ToggleHidden);
                }
                if menu_row(ui, "Skip build & cache folders", self.skip_ignored, "", t) {
                    deferred = Some(UiAction::ToggleSkipIgnored);
                }
                ui.separator();
                if menu_row(ui, self.prefs.theme_mode.label(), false, "", t) {
                    deferred = Some(UiAction::CycleTheme);
                }
                if menu_row(ui, "Export current view to CSV", false, "Ctrl+E", t) {
                    deferred = Some(UiAction::ExportCsv);
                    ui.close();
                }
                let reindex_lbl = if is_indexing {
                    "Indexing drives in background…"
                } else {
                    "Rebuild index"
                };
                if !is_indexing && menu_row(ui, reindex_lbl, false, "F5", t) {
                    deferred = Some(UiAction::TriggerReindex);
                    ui.close();
                }
            });
        if let Some(act) = deferred {
            self.execute_action(ctx, act);
        }
    }

    fn render_compact_category_menu(&mut self, ui: &mut egui::Ui) {
        let t = self.theme;
        let (cur_lbl, _) = self.category.spec();
        let label = format!("Type: {cur_lbl}");
        let active = usize::from(self.category != CategoryFilter::All);
        let pop_id = ui.make_persistent_id("compact_cat_popup");
        let btn = menu_button(ui, &label, active, false, t);
        let mut picked = None;
        egui::Popup::from_toggle_button_response(&btn)
            .id(pop_id)
            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
            .show(|ui| {
                ui.set_min_width(150.0);
                ui.set_max_width(210.0);
                for cat in CategoryFilter::ALL {
                    let (lbl, _) = cat.spec();
                    if menu_row(ui, lbl, self.category == cat, "", t) {
                        picked = Some(cat);
                        ui.close();
                    }
                }
            });
        if let Some(c) = picked {
            self.category = c;
            self.dispatch_search();
        }
    }

    pub fn render_status_footer(&mut self, ui: &mut egui::Ui, viewport_w: f32) {
        let t = self.theme;
        egui::Panel::bottom("status_footer")
            .frame(
                Frame::new()
                    .fill(t.surface)
                    .inner_margin(Margin::symmetric(14, 6)),
            )
            .show(ui, |ui| {
                let top_rect = ui.max_rect();
                ui.painter().line_segment(
                    [
                        Pos2::new(top_rect.left() - 14.0, top_rect.top() - 6.0),
                        Pos2::new(top_rect.right() + 14.0, top_rect.top() - 6.0),
                    ],
                    Stroke::new(1.0, t.border),
                );

                let mut dismiss_toast = false;
                ui.allocate_ui_with_layout(
                    Vec2::new(ui.available_width(), 20.0),
                    Layout::right_to_left(Align::Center),
                    |ui| {
                        if let Some(ref toast) = self.toast {
                            let (bg, border, fg) = if toast.is_warning {
                                (t.status_warn_bg, t.status_warn, t.status_warn)
                            } else {
                                (t.accent_bg, t.accent, t.accent)
                            };
                            Frame::new()
                                .fill(bg)
                                .stroke(Stroke::new(1.0, border))
                                .corner_radius(CornerRadius::same(5))
                                .inner_margin(Margin::symmetric(8, 2))
                                .show(ui, |ui| {
                                    if toast.is_warning {
                                        let (x_rect, x_resp) = ui
                                            .allocate_exact_size(Vec2::splat(16.0), Sense::click());
                                        if x_resp.hovered() {
                                            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                                        }
                                        draw_cross(ui.painter(), x_rect.center(), 3.2, fg);
                                        if x_resp.on_hover_text("Dismiss").clicked() {
                                            dismiss_toast = true;
                                        }
                                    }
                                    ui.label(
                                        RichText::new(&toast.message)
                                            .font(font_sm())
                                            .strong()
                                            .color(fg),
                                    );
                                });
                        } else if viewport_w >= 980.0 {
                            ui.label(
                                RichText::new(
                                    "Enter Open · Ctrl+Enter Reveal · Ctrl+K Actions · F1 Help",
                                )
                                .font(font_sm())
                                .color(t.text_subtle),
                            );
                        }

                        let rem = ui.available_width().max(80.0);
                        ui.allocate_ui_with_layout(
                            Vec2::new(rem, 20.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                let (dot_col, status_lbl, status_tip) =
                                    self.compute_honest_status();
                                let (rect, dot_resp) =
                                    ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                                ui.painter().circle_filled(rect.center(), 4.0, dot_col);
                                dot_resp.on_hover_text(&status_tip);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(status_lbl)
                                            .font(font_sm())
                                            .color(t.text_muted),
                                    )
                                    .selectable(false),
                                )
                                .on_hover_text(status_tip);

                                ui.separator();

                                let ms = self.last_elapsed_us as f64 / 1000.0;
                                let timing = if ms < 1.0 {
                                    format!("{ms:.2} ms")
                                } else {
                                    format!("{ms:.1} ms")
                                };
                                let summary = if self.lens == Lens::Storage {
                                    format!("Storage view · {timing}")
                                } else {
                                    let noun = if self.total_matches == 1 {
                                        "match"
                                    } else {
                                        "matches"
                                    };
                                    let count_str = if self.total_matches > self.hits.len() as u64 {
                                        format!(
                                            "{} of {} {noun}",
                                            format_count(self.hits.len() as u64),
                                            format_count(self.total_matches)
                                        )
                                    } else {
                                        format!("{} {noun}", format_count(self.total_matches))
                                    };
                                    let sel_note = if self.selection.selected.len() > 1 {
                                        format!(
                                            " · {} selected ({})",
                                            self.selection.selected.len(),
                                            format_bytes(self.selection.selected_file_bytes)
                                        )
                                    } else {
                                        String::new()
                                    };
                                    format!("{count_str} · {timing}{sel_note}")
                                };
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(summary).font(font_sm()).color(t.text),
                                    )
                                    .selectable(false)
                                    .truncate(),
                                );
                            },
                        );
                    },
                );
                if dismiss_toast {
                    self.toast = None;
                }
            });
    }

    fn compute_honest_status(&self) -> (Color32, String, String) {
        let t = self.theme;
        if self.is_indexing() {
            return (
                t.status_busy,
                "Indexing drives…".into(),
                "Scanning drives in background; existing index remains searchable.".into(),
            );
        }
        if let Some(ref st) = self.daemon_status {
            let count = format_count(st.entry_count);
            if let ResultSource::OfflineIndex { built_unix_sec } = self.result_source {
                let age = format_index_age(built_unix_sec);
                return (
                    t.status_busy,
                    format!("Offline index ({age}) · {count} entries"),
                    "Daemon socket was unreachable for last query; fell back to on-disk snapshot."
                        .into(),
                );
            }
            if st.watcher.arming || st.watcher.needs_reconcile {
                return (
                    t.status_busy,
                    format!("Catching up · {count} entries"),
                    format!(
                        "Live watcher is reconciling recent changes ({} folders watched).",
                        format_count(st.watcher.watched_dirs as u64)
                    ),
                );
            }
            if !st.watcher.active {
                return (
                    t.status_warn,
                    format!("Not watching · {count} entries"),
                    "Daemon is running without active filesystem watches.".into(),
                );
            }
            let tip = if st.watcher.watch_cap_hit {
                format!(
                    "Watched folders: {} (kernel watch limit reached; run zf --doctor).\nSIMD: {} · Daemon RSS: {} MiB",
                    format_count(st.watcher.watched_dirs as u64),
                    st.simd_tier,
                    st.rss_kib / 1024
                )
            } else {
                format!(
                    "Live filesystem watching active ({} folders watched; build/cache trees skipped by design).\nSIMD: {} · Daemon RSS: {} MiB",
                    format_count(st.watcher.watched_dirs as u64),
                    st.simd_tier,
                    st.rss_kib / 1024
                )
            };
            let label = if st.watcher.watch_cap_hit {
                format!("Live (partial watch) · {count} entries")
            } else {
                format!("Live · {count} entries")
            };
            return (t.status_live, label, tip);
        }

        if self.daemon_busy {
            return (
                t.status_busy,
                "Live (busy) · connecting…".into(),
                "Live daemon accepted connection and is finishing an active operation.".into(),
            );
        }
        if self.indexed_total > 0 {
            let built_sec = match self.result_source {
                ResultSource::OfflineIndex { built_unix_sec } if built_unix_sec > 0 => {
                    built_unix_sec
                }
                _ => self.offline_built_sec,
            };
            let age = format_index_age(built_sec);
            return (
                t.status_busy,
                format!(
                    "Offline index ({age}) · {} entries",
                    format_count(self.indexed_total)
                ),
                "Reading on-disk index directly (zenfindd service is not running).".into(),
            );
        }
        if !self.initial_response_received {
            return (
                t.status_busy,
                "Loading index…".into(),
                "Connecting to ZenFind…".into(),
            );
        }
        (
            t.status_warn,
            "No index yet — click View > Rebuild index".into(),
            "No index file found yet.".into(),
        )
    }

    pub fn render_content_drawer(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        if !self.show_content_bar || (!self.content_searching && self.content_meta.is_empty()) {
            return;
        }
        let t = self.theme;
        let screen_h = ctx.content_rect().height();
        let max_drawer_h = (screen_h * 0.34).clamp(115.0, 320.0);
        egui::Panel::bottom("content_drawer")
            .resizable(true)
            .default_size(170.0_f32.min(max_drawer_h))
            .min_size(100.0)
            .max_size(max_drawer_h)
            .frame(
                Frame::new()
                    .fill(t.surface_alt)
                    .inner_margin(Margin::symmetric(14, 8)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let summary = if self.content_searching {
                        "Searching inside matched files…".into()
                    } else {
                        self.content_meta.clone()
                    };
                    let col = if self.content_is_error {
                        t.status_warn
                    } else {
                        t.text_muted
                    };
                    ui.label(RichText::new(summary).font(font_sm()).color(col));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if action_button(ui, "Clear", true, t).clicked() {
                            // Advance `content_seq` so in-flight results cannot resurrect cleared hits!
                            self.bump_content_seq();
                            self.content_searching = false;
                            self.content_hits.clear();
                            self.content_meta.clear();
                            self.content_is_error = false;
                        }
                    });
                });
                ui.add_space(4.0);

                let mut clicked_hit: Option<(String, usize, bool)> = None;
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show_rows(ui, 22.0, self.content_hits.len(), |ui, range| {
                        for ch in &self.content_hits[range] {
                            let row_w = ui.available_width();
                            let (rect, resp) =
                                ui.allocate_exact_size(Vec2::new(row_w, 21.0), Sense::click());
                            if resp.hovered() {
                                ctx.set_cursor_icon(CursorIcon::PointingHand);
                                ui.painter()
                                    .rect_filled(rect, CornerRadius::same(4), t.row_hover);
                            }
                            let loc =
                                format!("{}:{}", self.shorten_path(&ch.path), ch.line_number);
                            let lg = ui.painter().layout_no_wrap(loc, mono_sm(), t.accent);
                            ui.painter().galley(
                                Pos2::new(rect.left() + 4.0, rect.center().y - lg.size().y * 0.5),
                                lg.clone(),
                                t.accent,
                            );
                            let snippet: String = ch.line_text.trim().chars().take(150).collect();
                            let sg = ui.painter().layout_no_wrap(snippet, mono_sm(), t.text);
                            let sx = (rect.left() + lg.size().x + 14.0).min(rect.right() - 20.0);
                            ui.painter()
                                .with_clip_rect(Rect::from_min_max(
                                    Pos2::new(sx, rect.top()),
                                    rect.max,
                                ))
                                .galley(
                                    Pos2::new(sx, rect.center().y - sg.size().y * 0.5),
                                    sg,
                                    t.text,
                                );

                            if resp.double_clicked() {
                                clicked_hit = Some((ch.path.clone(), ch.line_number as usize, true));
                            } else if resp.clicked() {
                                clicked_hit =
                                    Some((ch.path.clone(), ch.line_number as usize, false));
                            }
                            resp.on_hover_text(
                                "Click to jump Preview to this line · Double-click to open in editor at line",
                            );
                        }
                    });

                if let Some((path, line, open_editor)) = clicked_hit {
                    self.inspect_content_hit(path.clone(), line);
                    if open_editor {
                        self.execute_action(ctx, UiAction::OpenAtLine { path, line });
                    }
                }
            });
    }

    pub fn render_results_table(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let t = self.theme;
        if self.hits.is_empty() {
            let avail = ui.available_size();
            ui.allocate_ui_with_layout(avail, Layout::top_down(Align::Center), |ui| {
                ui.add_space((avail.y * 0.30).max(20.0));
                if self.query_error.is_some() {
                    // Never claim "No matching files" when the query has a syntax error!
                    ui.label(
                        RichText::new("Update the search expression above to view matches.")
                            .font(font_lg())
                            .color(t.text_muted),
                    );
                } else if !self.initial_response_received || self.search_in_flight_since.is_some() {
                    ui.label(
                        RichText::new("Searching index…")
                            .font(font_lg())
                            .color(t.text_muted),
                    );
                } else if self.indexed_total == 0 {
                    ui.label(
                        RichText::new("No index built yet.")
                            .font(font_lg())
                            .strong()
                            .color(t.text),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(
                            "Build the index once to search millions of files instantly.",
                        )
                        .font(font_sm())
                        .color(t.text_muted),
                    );
                    ui.add_space(10.0);
                    if action_button(ui, "Build Index Now", !self.is_indexing(), t).clicked() {
                        self.execute_action(ctx, UiAction::TriggerReindex);
                    }
                } else {
                    ui.label(
                        RichText::new("No matching files or folders.")
                            .font(font_lg())
                            .color(t.text_muted),
                    );
                    if self.lens == Lens::Recent && !self.query.trim().is_empty() {
                        ui.add_space(8.0);
                        if action_button(ui, "Search all files instead", true, t).clicked() {
                            self.execute_action(ctx, UiAction::SetLens(Lens::Files));
                        }
                    } else if self.has_active_filters() {
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new("Active filters or folder scope may be hiding matches.")
                                .font(font_sm())
                                .color(t.text_subtle),
                        );
                        ui.add_space(8.0);
                        if action_button(ui, "Reset Active Filters", true, t).clicked() {
                            self.reset_filters();
                        }
                    }
                }
            });
            return;
        }

        let dim_stale = self
            .search_in_flight_since
            .is_some_and(|ts| ts.elapsed() > Duration::from_millis(110));

        let avail_w = ui.available_width();
        let compact_dates = avail_w < 680.0;
        let mod_col_w = if compact_dates { 92.0 } else { 126.0 };
        let size_col_w = 80.0;
        let default_name_w = self
            .prefs
            .name_col_w
            .clamp(140.0, (avail_w * 0.42).max(160.0));
        self.visible_page_rows = ((ui.available_height() - 32.0) / 25.0).floor().max(4.0) as usize;

        let scroll_target = if self.scroll_to_top {
            self.scroll_to_top = false;
            self.scroll_to_selected = false;
            Some(0)
        } else if self.scroll_to_selected {
            self.scroll_to_selected = false;
            self.selection.primary(self.hits.len())
        } else {
            None
        };

        let table_top = ui.cursor().min;
        let header_line_y = table_top.y + 26.0;
        let (eff_q, _) = self.compose_query_and_modes();
        let active_sort = self.effective_sort(&eff_q);

        let mut pending_action: Option<UiAction> = None;
        let mut next_sort: Option<SortBy> = None;
        let mut clicked_row: Option<(usize, bool, bool)> = None;
        let mut context_row: Option<usize> = None;
        let mut max_visible_row: usize = 0;
        let mut next_hovered: Option<usize> = None;
        let mut observed_name_col_w: Option<f32> = None;

        let mut tb = TableBuilder::new(ui)
            .striped(false)
            .resizable(false)
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(
                Column::initial(default_name_w)
                    .at_least(125.0)
                    .at_most((avail_w - mod_col_w - size_col_w - 110.0).max(140.0))
                    .resizable(true)
                    .clip(true),
            )
            .column(Column::remainder().at_least(90.0).clip(true))
            .column(Column::exact(size_col_w))
            .column(Column::exact(mod_col_w))
            .sense(Sense::click());
        if let Some(row_idx) = scroll_target {
            tb = tb.scroll_to_row(row_idx, None);
        }

        tb.header(26.0, |mut header| {
            for (ci, (title, asc, desc, right)) in [
                ("Name", SortBy::NameAsc, SortBy::NameDesc, false),
                ("Folder", SortBy::PathAsc, SortBy::PathDesc, false),
                ("Size", SortBy::SizeDesc, SortBy::SizeAsc, true),
                ("Modified", SortBy::ModifiedDesc, SortBy::ModifiedAsc, true),
            ]
            .into_iter()
            .enumerate()
            {
                header.col(|ui| {
                    if ci == 0 {
                        observed_name_col_w = Some(ui.max_rect().width());
                    }
                    // Pass `active_sort` so `Recent` (`ModifiedDesc`) and `Duplicates` (`NameAsc`/`SizeDesc`)
                    // always show the true sort arrow and reverse in 1 click!
                    if sort_header(ui, title, active_sort, asc, desc, right, t) {
                        next_sort = Some(cycle_sort(active_sort, asc, desc));
                    }
                });
            }
        })
        .body(|body| {
            let sel_count = self.selection.selected.len();
            let reg_sel_count = self.selected_regular_file_count();
            body.rows(25.0, self.hits.len(), |mut row| {
                let idx = row.index();
                max_visible_row = max_visible_row.max(idx);
                let hit = &self.hits[idx];
                let disp = &self.rows_display[idx];
                let is_sel = self.selection.selected.contains(&idx);
                row.set_selected(is_sel);
                row.set_hovered(self.hovered_row == Some(idx) && !is_sel);

                row.col(|ui| {
                    if is_sel {
                        let rr = ui.max_rect();
                        ui.painter().rect_filled(
                            Rect::from_min_max(
                                Pos2::new(rr.left() - 4.0, rr.top() + 2.0),
                                Pos2::new(rr.left() - 1.5, rr.bottom() - 2.0),
                            ),
                            CornerRadius::same(1),
                            t.accent,
                        );
                    }
                    ui.add_space(3.0);
                    draw_entry_icon(ui, hit.is_dir, hit.is_symlink, t);
                    let mut job = build_highlighted_name(hit, &self.home_prefix, t);
                    if dim_stale {
                        for sec in &mut job.sections {
                            sec.format.color = sec.format.color.gamma_multiply(0.65);
                        }
                    }
                    ui.add(egui::Label::new(job).selectable(false).truncate());
                });

                row.col(|ui| {
                    let col = if dim_stale {
                        t.text_muted.gamma_multiply(0.65)
                    } else {
                        t.text_muted
                    };
                    ui.add(
                        egui::Label::new(
                            RichText::new(&disp.short_parent).font(font_md()).color(col),
                        )
                        .selectable(false)
                        .truncate(),
                    );
                });

                row.col(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(&disp.size_str)
                                    .font(font_md())
                                    .color(t.text_muted),
                            )
                            .selectable(false),
                        );
                    });
                });

                row.col(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let date_s = if compact_dates {
                            &disp.mtime_short
                        } else {
                            &disp.mtime_str
                        };
                        ui.add(
                            egui::Label::new(
                                RichText::new(date_s).font(font_sm()).color(t.text_subtle),
                            )
                            .selectable(false),
                        );
                    });
                });

                let r = row.response();
                if r.hovered() {
                    next_hovered = Some(idx);
                }
                if r.secondary_clicked() {
                    context_row = Some(idx);
                    let multi = if is_sel { sel_count.max(1) } else { 1 };
                    self.context_menu_snapshot = Some((hit.clone(), multi));
                }
                if r.clicked() {
                    let (ctrl, shift) =
                        ctx.input(|i| (i.modifiers.ctrl || i.modifiers.command, i.modifiers.shift));
                    clicked_row = Some((idx, ctrl, shift));
                }
                if r.double_clicked() {
                    pending_action = Some(UiAction::Open {
                        path: hit.path.clone(),
                        name: clean_entry_name(hit, &self.home_prefix).into_owned(),
                    });
                }

                // Render right-click menu from `context_menu_snapshot` so background updates NEVER swap the target!
                r.context_menu(|ui| {
                    ui.set_min_width(210.0);
                    ui.set_max_width(250.0);
                    let (target, effective_multi) =
                        self.context_menu_snapshot.clone().unwrap_or_else(|| {
                            (hit.clone(), if is_sel { sel_count.max(1) } else { 1 })
                        });
                    let scope_dir = if target.is_dir {
                        target.path.clone()
                    } else {
                        target.parent.clone()
                    };
                    let clean_nm = clean_entry_name(&target, &self.home_prefix).into_owned();

                    if menu_row(ui, "Open", false, "Enter", t) {
                        pending_action = Some(UiAction::Open {
                            path: target.path.clone(),
                            name: clean_nm.clone(),
                        });
                        ui.close();
                    }
                    if menu_row(ui, "Reveal in Folder", false, "Ctrl+Enter", t) {
                        pending_action = Some(UiAction::Reveal(target.path.clone()));
                        ui.close();
                    }
                    if menu_row(ui, "Open Terminal Here", false, "", t) {
                        pending_action = Some(UiAction::OpenTerminal(scope_dir.clone()));
                        ui.close();
                    }
                    if reg_sel_count >= 2
                        && menu_row(ui, "Compare Selected (SHA-256)", false, "", t)
                    {
                        pending_action = Some(UiAction::CompareSelectedFiles);
                        ui.close();
                    }
                    ui.separator();
                    let copy_lbl = if effective_multi > 1 {
                        format!("Copy {effective_multi} Paths")
                    } else {
                        "Copy Path".into()
                    };
                    if menu_row(ui, &copy_lbl, false, "Ctrl+C", t) {
                        pending_action = Some(if effective_multi > 1 {
                            UiAction::CopySelectedPaths
                        } else {
                            UiAction::CopyText {
                                text: target.path.clone(),
                                toast: "Copied path".into(),
                            }
                        });
                        ui.close();
                    }
                    if menu_row(ui, "Copy Folder Path", false, "", t) {
                        pending_action = Some(UiAction::CopyText {
                            text: scope_dir.clone(),
                            toast: "Copied folder path".into(),
                        });
                        ui.close();
                    }
                    if menu_row(ui, "Copy Filename", false, "", t) {
                        pending_action = Some(UiAction::CopyText {
                            text: clean_nm,
                            toast: "Copied filename".into(),
                        });
                        ui.close();
                    }
                    ui.separator();
                    if menu_row(ui, "Scope Search to Folder", false, "", t) {
                        pending_action = Some(UiAction::SetScope(Some(scope_dir)));
                        ui.close();
                    }
                    let trash_lbl = if effective_multi > 1 {
                        format!("Move {effective_multi} Items to Trash…")
                    } else {
                        "Move to Trash…".into()
                    };
                    if menu_row(ui, &trash_lbl, false, "Delete", t) {
                        pending_action = Some(if effective_multi > 1 {
                            UiAction::AskTrashSelected
                        } else {
                            UiAction::AskTrash(vec![target.path])
                        });
                        ui.close();
                    }
                });
            });
        });

        // Persist user-resized Name column width!
        if let Some(w) = observed_name_col_w
            && (w - self.prefs.name_col_w).abs() > 4.0
        {
            self.prefs.name_col_w = w.clamp(130.0, 800.0);
        }

        ui.painter().line_segment(
            [
                Pos2::new(table_top.x, header_line_y),
                Pos2::new(table_top.x + avail_w, header_line_y),
            ],
            Stroke::new(1.0, t.border),
        );

        self.hovered_row = next_hovered;

        if max_visible_row + 180 >= self.hits.len() && (self.hits.len() as u64) < self.total_matches
        {
            self.request_next_page();
        }

        if let Some(cidx) = context_row {
            self.list_active = true;
            self.inspected_override = None;
            self.selection.ensure_context_selected(cidx, &self.hits);
            self.sync_compare_verdict_to_selection();
            self.preview_focus_line = None;
            self.maybe_load_preview();
        }
        if let Some((idx, ctrl, shift)) = clicked_row {
            self.list_active = true;
            self.inspected_override = None;
            self.selection
                .handle_row_click(idx, ctrl, shift, &self.hits);
            self.sync_compare_verdict_to_selection();
            self.preview_focus_line = None;
            self.maybe_load_preview();
            self.focus_search_box = true;
        }
        if let Some(ns) = next_sort {
            self.set_current_view_sort(ns);
            self.dispatch_search();
        }
        if let Some(act) = pending_action {
            self.execute_action(ctx, act);
        }
    }
}

impl eframe::App for ZenFindApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();

        if self.cli_theme_override.is_none() && self.prefs.theme_mode == ThemeMode::System {
            let want_dark = ThemeMode::System.resolve_dark(&ctx);
            if want_dark != self.theme.dark {
                self.theme = Theme::for_dark(want_dark);
                self.theme.apply(&ctx);
            }
        }

        self.drain_events(&ctx);
        handle_shortcuts(self, &ctx);

        // Schedule exact wakeup for `110ms` slow-search dim!
        if let Some(t0) = self.search_in_flight_since {
            let el = t0.elapsed();
            if el < Duration::from_millis(115) {
                ctx.request_repaint_after(Duration::from_millis(115).saturating_sub(el));
            }
        }

        // Automated single-shot `--screenshot` hook: wait until animations and data settle before capture.
        if let Some(ref out_path) = self.screenshot_out
            && !self.screenshot_requested
        {
            let preview_ready = !self.show_preview || !self.preview_loading;
            let main_ready = if self.lens == Lens::Storage {
                !self.stats_loading
            } else {
                self.initial_response_received && self.search_in_flight_since.is_none()
            };
            if main_ready && preview_ready {
                ctx.clear_animations();
                self.frames_after_results += 1;
                if self.frames_after_results == 6 {
                    self.screenshot_requested = true;
                    let out_c = out_path.clone();
                    let ctx_c = ctx.clone();
                    ctx.request_screenshot(move |img| {
                        let _ = crate::save_rgba_png(&out_c, &img);
                        ctx_c.send_viewport_cmd(egui::ViewportCommand::Close);
                        ctx_c.request_repaint();
                    });
                }
                ctx.request_repaint();
            } else {
                ctx.request_repaint_after(Duration::from_millis(40));
            }
        }

        // Persist user-resized window dimensions ONLY when `--size` was not forced!
        let screen_rect = ctx.content_rect();
        if self.cli_size_override.is_none()
            && ((screen_rect.width() - self.prefs.window_w).abs() > 8.0
                || (screen_rect.height() - self.prefs.window_h).abs() > 8.0)
        {
            self.prefs.window_w = screen_rect.width();
            self.prefs.window_h = screen_rect.height();
        }

        let focused = ctx.input(|i| i.focused);
        let poll_interval = if self.is_indexing() {
            Duration::from_secs(1)
        } else if focused {
            Duration::from_secs(5)
        } else {
            Duration::from_secs(30)
        };
        let since_poll = self.last_status_poll.elapsed();
        if since_poll >= poll_interval {
            self.last_status_poll = Instant::now();
            let _ = self.workers.status_tx.send(StatusJob::Refresh);
            ctx.request_repaint_after(poll_interval);
        } else {
            ctx.request_repaint_after(poll_interval.saturating_sub(since_poll));
        }

        if let Some(due) = self.pending_content_at {
            let now = Instant::now();
            if now >= due {
                self.dispatch_content_search();
            } else {
                ctx.request_repaint_after(due.saturating_duration_since(now));
            }
        }

        if let Some(ref toast) = self.toast {
            let ttl = if toast.is_warning {
                Duration::from_secs(9)
            } else {
                Duration::from_millis(3_200)
            };
            let elapsed = toast.created_at.elapsed();
            if elapsed >= ttl {
                self.toast = None;
            } else {
                ctx.request_repaint_after(ttl.saturating_sub(elapsed));
            }
        }

        let viewport_w = screen_rect.width();
        let viewport_h = screen_rect.height();
        let t = self.theme;

        self.render_top_bar(ui, &ctx);
        self.render_status_footer(ui, viewport_w);
        self.render_content_drawer(ui, &ctx);

        // Allow Inspector in `Storage` whenever `inspected_override` is active,
        // and size bottom preview conservatively (`148 px` default) so `780x460` always shows >=4 table rows!
        let show_inspector =
            self.show_preview && (self.lens != Lens::Storage || self.inspected_override.is_some());
        if show_inspector {
            if viewport_w >= 900.0 {
                let max_preview_w = (viewport_w * 0.42).max(260.0);
                let resp = egui::Panel::right("preview_pane_right")
                    .resizable(true)
                    .default_size(self.prefs.preview_w.min(max_preview_w))
                    .min_size(245.0)
                    .max_size(max_preview_w)
                    .frame(
                        Frame::new()
                            .fill(t.surface_alt)
                            .inner_margin(Margin::symmetric(14, 11)),
                    )
                    .show(ui, |ui| {
                        let r = ui.max_rect();
                        ui.painter().line_segment(
                            [
                                Pos2::new(r.left() - 14.0, r.top() - 11.0),
                                Pos2::new(r.left() - 14.0, r.bottom() + 11.0),
                            ],
                            Stroke::new(1.0, t.border),
                        );
                        render_inspector_contents(self, ui, &ctx);
                    });
                let new_w = resp.response.rect.width();
                if (new_w - self.prefs.preview_w).abs() > 6.0 {
                    self.prefs.preview_w = new_w.clamp(245.0, max_preview_w);
                }
            } else {
                let max_h = (viewport_h * 0.38).clamp(156.0, 240.0);
                egui::Panel::bottom("preview_pane_bottom")
                    .resizable(true)
                    .default_size(164.0_f32.min(max_h))
                    .min_size(136.0)
                    .max_size(max_h)
                    .frame(
                        Frame::new()
                            .fill(t.surface_alt)
                            .inner_margin(Margin::symmetric(14, 8)),
                    )
                    .show(ui, |ui| {
                        let r = ui.max_rect();
                        ui.painter().line_segment(
                            [
                                Pos2::new(r.left() - 14.0, r.top() - 8.0),
                                Pos2::new(r.right() + 14.0, r.top() - 8.0),
                            ],
                            Stroke::new(1.0, t.border),
                        );
                        render_inspector_contents(self, ui, &ctx);
                    });
            }
        }

        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(t.bg)
                    .inner_margin(Margin::symmetric(12, 6)),
            )
            .show(ui, |ui| {
                if self.lens == Lens::Storage {
                    render_storage_lens(self, ui, &ctx);
                } else {
                    self.render_results_table(ui, &ctx);
                }
            });

        render_help_modal(self, &ctx);
        render_command_palette(self, &ctx);

        // Auto-return keyboard focus to search box when no modal/popup/input owns focus!
        if !self.show_palette
            && !self.show_help_modal
            && self.pending_trash.is_none()
            && !egui::Popup::is_any_open(&ctx)
            && !self.content_input_focused
            && ctx.memory(|m| m.focused()).is_none()
        {
            ctx.memory_mut(|m| m.request_focus(egui::Id::unique(SEARCH_INPUT_ID)));
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.persist_prefs();
    }
}

pub fn menu_row(ui: &mut egui::Ui, label: &str, checked: bool, shortcut: &str, t: Theme) -> bool {
    menu_row_width(
        ui,
        label,
        checked,
        shortcut,
        ui.available_width().max(160.0),
        t,
    )
    .clicked()
}

pub fn menu_row_width(
    ui: &mut egui::Ui,
    label: &str,
    checked: bool,
    shortcut: &str,
    width: f32,
    t: Theme,
) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 24.0), Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        ui.painter()
            .rect_filled(rect, CornerRadius::same(4), t.row_hover);
    }
    if checked {
        let dot_c = Pos2::new(rect.left() + 8.0, rect.center().y);
        ui.painter().circle_filled(dot_c, 3.0, t.accent);
    }
    let text_col = if checked { t.accent } else { t.text };
    let lg = ui
        .painter()
        .layout_no_wrap(label.to_string(), font_sm(), text_col);
    ui.painter().galley(
        Pos2::new(rect.left() + 18.0, rect.center().y - lg.size().y * 0.5),
        lg,
        text_col,
    );
    if !shortcut.is_empty() {
        let sg = ui
            .painter()
            .layout_no_wrap(shortcut.to_string(), mono_sm(), t.text_subtle);
        ui.painter().galley(
            Pos2::new(
                rect.right() - sg.size().x - 6.0,
                rect.center().y - sg.size().y * 0.5,
            ),
            sg,
            t.text_subtle,
        );
    }
    resp
}
