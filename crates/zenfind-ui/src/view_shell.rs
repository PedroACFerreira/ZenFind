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
use zenfind_core::search::SearchHit;
use zenfind_core::{format_bytes, format_count};

use crate::app::{
    BOOKMARK_INPUT_ID, CategoryFilter, DuplicateKind, Lens, RecentRange, SEARCH_INPUT_ID, UiAction,
    ZenFindApp, format_index_age, mtime_date_slice,
};
use crate::input::handle_shortcuts;
use crate::theme::{Theme, ThemeMode, font_lg, font_md, font_sm, mono_sm};
use crate::view_inspector::render_inspector_contents;
use crate::view_modals::{
    render_command_palette, render_folder_picker, render_help_modal, render_trash_confirm_bar,
};
use crate::view_storage::render_storage_lens;
use crate::widgets::{
    action_button, allocate_interactive_row, build_highlighted_name, char_byte_offset,
    clean_entry_name, cycle_sort, drag_started_past_threshold, draw_cross, draw_drag_grip,
    draw_entry_icon, elide_filename_middle, elide_path_start, filter_pill, fit_char_budget,
    icon_close_button, menu_button, menu_row, menu_row_width, paint_row_text, path_leaf_or,
    show_menu_popup, sort_header, warn_banner,
};
use crate::worker::ResultSource;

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

                        if filter_pill(ui, "Inside files", self.show_content_bar, true, t)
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
                                self.render_search_input(ui, ctx);
                            },
                        );
                    },
                );

                // ---------- Row 2: Lenses + Contextual Filters (left) & Match / View / Preview (right) ----------
                ui.allocate_ui_with_layout(
                    Vec2::new(ui.available_width(), 26.0),
                    Layout::right_to_left(Align::Center),
                    |ui| {
                        // Storage opens the pane only for an inspected file.
                        if self.lens == Lens::Storage && self.inspected_override.is_none() {
                            action_button(ui, "Preview", false, t)
                                .on_hover_text("Select a file to preview it");
                        } else if filter_pill(ui, "Preview", self.show_preview, true, t)
                            .on_hover_text("Toggle Inspector & Preview pane (Alt+P)")
                            .clicked()
                        {
                            self.execute_action(ctx, UiAction::TogglePreview);
                        }

                        self.render_view_menu(ui, ctx, is_indexing);
                        self.render_match_menu(ui);

                        let left_w = ui.available_width().max(120.0);
                        ui.allocate_ui_with_layout(
                            Vec2::new(left_w, 26.0),
                            Layout::left_to_right(Align::Center),
                            |ui| self.render_lens_filters(ui, ctx, viewport_w),
                        );
                    },
                );

                if let Some(ref err) = self.query_error {
                    warn_banner(ui, err, font_sm(), 10, 5, t);
                } else if let Some(pasted_dir) = self.detected_pasted_folder() {
                    self.render_pasted_folder_banner(ui, ctx, pasted_dir);
                }

                if self.show_content_bar {
                    self.render_content_bar_row(ui);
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

    fn render_search_input(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let t = self.theme;
        let input_w = ui.available_width().max(110.0);
        let search_id = egui::Id::unique(SEARCH_INPUT_ID);
        let right_pad = if self.query.is_empty() { 10 } else { 28 };
        let hint = match self.lens {
            Lens::Storage => "Type to search all files, or browse folders below…",
            Lens::Recent if self.auto_opened_recent => "Search all files and folders…",
            Lens::Recent => "Filter recent files…",
            Lens::Duplicates => "Filter duplicate candidates (e.g. *.pdf)…",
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
            let end = CCursor::new(self.query.chars().count());
            state
                .cursor
                .set_char_range(Some(CCursorRange::two(CCursor::new(0), end)));
            state.store(ctx, search_id);
            self.select_all_search = false;
        }
        if resp.clicked() {
            self.list_active = false;
        }
        if resp.changed() {
            self.list_active = false;
            self.history_pos = None;
            if !self.query.trim().is_empty() {
                self.upgrade_lens_on_query_edit();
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
                ui.painter()
                    .rect_filled(clear_rect, CornerRadius::same(4), t.btn_hover);
            }
            let x_col = if clear_resp.hovered() {
                t.text
            } else {
                t.text_muted
            };
            draw_cross(ui.painter(), clear_rect.center(), 3.4, x_col);
            if clear_resp.on_hover_text("Clear search (Esc)").clicked() {
                self.push_history();
                self.query.clear();
                self.focus_search_box = true;
                self.dispatch_user_active_lens();
            }
        }
    }

    fn render_lens_filters(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, viewport_w: f32) {
        let t = self.theme;
        for lens in Lens::ALL {
            if filter_pill(ui, lens.label(), self.lens == lens, lens == Lens::Files, t).clicked() {
                self.execute_action(ctx, UiAction::SetLens(lens));
            }
        }
        if self.lens != Lens::Storage {
            ui.separator();
        }
        match self.lens {
            Lens::Storage => {}
            Lens::Recent => {
                for r in RecentRange::ALL {
                    let (lbl, _) = r.spec();
                    if filter_pill(ui, lbl, self.recent_range == r, r == RecentRange::Today, t)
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
                if !self.hits.is_empty() {
                    let btn_lbl = if self.redundant_computing {
                        "Verifying…"
                    } else if viewport_w < 840.0 {
                        "Select Dups"
                    } else {
                        "Select Redundant"
                    };
                    if action_button(ui, btn_lbl, !self.redundant_computing, t)
                        .on_hover_text(
                            "Verify byte-identical non-empty regular files, keep 1 primary copy per group (shortest path / newest), and select redundant copies",
                        )
                        .clicked()
                    {
                        self.execute_action(ctx, UiAction::SelectRedundantDuplicates);
                    }
                }
            }
            Lens::Files if viewport_w >= 980.0 => {
                for cat in CategoryFilter::ALL {
                    let (lbl, _) = cat.spec();
                    if filter_pill(ui, lbl, self.category == cat, cat == CategoryFilter::All, t)
                        .clicked()
                    {
                        self.category = cat;
                        self.dispatch_search();
                    }
                }
            }
            Lens::Files => self.render_compact_category_menu(ui),
        }
        if matches!(self.lens, Lens::Recent | Lens::Duplicates)
            && self.category != CategoryFilter::All
        {
            let (clbl, _) = self.category.spec();
            if filter_pill(ui, &format!("{clbl} ×"), true, false, t)
                .on_hover_text("Click to clear active file-type filter")
                .clicked()
            {
                self.category = CategoryFilter::All;
                self.dispatch_search();
            }
        }
    }

    fn render_pasted_folder_banner(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        pasted_dir: String,
    ) {
        let t = self.theme;
        let short_dir = self.shorten_path(&pasted_dir);
        let mut enter = false;
        Frame::new()
            .fill(t.surface_alt)
            .stroke(Stroke::new(1.0, t.border))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::symmetric(10, 4))
            .show(ui, |ui| {
                ui.allocate_ui_with_layout(
                    Vec2::new(ui.available_width(), 22.0),
                    Layout::right_to_left(Align::Center),
                    |ui| {
                        if action_button(ui, "Search Inside Folder (Tab)", true, t).clicked() {
                            enter = true;
                        }
                        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                            let msg = format!("Folder path detected: {short_dir}");
                            ui.add(
                                egui::Label::new(
                                    RichText::new(msg).font(font_sm()).color(t.text_muted),
                                )
                                .truncate(),
                            );
                        });
                    },
                );
            });
        if enter {
            self.execute_action(ctx, UiAction::EnterFolder(pasted_dir));
        }
    }

    fn render_content_bar_row(&mut self, ui: &mut egui::Ui) {
        let t = self.theme;
        ui.allocate_ui_with_layout(
            Vec2::new(ui.available_width(), 28.0),
            Layout::right_to_left(Align::Center),
            |ui| {
                let mut run_clicked = false;
                if self.content_searching {
                    if action_button(ui, "Stop", true, t)
                        .on_hover_text("Stop this search inside files")
                        .clicked()
                    {
                        self.stop_content_search();
                    }
                } else {
                    let can_search = !self.content_query.trim().is_empty();
                    run_clicked = action_button(ui, "Find", can_search, t).clicked() && can_search;
                }

                if filter_pill(ui, ".*", self.content_regex, false, t)
                    .on_hover_text("Use Regular Expression inside files (off = exact literal text)")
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
                        let hint = if self.content_regex {
                            "Regular expression inside matched files (Enter)…"
                        } else {
                            "Exact text inside matched files (Enter)…"
                        };
                        let cresp = ui.add_sized(
                            [ui.available_width().max(100.0), 26.0],
                            TextEdit::singleline(&mut self.content_query)
                                .hint_text(RichText::new(hint).color(t.text_subtle))
                                .font(font_md())
                                .margin(Margin::symmetric(8, 4)),
                        );
                        if self.focus_content_box {
                            cresp.request_focus();
                            self.focus_content_box = false;
                        }
                        let enter_submitted =
                            cresp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                        if enter_submitted {
                            cresp.request_focus();
                        }
                        self.content_input_focused = cresp.has_focus() || enter_submitted;
                        if run_clicked || enter_submitted {
                            self.dispatch_content_search();
                        }
                    },
                );
            },
        );
    }

    fn render_scope_chip(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let t = self.theme;
        if !self.scope_back.is_empty() || !self.scope_fwd.is_empty() {
            if action_button(ui, "‹", !self.scope_back.is_empty(), t)
                .on_hover_text("Previous folder scope (Alt+Left)")
                .clicked()
            {
                self.execute_action(ctx, UiAction::ScopeBack);
            }
            if !self.scope_fwd.is_empty()
                && action_button(ui, "›", true, t)
                    .on_hover_text("Forward folder scope (Alt+Right)")
                    .clicked()
            {
                self.execute_action(ctx, UiAction::ScopeForward);
            }
        }
        let active_scope = self
            .scope_dir
            .clone()
            .filter(|s| !s.is_empty() && (s != "/" || self.lens == Lens::Storage));

        let (label, active_n, tip, has_clear) = if let Some(scope) = active_scope {
            let leaf = elide_filename_middle(path_leaf_or(&scope, "/"), 18);
            (
                format!("In: {leaf}"),
                1,
                format!(
                    "Searching inside {}\nClick to switch folder (Ctrl+O)",
                    self.shorten_path(&scope)
                ),
                true,
            )
        } else {
            (
                "All folders".into(),
                usize::from(self.show_folder_picker),
                "Choose a folder to search inside (Ctrl+O)".into(),
                false,
            )
        };

        let chip_btn = menu_button(ui, &label, active_n, false, t).on_hover_text(tip);
        self.folder_picker_anchor = Pos2::new(chip_btn.rect.left(), chip_btn.rect.bottom() + 6.0);
        if chip_btn.clicked() {
            egui::Popup::close_all(ctx);
            self.execute_action(ctx, UiAction::OpenFolderPicker);
        }
        // In Storage this button and Backspace both go up one folder; elsewhere both clear the scope.
        let step_up = (self.lens == Lens::Storage)
            .then(|| self.storage_step_up_action())
            .flatten();
        let clear_tip = if step_up.is_some() {
            "Step up to parent folder (Backspace)"
        } else if self.lens == Lens::Storage {
            "Clear folder scope"
        } else {
            "Clear folder scope (Backspace)"
        };
        if has_clear && icon_close_button(ui, clear_tip, t).clicked() {
            self.execute_action(ctx, step_up.unwrap_or(UiAction::SetScope(None)));
        }
    }

    fn render_bookmarks_button(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let t = self.theme;
        let mut pick: Option<(String, Option<String>)> = None;
        let mut save_now = false;
        let mut remove_idx: Option<usize> = None;

        let bm_btn = menu_button(ui, "Bookmarks", 0, false, t)
            .on_hover_text("Saved search bookmarks (Ctrl+D)");
        show_menu_popup(ui, "bookmarks_popup", &bm_btn, 250.0, 330.0, |ui| {
            if self.can_bookmark_current() {
                if self.current_bookmark_index().is_some() {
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
                                    RichText::new("Bookmark name (optional)").color(t.text_subtle),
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
                            if icon_close_button(ui, "Remove bookmark", t).clicked() {
                                remove_idx = Some(bi);
                            }
                            let lbl = elide_filename_middle(&bm.label, 30);
                            let tip = match &bm.scope {
                                Some(sc) => format!("{} (in {})", bm.query, self.shorten_path(sc)),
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
            self.remove_bookmark_at(ri);
        }
        if let Some((query, scope)) = pick {
            self.execute_action(ctx, UiAction::ApplyBookmark { query, scope });
        }
    }

    fn render_match_menu(&mut self, ui: &mut egui::Ui) {
        let t = self.theme;
        let active = self.active_match_count();
        let btn = menu_button(ui, "Match", active, true, t)
            .on_hover_text("Case, full path, whole word, regex, and accent matching");
        let mut changed = false;
        show_menu_popup(ui, "match_options_popup", &btn, 235.0, 260.0, |ui| {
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
        let btn = menu_button(ui, "View", active, true, t)
            .on_hover_text("Hidden files, build folders, theme, export, and reindex");
        let mut deferred: Option<UiAction> = None;
        show_menu_popup(ui, "view_options_popup", &btn, 245.0, 270.0, |ui| {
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
            if !is_indexing && menu_row(ui, "Rebuild index", false, "F5", t) {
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
        let btn = menu_button(
            ui,
            &format!("Type: {cur_lbl}"),
            usize::from(self.category != CategoryFilter::All),
            false,
            t,
        );
        let mut picked = None;
        show_menu_popup(ui, "compact_cat_popup", &btn, 150.0, 210.0, |ui| {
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
            .show_separator_line(false)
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
                        let max_toast_w = (ui.available_width() * 0.55).clamp(200.0, 640.0);
                        if let Some(ref toast) = self.toast {
                            let (bg, fg) = if toast.is_warning {
                                (t.status_warn_bg, t.status_warn)
                            } else {
                                (t.accent_bg, t.accent)
                            };
                            Frame::new()
                                .fill(bg)
                                .stroke(Stroke::new(1.0, fg))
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
                                    // Long messages shorten here and show in full on hover.
                                    let text_w = ui
                                        .painter()
                                        .layout_no_wrap(toast.message.clone(), font_sm(), fg)
                                        .size()
                                        .x;
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(text_w.ceil().min(max_toast_w) + 1.0, 16.0),
                                        Layout::left_to_right(Align::Center),
                                        |ui| {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(&toast.message)
                                                        .font(font_sm())
                                                        .strong()
                                                        .color(fg),
                                                )
                                                .truncate(),
                                            );
                                        },
                                    );
                                });
                        } else if viewport_w >= 980.0 {
                            let hints = if self.lens == Lens::Storage
                                && self.inspected_override.is_none()
                            {
                                "Enter Drill In · Backspace Up · Ctrl+K Actions · F1 Help"
                            } else {
                                "Enter Open · Ctrl+Enter Reveal · Ctrl+K Actions · F1 Help"
                            };
                            ui.label(RichText::new(hints).font(font_sm()).color(t.text_subtle));
                        }

                        ui.allocate_ui_with_layout(
                            Vec2::new(ui.available_width().max(80.0), 20.0),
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
                                    // Folder sizes are not known here, so a selection holding any
                                    // folder shows its count alone.
                                    let n_sel = self.selection.selected.len();
                                    let sel_note = if n_sel < 2 {
                                        String::new()
                                    } else if self.selection.selected_file_count == n_sel {
                                        format!(
                                            " · {} selected ({})",
                                            format_count(n_sel as u64),
                                            format_bytes(self.selection.selected_file_bytes)
                                        )
                                    } else {
                                        format!(" · {} selected", format_count(n_sel as u64))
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
                    "Live daemon was busy or unreachable for last query; served local index snapshot."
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
            let limit_note = if st.watcher.watch_limit_source.is_empty() {
                String::new()
            } else if st.watcher.watch_cap > 0 {
                format!(
                    "\nWatch limit: {} ({})",
                    format_count(st.watcher.watch_cap as u64),
                    st.watcher.watch_limit_source
                )
            } else {
                format!("\nWatch limit: {}", st.watcher.watch_limit_source)
            };
            let watched = format_count(st.watcher.watched_dirs as u64);
            let rss_str = if st.anon_rss_kib > 0 && st.rss_kib > st.anon_rss_kib {
                format!(
                    "{} heap ({} with index cache)",
                    format_bytes(st.anon_rss_kib * 1024),
                    format_bytes(st.rss_kib * 1024)
                )
            } else {
                format_bytes(st.rss_kib * 1024)
            };
            let (label, head) = if st.watcher.watch_cap_hit {
                (
                    format!("Live (partial watch) · {count} entries"),
                    format!(
                        "Watched folders: {watched} (watch limit reached; adjust via Ctrl+K > Watch Limit or run zf --doctor)."
                    ),
                )
            } else {
                (
                    format!("Live · {count} entries"),
                    format!(
                        "Live filesystem watching active ({watched} folders watched; build/cache trees skipped by design)."
                    ),
                )
            };
            let tip = format!(
                "{head}{limit_note}\nSIMD: {} · Daemon RSS: {rss_str}",
                st.simd_tier
            );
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
        let max_drawer_h = (ctx.content_rect().height() * 0.34).clamp(115.0, 320.0);
        // With nothing to list, the drawer is its one-line summary. It is a separate panel so the
        // height the user dragged the full drawer to is still there for the next results.
        let summary_only = self.content_hits.is_empty();
        let panel = if summary_only {
            egui::Panel::bottom("content_drawer_summary")
        } else {
            egui::Panel::bottom("content_drawer")
                .resizable(true)
                .default_size(170.0_f32.min(max_drawer_h))
                .min_size(100.0)
                .max_size(max_drawer_h)
        };
        let mut clear = false;
        panel
            .frame(Frame::new().fill(t.surface_alt).inner_margin(Margin::symmetric(14, 8)))
            .show(ui, |ui| {
                ui.allocate_ui_with_layout(
                    Vec2::new(ui.available_width(), 24.0),
                    Layout::right_to_left(Align::Center),
                    |ui| {
                        clear = action_button(ui, "Clear", true, t).clicked();
                        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                            let summary = if self.content_searching {
                                "Searching inside matched files…"
                            } else {
                                &self.content_meta
                            };
                            let col = if self.content_is_error {
                                t.status_warn
                            } else {
                                t.text_muted
                            };
                            ui.add(
                                egui::Label::new(RichText::new(summary).font(font_sm()).color(col))
                                    .truncate(),
                            );
                        });
                    },
                );
                if summary_only {
                    return;
                }
                ui.add_space(4.0);

                let mut clicked_hit: Option<(String, usize, bool)> = None;
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show_rows(ui, 22.0, self.content_hits.len(), |ui, range| {
                        for ch in &self.content_hits[range] {
                            let in_preview = self.show_preview
                                && self.preview_path == ch.path
                                && self.preview_focus_line == Some(ch.line_number as usize);
                            let (rect, resp) = allocate_interactive_row(
                                ui,
                                ui.available_width(),
                                21.0,
                                4,
                                in_preview,
                                false,
                                Sense::click(),
                                t,
                            );
                            let loc_w = paint_row_text(
                                ui,
                                rect.left() + 4.0,
                                rect.center().y,
                                false,
                                format!("{}:{}", self.shorten_path(&ch.path), ch.line_number),
                                mono_sm(),
                                t.accent,
                            );
                            let trimmed = ch.line_text.trim();
                            let snippet = trimmed[..char_byte_offset(trimmed, 150)].to_string();
                            let sx = (rect.left() + loc_w + 14.0).min(rect.right() - 20.0);
                            let sg = ui.painter().layout_no_wrap(snippet, mono_sm(), t.text);
                            ui.painter()
                                .with_clip_rect(Rect::from_min_max(Pos2::new(sx, rect.top()), rect.max))
                                .galley(Pos2::new(sx, rect.center().y - sg.size().y * 0.5), sg, t.text);

                            if resp.double_clicked() {
                                clicked_hit = Some((ch.path.clone(), ch.line_number as usize, true));
                            } else if resp.clicked() {
                                clicked_hit = Some((ch.path.clone(), ch.line_number as usize, false));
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
        if clear {
            // Also drops a search still waiting on the typing delay, which would refill the drawer.
            self.pending_content_at = None;
            self.bump_content_seq();
            self.content_searching = false;
            self.content_hits.clear();
            self.content_meta.clear();
            self.content_is_error = false;
        }
    }

    fn render_row_context_menu(
        &self,
        ui: &mut egui::Ui,
        hit: &SearchHit,
        is_sel: bool,
        sel_count: usize,
        reg_sel_count: usize,
    ) -> Option<UiAction> {
        let t = self.theme;
        ui.set_min_width(210.0);
        ui.set_max_width(250.0);
        let (target, multi) = self
            .context_menu_snapshot
            .clone()
            .unwrap_or_else(|| (hit.clone(), if is_sel { sel_count.max(1) } else { 1 }));
        let scope_dir = if target.is_dir {
            target.path.clone()
        } else {
            target.parent.clone()
        };
        let clean_nm = clean_entry_name(&target, &self.home_prefix).into_owned();
        let mut out = None;
        let mut item = |ui: &mut egui::Ui, lbl: &str, sc: &str, act: UiAction| {
            if menu_row(ui, lbl, false, sc, t) {
                out = Some(act);
                ui.close();
            }
        };

        if target.is_dir {
            item(
                ui,
                "Search Inside Folder",
                "Tab",
                UiAction::EnterFolder(target.path.clone()),
            );
        }
        item(
            ui,
            if multi > 1 { "Open Primary" } else { "Open" },
            "Enter",
            UiAction::Open {
                path: target.path.clone(),
                name: clean_nm.clone(),
            },
        );
        item(
            ui,
            "Reveal in Folder",
            "Ctrl+Enter",
            UiAction::Reveal(target.path.clone()),
        );
        item(
            ui,
            "Open Terminal Here",
            "",
            UiAction::OpenTerminal(scope_dir.clone()),
        );
        if reg_sel_count >= 2 {
            item(
                ui,
                "Compare Selected (Byte-Exact)",
                "",
                UiAction::CompareSelectedFiles,
            );
        }
        ui.separator();

        let copy_file_lbl = if multi > 1 {
            format!("Copy {multi} Items (for Paste)")
        } else if target.is_dir {
            "Copy Folder (for Paste)".into()
        } else {
            "Copy File (for Paste)".into()
        };
        item(
            ui,
            &copy_file_lbl,
            "Ctrl+Shift+C",
            UiAction::CopySelectedFiles,
        );
        if !target.is_dir && crate::preview::is_image_path(&target.path) {
            item(
                ui,
                "Copy Image (PNG)",
                "",
                UiAction::CopyImage {
                    path: target.path.clone(),
                    name: clean_nm.clone(),
                },
            );
        }
        if multi > 1 {
            item(
                ui,
                &format!("Copy {multi} Paths"),
                "Ctrl+C",
                UiAction::CopySelectedPaths,
            );
        } else {
            item(
                ui,
                "Copy Path",
                "Ctrl+C",
                UiAction::CopyText {
                    text: target.path.clone(),
                    toast: "Copied path".into(),
                },
            );
        }
        item(
            ui,
            "Copy Folder Path",
            "",
            UiAction::CopyText {
                text: scope_dir.clone(),
                toast: "Copied folder path".into(),
            },
        );
        item(
            ui,
            "Copy Filename",
            "",
            UiAction::CopyText {
                text: clean_nm,
                toast: "Copied filename".into(),
            },
        );
        ui.separator();

        let scope_lbl = if target.is_dir {
            "Scope Current Query Here"
        } else {
            "Search in Parent Folder"
        };
        item(ui, scope_lbl, "", UiAction::SetScope(Some(scope_dir)));
        if multi > 1 {
            item(
                ui,
                &format!("Move {multi} Items to Trash…"),
                "Delete",
                UiAction::AskTrashSelected,
            );
        } else if !crate::desktop::is_protected_trash_lexical(&target.path) {
            item(
                ui,
                "Move to Trash…",
                "Delete",
                UiAction::AskTrash(vec![target.path]),
            );
        }
        out
    }

    fn render_empty_results_state(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let t = self.theme;
        let avail = ui.available_size();
        ui.allocate_ui_with_layout(avail, Layout::top_down(Align::Center), |ui| {
            ui.add_space((avail.y * 0.30).max(20.0));
            let muted_lg = |ui: &mut egui::Ui, msg: &str| {
                ui.label(RichText::new(msg).font(font_lg()).color(t.text_muted));
            };
            if self.query_error.is_some() {
                muted_lg(ui, "Update the search expression above to view matches.");
            } else if !self.initial_response_received || self.search_in_flight_since.is_some() {
                muted_lg(ui, "Searching index…");
            } else if self.indexed_total == 0 {
                ui.label(
                    RichText::new("No index built yet.")
                        .font(font_lg())
                        .strong()
                        .color(t.text),
                );
                ui.add_space(6.0);
                let sub = "Build the index once to search millions of files instantly.";
                ui.label(RichText::new(sub).font(font_sm()).color(t.text_muted));
                ui.add_space(10.0);
                if action_button(ui, "Build Index Now", !self.is_indexing(), t).clicked() {
                    self.execute_action(ctx, UiAction::TriggerReindex);
                }
            } else {
                muted_lg(ui, "No matching files or folders.");
                if self.lens == Lens::Recent && !self.query.trim().is_empty() {
                    ui.add_space(8.0);
                    if action_button(ui, "Search all files instead", true, t).clicked() {
                        self.execute_action(ctx, UiAction::SetLens(Lens::Files));
                    }
                } else if self.has_active_filters() {
                    ui.add_space(8.0);
                    let sub = "Active filters or folder scope may be hiding matches.";
                    ui.label(RichText::new(sub).font(font_sm()).color(t.text_subtle));
                    ui.add_space(8.0);
                    if action_button(ui, "Reset Active Filters", true, t).clicked() {
                        self.reset_filters();
                    }
                }
            }
        });
    }

    pub fn render_results_table(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        self.ensure_dup_runs();
        let t = self.theme;
        if self.hits.is_empty() {
            self.render_empty_results_state(ui, ctx);
            return;
        }

        let dim_stale = self
            .search_in_flight_since
            .is_some_and(|ts| ts.elapsed() > Duration::from_millis(110));

        let avail_w = ui.available_width();
        let compact_dates = avail_w < 680.0;
        // Too narrow for four useful columns: Preview already shows the full timestamp.
        let show_modified = avail_w >= 520.0;
        let mod_col_w = match (show_modified, compact_dates) {
            (false, _) => 0.0,
            (true, true) => 92.0,
            (true, false) => 126.0,
        };
        let size_col_w = 80.0;
        let spare_w = avail_w - mod_col_w - size_col_w - 130.0;
        let max_name_w = if compact_dates {
            spare_w.min(avail_w * 0.46)
        } else {
            spare_w
        }
        .max(140.0);
        let name_w = self.prefs.name_col_w.clamp(130.0, max_name_w);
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
        let mut dragged_row: Option<usize> = None;
        let mut context_row: Option<usize> = None;
        let mut max_visible_row: usize = 0;
        let mut next_hovered: Option<usize> = None;
        let mut observed_name_col_w: Option<f32> = None;

        // Only a drag or double-click on the divider changes the saved width. A narrow window just
        // clamps what is shown, and the saved width returns when there is room again.
        const TABLE_SALT: &str = "results_table";
        let divider_id = ui
            .scope_id()
            .with(egui::IdSalt::new(TABLE_SALT))
            .with("resize_column")
            .with(0_usize);
        let user_resized = std::mem::take(&mut self.adopt_name_col_w)
            || ctx.is_being_dragged(divider_id)
            || ctx.drag_stopped_id() == Some(divider_id);
        self.adopt_name_col_w = ctx
            .read_response(divider_id)
            .is_some_and(|r| r.double_clicked());

        let mut tb = TableBuilder::new(ui)
            .id_salt(TABLE_SALT)
            .striped(false)
            .resizable(false)
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(
                Column::initial(name_w)
                    .at_least(125.0)
                    .at_most(max_name_w)
                    .resizable(true)
                    .clip(true),
            )
            .column(Column::remainder().at_least(90.0).clip(true))
            .column(Column::exact(size_col_w))
            .sense(Sense::click_and_drag());
        if show_modified {
            tb = tb.column(Column::exact(mod_col_w));
        }
        if !user_resized && (self.name_col_shown_w - name_w).abs() > 1.0 {
            tb.reset();
        }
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
            .take(if show_modified { 4 } else { 3 })
            .enumerate()
            {
                header.col(|ui| {
                    if ci == 0 {
                        observed_name_col_w = Some(ui.max_rect().width());
                    }
                    if sort_header(ui, title, active_sort, asc, desc, right, t) {
                        next_sort = Some(cycle_sort(active_sort, asc, desc));
                    }
                });
            }
        })
        .body(|body| {
            let sel_count = self.selection.selected.len();
            // The row menu acts on the selection even while Preview shows something else.
            let reg_sel_count = self.selection.selected_file_count;
            body.rows(25.0, self.hits.len(), |mut row| {
                let idx = row.index();
                max_visible_row = max_visible_row.max(idx);
                let hit = &self.hits[idx];
                let disp = &self.rows_display[idx];
                let is_sel = self.selection.selected.contains(&idx);
                let is_hovered = self.hovered_row == Some(idx);
                row.set_selected(is_sel);
                row.set_hovered(is_hovered && !is_sel);

                row.col(|ui| {
                    let rr = ui.max_rect();
                    if is_sel {
                        ui.painter().rect_filled(
                            Rect::from_min_max(
                                Pos2::new(rr.left() - 4.0, rr.top() + 2.0),
                                Pos2::new(rr.left() - 1.5, rr.bottom() - 2.0),
                            ),
                            CornerRadius::same(1),
                            t.accent,
                        );
                    }
                    if (is_hovered || is_sel) && !dim_stale {
                        draw_drag_grip(
                            ui.painter(),
                            Pos2::new(rr.left() + 4.5, rr.center().y),
                            t.text_subtle,
                        );
                        ui.add_space(10.0);
                    } else {
                        ui.add_space(10.0);
                    }
                    draw_entry_icon(ui, hit.is_dir, hit.is_symlink, t);
                    let run_len = disp.dup_run_len as usize;
                    let show_dup_badge = self.lens == Lens::Duplicates && run_len >= 2;
                    let badge_text = if show_dup_badge {
                        if disp.dup_sizes_differ {
                            Some(format!("×{run_len} · diff size"))
                        } else {
                            Some(format!("×{run_len}"))
                        }
                    } else {
                        None
                    };
                    let badge_reserve = badge_text.as_ref().map_or(0.0, |btxt| {
                        let text_w = ui
                            .painter()
                            .layout_no_wrap(btxt.clone(), font_sm(), t.text_muted)
                            .size()
                            .x;
                        text_w + 10.0 + ui.spacing().item_spacing.x
                    });
                    let max_name_w = (ui.available_width() - badge_reserve).max(40.0);
                    let full_name = clean_entry_name(hit, &self.home_prefix);
                    let budget = fit_char_budget(
                        ui,
                        &full_name,
                        &font_md(),
                        max_name_w,
                        elide_filename_middle,
                    );
                    let mut job = build_highlighted_name(hit, &self.home_prefix, budget, t);
                    if dim_stale {
                        for sec in &mut job.sections {
                            sec.format.color = sec.format.color.gamma_multiply(0.65);
                        }
                    }
                    let add_name = |ui: &mut egui::Ui| {
                        let label = egui::Label::new(job).selectable(false).truncate();
                        if budget == usize::MAX {
                            ui.add(label);
                        } else {
                            ui.add(label.show_tooltip_when_elided(false))
                                .on_hover_text(&*full_name);
                        }
                    };
                    if let Some(ref btxt) = badge_text {
                        ui.scope_builder(
                            egui::UiBuilder::new().max_rect(egui::Rect::from_min_size(
                                ui.cursor().min,
                                Vec2::new(max_name_w, ui.available_height()),
                            )),
                            add_name,
                        );
                        let (fill, fg, stroke_col) = if disp.dup_sizes_differ {
                            (t.surface_alt, t.text_muted, t.border)
                        } else {
                            (t.accent_bg, t.accent, t.accent.gamma_multiply(0.45))
                        };
                        let badge_resp = Frame::new()
                            .fill(fill)
                            .stroke(Stroke::new(1.0, stroke_col))
                            .corner_radius(CornerRadius::same(3))
                            .inner_margin(Margin::symmetric(4, 1))
                            .show(ui, |ui| {
                                ui.label(RichText::new(btxt).font(font_sm()).color(fg));
                            })
                            .response;
                        if disp.dup_sizes_differ {
                            badge_resp.on_hover_text(
                                "Same filename across multiple folders, but file sizes differ",
                            );
                        }
                    } else {
                        add_name(ui);
                    }
                });

                row.col(|ui| {
                    let col = if dim_stale {
                        t.text_muted.gamma_multiply(0.65)
                    } else {
                        t.text_muted
                    };
                    // Shorten from the start: the last folders tell similar paths apart.
                    let full = disp.short_parent.as_str();
                    let budget = fit_char_budget(
                        ui,
                        full,
                        &font_md(),
                        ui.available_width(),
                        elide_path_start,
                    );
                    let resp = ui.add(
                        egui::Label::new(
                            RichText::new(elide_path_start(full, budget))
                                .font(font_md())
                                .color(col),
                        )
                        .selectable(false)
                        .show_tooltip_when_elided(false)
                        .truncate(),
                    );
                    if budget != usize::MAX || full.starts_with('…') {
                        resp.on_hover_text(self.shorten_path(&hit.parent));
                    }
                });

                let date_s = if compact_dates {
                    mtime_date_slice(&disp.mtime_str)
                } else {
                    &disp.mtime_str
                };
                for (val, font, col) in [
                    (disp.size_str.as_str(), font_md(), t.text_muted),
                    (
                        date_s,
                        font_sm(),
                        if is_sel { t.text_muted } else { t.text_subtle },
                    ),
                ]
                .into_iter()
                .take(if show_modified { 2 } else { 1 })
                {
                    row.col(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.add(
                                egui::Label::new(RichText::new(val).font(font).color(col))
                                    .selectable(false),
                            );
                        });
                    });
                }

                let r = row.response();
                if r.hovered() {
                    next_hovered = Some(idx);
                }
                if !self.os_drag_started_for_gesture && drag_started_past_threshold(ctx, &r, 6.0) {
                    dragged_row = Some(idx);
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
                    if let Some(act) =
                        self.render_row_context_menu(ui, hit, is_sel, sel_count, reg_sel_count)
                    {
                        pending_action = Some(act);
                    }
                });
            });
        });

        if let Some(w) = observed_name_col_w {
            self.name_col_shown_w = w;
            if user_resized {
                self.prefs.name_col_w = w.clamp(130.0, 800.0);
            }
        }

        ui.painter().line_segment(
            [
                Pos2::new(table_top.x, header_line_y),
                Pos2::new(table_top.x + avail_w, header_line_y),
            ],
            Stroke::new(1.0, t.border),
        );

        self.hovered_row = next_hovered;

        if self.has_more && max_visible_row + 180 >= self.hits.len() {
            self.request_next_page();
        }

        if let Some(cidx) = context_row {
            self.selection.ensure_context_selected(cidx, &self.hits);
            self.on_list_selection_changed();
        }
        if let Some((idx, ctrl, shift)) = clicked_row {
            self.selection
                .handle_row_click(idx, ctrl, shift, &self.hits);
            self.on_list_selection_changed();
            self.focus_search_box = true;
        }
        if let Some(didx) = dragged_row
            && didx < self.hits.len()
        {
            if !self.selection.selected.contains(&didx) {
                self.selection
                    .handle_row_click(didx, false, false, &self.hits);
                self.on_list_selection_changed();
            }
            let paths = self.selection.selected_paths_vec(&self.hits);
            let badge = clean_entry_name(&self.hits[didx], &self.home_prefix).into_owned();
            let is_dir = self.hits[didx].is_dir;
            self.start_os_file_drag(ctx, paths, badge, is_dir);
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
    fn raw_input_hook(&mut self, _ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        if self.release_primary_next_frame {
            self.release_primary_next_frame = false;
            self.os_drag_started_for_gesture = false;
            raw_input.events.push(egui::Event::PointerButton {
                pos: Pos2::ZERO,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            });
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let is_focused = ctx.input(|i| i.focused);
        let regained_focus = is_focused && !self.window_focused;
        self.window_focused = is_focused;

        if self.cli_theme_override.is_none() && self.prefs.theme_mode == ThemeMode::System {
            let want_dark = ThemeMode::System.resolve_dark(&ctx);
            if want_dark != self.theme.dark {
                self.theme = Theme::for_dark(want_dark);
                self.theme.apply(&ctx);
            }
        }

        self.drain_events(&ctx);
        handle_shortcuts(self, &ctx);

        if self.window_focused && self.pending_live_refresh {
            let any_popup_open = egui::Popup::is_any_open(&ctx);
            if !self.maybe_dispatch_background_refresh(any_popup_open, regained_focus) {
                let now = Instant::now();
                let mut wait =
                    Duration::from_millis(1_500).saturating_sub(self.last_user_activity.elapsed());
                for opt_until in [self.bg_refresh_not_before, self.bg_delta_not_before] {
                    if let Some(not_before) = opt_until
                        && not_before > now
                    {
                        wait = wait.max(not_before.duration_since(now));
                    }
                }
                if !wait.is_zero() {
                    ctx.request_repaint_after(wait);
                }
            }
        }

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
            if self.is_settled() {
                ctx.clear_animations();
                self.frames_after_results += 1;
                if self.frames_after_results == 6 {
                    self.screenshot_requested = true;
                    let (out_c, ctx_c) = (out_path.clone(), ctx.clone());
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

        let (viewport_w, viewport_h) = (screen_rect.width(), screen_rect.height());
        let t = self.theme;

        self.render_top_bar(ui, &ctx);
        self.render_status_footer(ui, viewport_w);
        self.render_content_drawer(ui, &ctx);

        if self.show_preview && (self.lens != Lens::Storage || self.inspected_override.is_some()) {
            let border = Stroke::new(1.0, t.border);
            if self.preview_docks_right(screen_rect.size()) {
                // Below 900 px the results keep about two thirds of the window.
                let max_share = if viewport_w < 900.0 { 0.32 } else { 0.42 };
                let max_preview_w = (viewport_w * max_share).clamp(245.0, 560.0);
                let min_preview_w = (viewport_w * 0.30).clamp(210.0, 245.0);
                let wanted_w = self.prefs.preview_w.clamp(min_preview_w, max_preview_w);
                // Only a drag on the edge changes the saved width; otherwise drop the width egui
                // remembered from a narrower window.
                const PANE_SALT: &str = "preview_pane_right";
                let pane_id = ui.scope_id().with(PANE_SALT);
                let edge_id = pane_id.with("__resize");
                let prev_state = egui::PanelState::load(&ctx, pane_id);
                let pointer_drag_near_edge = (ctx.dragged_id().is_some()
                    || ctx.drag_stopped_id().is_some())
                    && prev_state
                        .zip(ctx.input(|i| i.pointer.press_origin()))
                        .is_some_and(|(st, orig)| {
                            (orig.x - (screen_rect.right() - st.size().x)).abs() <= 14.0
                        });
                let user_resized = ctx.is_being_dragged(edge_id)
                    || ctx.drag_stopped_id() == Some(edge_id)
                    || pointer_drag_near_edge;
                if !user_resized && prev_state.is_some_and(|s| (s.size().x - wanted_w).abs() > 1.5)
                {
                    ctx.data_mut(|d| d.remove::<egui::PanelState>(pane_id));
                }
                let resp = egui::Panel::right(PANE_SALT)
                    .show_separator_line(false)
                    .resizable(true)
                    .default_size(wanted_w)
                    .min_size(min_preview_w)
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
                            border,
                        );
                        render_inspector_contents(self, ui, &ctx);
                    });
                if user_resized {
                    self.prefs.preview_w = resp.response.rect.width().clamp(240.0, 900.0);
                }
            } else {
                let max_h = (viewport_h * 0.38).clamp(156.0, 240.0);
                egui::Panel::bottom("preview_pane_bottom")
                    .show_separator_line(false)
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
                            border,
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
        render_folder_picker(self, &ctx);

        if !self.show_palette
            && !self.show_folder_picker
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
