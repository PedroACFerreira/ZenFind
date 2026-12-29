//! Command Palette (`Ctrl+K`), Search Reference (`F1`), Folder Picker (`Ctrl+O`), and Trash bar.

use eframe::egui::{
    self, Align, Color32, CornerRadius, CursorIcon, Frame, Layout, Margin, Rect, RichText, Sense,
    Stroke, TextEdit, Vec2,
};

use zenfind_core::format_count;

use crate::app::{
    DuplicateKind, FOLDER_PICKER_INPUT_ID, Lens, PaletteEntry, UiAction, ZenFindApp, clamp_cursor,
};
use crate::theme::{Theme, font_lg, font_md, font_sm, font_xl, mono_sm};
use crate::widgets::{
    action_button, allocate_interactive_row, clean_entry_name, draw_entry_icon,
    elide_filename_middle, elide_path_start, filter_pill, icon_close_button, paint_row_text,
};

pub const PALETTE_INPUT_ID: &str = "zenfind_palette_input";

pub fn build_palette_entries(app: &ZenFindApp) -> Vec<PaletteEntry> {
    let mut list = Vec::with_capacity(40);
    let mut push = |title: String, shortcut: &'static str, action: UiAction| {
        list.push(PaletteEntry {
            title,
            shortcut,
            action,
        });
    };

    if let Some(hit) = app.inspected_hit() {
        let scope_dir = if hit.is_dir {
            hit.path.clone()
        } else {
            hit.parent.clone()
        };
        let shown = clean_entry_name(hit, &app.home_prefix).into_owned();
        let target_count = app.action_target_count();
        push(
            if target_count > 1 {
                format!("Open primary \"{shown}\"")
            } else {
                format!("Open \"{shown}\"")
            },
            "Enter",
            UiAction::Open {
                path: hit.path.clone(),
                name: shown.clone(),
            },
        );
        push(
            "Reveal selected in Folder".into(),
            "Ctrl+Enter",
            UiAction::Reveal(hit.path.clone()),
        );
        push(
            "Open Terminal at selected folder".into(),
            "",
            UiAction::OpenTerminal(scope_dir.clone()),
        );
        let copy_file_title = if target_count > 1 {
            format!("Copy {target_count} items for Slack / Paste")
        } else if hit.is_dir {
            format!("Copy \"{shown}\" folder for Slack / Paste")
        } else {
            format!("Copy \"{shown}\" file for Slack / Paste")
        };
        push(copy_file_title, "Ctrl+Shift+C", UiAction::CopySelectedFiles);
        if !hit.is_dir && crate::preview::is_image_path(&hit.path) {
            push(
                format!("Copy \"{shown}\" image pixels (PNG)"),
                "",
                UiAction::CopyImage {
                    path: hit.path.clone(),
                    name: shown.clone(),
                },
            );
        }
        let copy_title = if target_count > 1 {
            format!("Copy {target_count} selected paths")
        } else {
            format!("Copy \"{shown}\" path")
        };
        push(copy_title, "Ctrl+C", UiAction::CopySelectedPaths);
        push(
            "Scope search to selected folder".into(),
            "",
            UiAction::SetScope(Some(scope_dir)),
        );
        if app.selected_regular_file_count() >= 2 {
            push(
                "Compare Selected (Byte-Exact)".into(),
                "",
                UiAction::CompareSelectedFiles,
            );
        }
        if target_count > 1
            || (target_count == 1
                && app
                    .inspected_hit()
                    .is_some_and(|h| !crate::desktop::is_protected_trash_lexical(&h.path)))
        {
            let trash_title = if target_count > 1 {
                format!("Move {target_count} selected items to Trash…")
            } else {
                format!("Move \"{shown}\" to Trash…")
            };
            push(trash_title, "Delete", UiAction::AskTrashSelected);
        }
    }

    if !app.scope_back.is_empty() {
        push(
            "Back to previous folder scope".into(),
            "Alt+Left",
            UiAction::ScopeBack,
        );
    }
    if !app.scope_fwd.is_empty() {
        push(
            "Forward folder scope".into(),
            "Alt+Right",
            UiAction::ScopeForward,
        );
    }
    // In Storage, Backspace steps up one folder instead of clearing the scope.
    let step_up = (app.lens == Lens::Storage)
        .then(|| app.storage_step_up_action())
        .flatten();
    if let Some(act) = step_up {
        push("Step up to parent folder".into(), "Backspace", act);
    }
    if app.scope_dir.is_some() {
        let shortcut = if app.lens == Lens::Storage {
            ""
        } else {
            "Backspace"
        };
        push(
            "Clear folder scope".into(),
            shortcut,
            UiAction::SetScope(None),
        );
    }
    if app.lens == Lens::Duplicates && !app.hits.is_empty() {
        push(
            "Select redundant duplicates (keep 1 primary per group)".into(),
            "",
            UiAction::SelectRedundantDuplicates,
        );
    }

    let theme_title = format!("Cycle Theme ({})", app.prefs.theme_mode.label());
    {
        use UiAction::*;
        for (title, shortcut, action) in [
            ("Choose folder to search in…", "Ctrl+O", OpenFolderPicker),
            (
                "Browse for folder in desktop picker…",
                "",
                BrowseFolderDialog,
            ),
            ("Switch to Files view", "Alt+1", SetLens(Lens::Files)),
            (
                "Switch to Storage breakdown view",
                "Alt+2",
                SetLens(Lens::Storage),
            ),
            (
                "Switch to Recent files view",
                "Alt+3",
                SetLens(Lens::Recent),
            ),
            (
                "Switch to Duplicates (same name)",
                "Alt+4",
                SetDuplicates(DuplicateKind::SameName),
            ),
            (
                "Switch to Duplicates (same byte size)",
                "",
                SetDuplicates(DuplicateKind::SameSize),
            ),
            ("Toggle Preview & Inspector pane", "Alt+P", TogglePreview),
            (
                "Toggle Inside-files content search",
                "Ctrl+G",
                ToggleContentBar,
            ),
            ("Toggle Match Case", "Ctrl+I", ToggleCase),
            ("Toggle Match Full Path", "Ctrl+U", TogglePathMode),
            ("Toggle Whole Word", "Ctrl+B", ToggleWholeWord),
            ("Toggle Regular Expression mode", "Ctrl+R", ToggleRegex),
            ("Toggle Match Accents", "Ctrl+M", ToggleDiacritics),
            ("Toggle Skip build & cache folders", "", ToggleSkipIgnored),
            ("Toggle Show hidden files", "", ToggleHidden),
            (theme_title.as_str(), "", CycleTheme),
            (
                "Save / remove Bookmark for current search",
                "Ctrl+D",
                ToggleBookmarkCurrent,
            ),
            ("Export current view to CSV", "Ctrl+E", ExportCsv),
            ("Rebuild index", "F5", TriggerReindex),
            (
                "Watch Limit: Automatic (RAM-aware)",
                "",
                SetWatchLimit("auto"),
            ),
            (
                "Watch Limit: 500,000 folders (~44 MiB)",
                "",
                SetWatchLimit("500k"),
            ),
            (
                "Watch Limit: 1,800,000 folders (~158 MiB)",
                "",
                SetWatchLimit("1.8m"),
            ),
            (
                "Watch Limit: 2,500,000 folders (~220 MiB)",
                "",
                SetWatchLimit("2.5m"),
            ),
            (
                "Watch Limit: Maximum (95% kernel limit)",
                "",
                SetWatchLimit("max"),
            ),
            ("Open Search Reference & Shortcuts", "F1", OpenHelp),
        ] {
            push(title.to_string(), shortcut, action);
        }
    }

    for bm in &app.bookmarks {
        push(
            format!("Bookmark: {}", bm.label),
            "",
            UiAction::ApplyBookmark {
                query: bm.query.clone(),
                scope: bm.scope.clone(),
            },
        );
    }

    let needle = app.palette_query.trim().to_ascii_lowercase();
    if !needle.is_empty() {
        let terms: Vec<&str> = needle.split_whitespace().collect();
        list.retain(|e| {
            let low = e.title.to_ascii_lowercase();
            terms.iter().all(|w| low.contains(w))
        });
    }
    list
}

fn render_modal_scrim(
    ctx: &egui::Context,
    id_salt: &'static str,
    screen: Rect,
    dim: bool,
    t: Theme,
) -> bool {
    let mut clicked = false;
    egui::Area::new(egui::Id::unique(id_salt))
        .order(egui::Order::Middle)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            let r = ui.allocate_rect(screen, Sense::click());
            if dim {
                ui.painter().rect_filled(
                    screen,
                    CornerRadius::ZERO,
                    Color32::from_black_alpha(if t.dark { 135 } else { 75 }),
                );
            }
            clicked = r.clicked();
        });
    clicked
}

fn modal_card_window(
    title: &'static str,
    size: Vec2,
    corner: u8,
    margin: i8,
    t: Theme,
) -> egui::Window<'static> {
    egui::Window::new(title)
        .title_bar(false)
        .collapsible(false)
        .resizable(false)
        .fade_in(false)
        .order(egui::Order::Foreground)
        .fixed_size(size)
        .frame(
            Frame::new()
                .fill(t.surface)
                .stroke(Stroke::new(1.0, t.border_strong))
                .corner_radius(CornerRadius::same(corner))
                .inner_margin(Margin::same(margin)),
        )
}

pub fn render_command_palette(app: &mut ZenFindApp, ctx: &egui::Context) {
    if !app.show_palette {
        return;
    }
    let t = app.theme;
    let screen = ctx.content_rect();
    let mut close_palette = render_modal_scrim(ctx, "palette_scrim", screen, true, t);
    let mut chosen: Option<UiAction> = None;

    let mut entries = std::mem::take(&mut app.frame_palette_entries);
    if entries.is_empty() && app.palette_query.is_empty() {
        entries = build_palette_entries(app);
    }
    clamp_cursor(&mut app.palette_cursor, entries.len());

    let modal_w = (screen.width() - 40.0).min(540.0);
    let modal_h = (screen.height() - 60.0).min(380.0);
    modal_card_window("Command Palette", Vec2::new(modal_w, modal_h), 9, 14, t)
        .anchor(
            egui::Align2::CENTER_TOP,
            Vec2::new(0.0, 56.0_f32.min(screen.height() * 0.1)),
        )
        .show(ctx, |ui| {
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), 28.0),
                Layout::right_to_left(Align::Center),
                |ui| {
                    if icon_close_button(ui, "Close (Esc)", t).clicked() {
                        close_palette = true;
                    }
                    let resp = ui.add_sized(
                        [ui.available_width().max(120.0), 28.0],
                        TextEdit::singleline(&mut app.palette_query)
                            .id(egui::Id::unique(PALETTE_INPUT_ID))
                            .hint_text(
                                RichText::new("Type a command, view, or bookmark…")
                                    .color(t.text_subtle),
                            )
                            .font(font_md())
                            .margin(Margin::symmetric(8, 5)),
                    );
                    if app.focus_palette_input {
                        resp.request_focus();
                        app.focus_palette_input = false;
                    }
                    if resp.changed() {
                        app.palette_cursor = 0;
                        entries = build_palette_entries(app);
                    }
                },
            );
            ui.add_space(8.0);
            ui.separator();
            ui.add_space(4.0);

            if entries.is_empty() {
                ui.label(
                    RichText::new("No matching commands.")
                        .font(font_sm())
                        .color(t.text_subtle),
                );
                return;
            }

            egui::ScrollArea::vertical()
                .max_height(modal_h - 68.0)
                .show(ui, |ui| {
                    for (idx, entry) in entries.iter().enumerate() {
                        let is_sel = idx == app.palette_cursor;
                        let (rect, resp) = allocate_interactive_row(
                            ui,
                            ui.available_width(),
                            27.0,
                            5,
                            is_sel,
                            app.palette_scroll_to_cursor,
                            Sense::click(),
                            t,
                        );
                        if !entry.shortcut.is_empty() {
                            paint_row_text(
                                ui,
                                rect.right() - 8.0,
                                rect.center().y,
                                true,
                                entry.shortcut.to_string(),
                                mono_sm(),
                                t.text_subtle,
                            );
                        }
                        let col = if is_sel { t.accent } else { t.text };
                        paint_row_text(
                            ui,
                            rect.left() + 8.0,
                            rect.center().y,
                            false,
                            entry.title.clone(),
                            font_md(),
                            col,
                        );
                        if resp.clicked() {
                            chosen = Some(entry.action.clone());
                        }
                    }
                    app.palette_scroll_to_cursor = false;
                });
        });

    if let Some(act) = chosen {
        app.close_palette_and_refocus();
        app.execute_action(ctx, act);
    } else if close_palette {
        app.close_palette_and_refocus();
    }
}

const HELP_EXAMPLES: &[(&str, &str)] = &[
    ("*.rs | *.toml", "Wildcards and OR matching"),
    ("indir:docs *.md", "Search inside any matching folder name"),
    ("dir:engine", "Find folders by name"),
    ("doc: !draft", "Category filter with exclusion"),
    ("size:>100mb", "Size filter (tiny / small / large / huge)"),
    ("dm:today", "Modified date (today, past7d, 2026-12)"),
    ("child:Cargo.toml", "Folders containing a direct child"),
    ("dupe: *.pdf", "Same-name or sizedupe: candidates"),
    ("*.rs content:\"fn main\"", "Search inside matched files"),
];

const HELP_SHORTCUTS: &[(&str, &str)] = &[
    ("Ctrl+L / Ctrl+F", "Focus search box"),
    ("Ctrl+O", "Choose folder to search in"),
    ("Alt+Left / Alt+Right", "Previous / next folder scope"),
    ("Alt+Up / Alt+Down", "Previous / next search"),
    ("Tab (on folder)", "Step inside selected folder"),
    (
        "Drag row / title",
        "Drop file(s) into Slack, browser, or folder",
    ),
    (
        "Ctrl+Shift+C / Ctrl+C",
        "Copy file(s) for Paste / Copy path(s)",
    ),
    ("Ctrl+K", "Open Command Palette"),
    ("Enter / Ctrl+Enter", "Open / Reveal in Folder"),
    ("Enter / Backspace", "In Storage: drill in / go up"),
    ("Alt+P / Ctrl+G", "Preview pane / Inside-files search"),
    ("Alt+1 / 2 / 3 / 4", "Files / Storage / Recent / Duplicates"),
    (
        "Up / Down / PgUp / PgDn",
        "Navigate results (+ Shift multi)",
    ),
    (
        "Ctrl+I / U / B / R / M",
        "Case / Path / Word / Regex / Accents",
    ),
    ("Ctrl+D / Ctrl+E", "Bookmark search / Export CSV"),
    ("Delete / Ctrl+Del", "Move to Trash"),
    ("F5 / Ctrl+Q", "Rebuild index / Quit"),
];

fn render_help_heading(ui: &mut egui::Ui, show: bool, text: &str, t: Theme) {
    if show {
        ui.label(RichText::new(text).font(font_lg()).strong().color(t.text));
        ui.add_space(5.0);
    }
}

/// One Search Reference line: a fixed-width key column, then a description that wraps.
fn help_row(
    ui: &mut egui::Ui,
    min_h: f32,
    desc: &str,
    t: Theme,
    add_key: impl FnOnce(&mut egui::Ui),
) {
    const KEY_W: f32 = 172.0;
    const GAP: f32 = 8.0;
    let desc_w = (ui.available_width() - KEY_W - GAP).max(80.0);
    let desc_galley = ui
        .painter()
        .layout(desc.to_owned(), font_sm(), t.text_muted, desc_w);
    let row_h = desc_galley.size().y.max(min_h);
    ui.allocate_ui_with_layout(
        Vec2::new(ui.available_width(), row_h),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.spacing_mut().item_spacing.x = GAP;
            ui.allocate_ui_with_layout(
                Vec2::new(KEY_W, row_h),
                Layout::left_to_right(Align::Center),
                |ui| {
                    ui.set_min_width(KEY_W);
                    add_key(ui);
                },
            );
            ui.add(egui::Label::new(desc_galley));
        },
    );
    ui.add_space(3.0);
}

fn render_help_examples(
    ui: &mut egui::Ui,
    show_heading: bool,
    pick_example: &mut Option<String>,
    t: Theme,
) {
    render_help_heading(ui, show_heading, "Query Examples", t);
    for &(ex, desc) in HELP_EXAMPLES {
        help_row(ui, 25.0, desc, t, |ui| {
            if filter_pill(ui, ex, false, false, t)
                .on_hover_text("Click to run this search")
                .clicked()
            {
                *pick_example = Some(ex.to_string());
            }
        });
    }
}

fn render_help_shortcuts(ui: &mut egui::Ui, show_heading: bool, t: Theme) {
    render_help_heading(ui, show_heading, "Keyboard Shortcuts", t);
    for &(keys, label) in HELP_SHORTCUTS {
        help_row(ui, 18.0, label, t, |ui| {
            ui.label(RichText::new(keys).font(mono_sm()).color(t.accent));
        });
    }
}

pub fn render_help_modal(app: &mut ZenFindApp, ctx: &egui::Context) {
    if !app.show_help_modal {
        return;
    }
    let t = app.theme;
    let screen = ctx.content_rect();
    let mut pick_example: Option<String> = None;
    let mut close_modal = render_modal_scrim(ctx, "help_scrim", screen, true, t);

    // Leaves room for the card's own margins, so nothing clips at the 780 px minimum width.
    let modal_w = (screen.width() - 72.0).min(790.0);
    // An upper bound: the card shrinks to its content, so tall windows show every row at once.
    let modal_h = (screen.height() - 64.0).max(320.0);
    let scroll_down = std::mem::take(&mut app.help_scroll_delta);
    modal_card_window("Search Reference", Vec2::new(modal_w, modal_h), 9, 16, t)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ctx, |ui| {
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), 24.0),
                Layout::right_to_left(Align::Center),
                |ui| {
                    if icon_close_button(ui, "Close (Esc)", t).clicked() {
                        close_modal = true;
                    }
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        ui.label(
                            RichText::new("Search Reference")
                                .font(font_xl())
                                .strong()
                                .color(t.text),
                        );
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("Click any example to run it")
                                .font(font_sm())
                                .color(t.text_muted),
                        );
                    });
                },
            );
            ui.add_space(10.0);

            egui::ScrollArea::vertical().animated(false).show(ui, |ui| {
                if scroll_down != 0.0 {
                    ui.scroll_with_delta(Vec2::new(0.0, -scroll_down));
                }
                if modal_w >= 660.0 {
                    ui.columns(2, |cols| {
                        render_help_examples(&mut cols[0], true, &mut pick_example, t);
                        render_help_shortcuts(&mut cols[1], true, t);
                    });
                } else {
                    render_help_examples(ui, false, &mut pick_example, t);
                    ui.separator();
                    render_help_shortcuts(ui, false, t);
                }
            });
        });

    if let Some(ex) = pick_example {
        app.push_history();
        app.lens = Lens::Files;
        app.auto_opened_recent = false;
        app.modes = zenfind_core::query::QueryModes::default();
        app.category = crate::app::CategoryFilter::All;
        app.query = ex;
        app.close_help_and_refocus();
        app.dispatch_user_search();
    } else if close_modal {
        app.close_help_and_refocus();
    }
}

pub fn render_trash_confirm_bar(app: &mut ZenFindApp, ui: &mut egui::Ui, ctx: &egui::Context) {
    if app.pending_trash.is_none() {
        return;
    }
    let t = app.theme;
    let mut confirm = false;
    let mut cancel = false;

    Frame::new()
        .fill(t.status_warn_bg)
        .stroke(Stroke::new(1.0, t.status_warn))
        .corner_radius(CornerRadius::same(7))
        .inner_margin(Margin::symmetric(12, 7))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(&app.pending_trash_prompt)
                        .font(font_md())
                        .strong()
                        .color(t.text),
                );
                ui.add_space(8.0);
                // Default focus starts on Keep (safety rule).
                let keep_btn = action_button(ui, "Keep (Esc)", true, t);
                if app.focus_trash_keep {
                    keep_btn.request_focus();
                    app.focus_trash_keep = false;
                }
                if keep_btn.clicked() {
                    cancel = true;
                }
                let n = app.pending_trash.as_ref().map_or(0, Vec::len);
                let btn_lbl = if app.trash_in_flight {
                    "Moving…".to_string()
                } else if !app.pending_trash_guards_ready {
                    let noun = if n == 1 { "item" } else { "items" };
                    format!("Checking {} {noun}…", format_count(n as u64))
                } else {
                    "Move to Trash".to_string()
                };
                let can_confirm = !app.trash_in_flight && app.pending_trash_guards_ready;
                let trash_btn = ui.add_enabled(
                    can_confirm,
                    egui::Button::new(
                        RichText::new(btn_lbl)
                            .font(font_sm())
                            .strong()
                            .color(t.status_warn),
                    )
                    .fill(t.surface)
                    .stroke(Stroke::new(1.0, t.status_warn))
                    .corner_radius(CornerRadius::same(5))
                    .min_size(Vec2::new(0.0, 24.0)),
                );
                if trash_btn.hovered() && can_confirm {
                    ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                }
                if trash_btn.clicked() && can_confirm {
                    confirm = true;
                }
            });
        });

    if cancel {
        app.cancel_pending_trash();
        app.pending_trash_prompt.clear();
        app.focus_search_box = true;
    } else if confirm && let Some(targets) = app.pending_trash.take() {
        app.pending_trash_prompt.clear();
        app.perform_trash(&targets, ctx);
    }
}

pub fn render_folder_picker(app: &mut ZenFindApp, ctx: &egui::Context) {
    if !app.show_folder_picker {
        return;
    }
    let t = app.theme;
    let screen = ctx.content_rect();
    let close_picker = render_modal_scrim(ctx, "folder_picker_scrim", screen, false, t);
    let mut chosen_action: Option<UiAction> = None;

    let mut choices = std::mem::take(&mut app.frame_folder_choices);
    if choices.is_empty() && app.folder_query.is_empty() {
        choices = app.build_folder_choices();
    }
    clamp_cursor(&mut app.folder_cursor, choices.len());

    let pop_w = (screen.width() - 28.0).clamp(280.0, 410.0);
    let max_x = (screen.right() - pop_w - 14.0).max(screen.left() + 8.0);
    let anchor_pos = egui::Pos2::new(
        app.folder_picker_anchor.x.clamp(screen.left() + 8.0, max_x),
        app.folder_picker_anchor
            .y
            .clamp(screen.top() + 36.0, (screen.bottom() - 180.0).max(40.0)),
    );
    let max_list_h = (screen.bottom() - anchor_pos.y - 68.0).clamp(130.0, 276.0);

    modal_card_window(
        "Folder Scope Picker",
        Vec2::new(pop_w, max_list_h + 52.0),
        8,
        10,
        t,
    )
    .fixed_pos(anchor_pos)
    .show(ctx, |ui| {
        ui.allocate_ui_with_layout(
            Vec2::new(ui.available_width(), 26.0),
            Layout::right_to_left(Align::Center),
            |ui| {
                if action_button(ui, "Browse…", true, t)
                    .on_hover_text("Choose a folder with the desktop file dialog")
                    .clicked()
                {
                    chosen_action = Some(UiAction::BrowseFolderDialog);
                }
                let resp = ui.add_sized(
                    [ui.available_width().max(110.0), 26.0],
                    TextEdit::singleline(&mut app.folder_query)
                        .id(egui::Id::unique(FOLDER_PICKER_INPUT_ID))
                        .hint_text(
                            RichText::new("Find folder (e.g. Desktop, ZenFind)…")
                                .color(t.text_subtle),
                        )
                        .font(font_md())
                        .margin(Margin::symmetric(8, 4)),
                );
                if app.focus_folder_input {
                    resp.request_focus();
                    app.focus_folder_input = false;
                }
                if resp.changed() {
                    app.folder_cursor = 0;
                    app.dispatch_folder_suggest();
                    choices = app.build_folder_choices();
                }
            },
        );
        ui.add_space(6.0);
        ui.separator();
        ui.add_space(4.0);

        if choices.is_empty() {
            let msg = if app.folder_displayed_seq != app.folder_seq {
                "Searching folders…"
            } else {
                "No matching folders in index."
            };
            ui.label(RichText::new(msg).font(font_sm()).color(t.text_subtle));
            return;
        }

        egui::ScrollArea::vertical()
            .max_height(max_list_h)
            .show(ui, |ui| {
                for (idx, item) in choices.iter().enumerate() {
                    let is_sel = idx == app.folder_cursor;
                    let (rect, resp) = allocate_interactive_row(
                        ui,
                        ui.available_width(),
                        26.0,
                        5,
                        is_sel,
                        app.folder_scroll_to_cursor,
                        Sense::click(),
                        t,
                    );
                    if item.checked {
                        ui.painter().circle_filled(
                            egui::Pos2::new(rect.left() + 8.0, rect.center().y),
                            2.8,
                            t.accent,
                        );
                    }
                    let mut icon_ui = ui.new_child(
                        egui::UiBuilder::new()
                            .max_rect(Rect::from_min_size(
                                egui::Pos2::new(rect.left() + 15.0, rect.center().y - 8.0),
                                Vec2::new(18.0, 16.0),
                            ))
                            .layout(Layout::left_to_right(Align::Center)),
                    );
                    draw_entry_icon(&mut icon_ui, true, false, t);

                    let sub_w = paint_row_text(
                        ui,
                        rect.right() - 8.0,
                        rect.center().y,
                        true,
                        elide_path_start(&item.subtitle, 34),
                        font_sm(),
                        t.text_subtle,
                    );
                    let sub_x = rect.right() - sub_w - 8.0;
                    let avail_title_chars =
                        (((sub_x - (rect.left() + 36.0)).max(60.0)) / 7.2).floor() as usize;
                    let title_col = if is_sel || item.checked {
                        t.accent
                    } else {
                        t.text
                    };
                    paint_row_text(
                        ui,
                        rect.left() + 35.0,
                        rect.center().y,
                        false,
                        elide_filename_middle(&item.title, avail_title_chars.max(8)),
                        font_md(),
                        title_col,
                    );

                    if resp.clicked() {
                        chosen_action = Some(UiAction::SetScope(item.scope.clone()));
                    }
                }
                app.folder_scroll_to_cursor = false;
            });
    });

    if let Some(act) = chosen_action {
        app.close_folder_picker_and_refocus();
        app.execute_action(ctx, act);
    } else if close_picker {
        app.close_folder_picker_and_refocus();
    }
}
