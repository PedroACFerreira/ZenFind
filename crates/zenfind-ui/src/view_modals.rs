//! Command Palette (`Ctrl+K`), Search Reference (`F1`), and inline Trash confirmation bar.

use eframe::egui::{
    self, Align, Color32, CornerRadius, CursorIcon, Frame, Layout, Margin, RichText, Sense, Stroke,
    TextEdit, Vec2,
};

use crate::app::{DuplicateKind, Lens, PaletteEntry, UiAction, ZenFindApp};
use crate::theme::{font_lg, font_md, font_sm, font_xl, mono_sm};
use crate::widgets::{action_button, clean_entry_name, filter_pill, icon_close_button};

pub const PALETTE_INPUT_ID: &str = "zenfind_palette_input";

pub fn build_palette_entries(app: &ZenFindApp) -> Vec<PaletteEntry> {
    let mut list = Vec::with_capacity(32);

    if let Some(hit) = app.inspected_hit() {
        let scope_dir = if hit.is_dir {
            hit.path.clone()
        } else {
            hit.parent.clone()
        };
        let shown = clean_entry_name(hit, &app.home_prefix).into_owned();
        list.push(PaletteEntry {
            title: format!("Open \"{shown}\""),
            shortcut: "Enter",
            action: UiAction::Open {
                path: hit.path.clone(),
                name: shown.clone(),
            },
        });
        list.push(PaletteEntry {
            title: "Reveal selected in Folder".into(),
            shortcut: "Ctrl+Enter",
            action: UiAction::Reveal(hit.path.clone()),
        });
        list.push(PaletteEntry {
            title: "Open Terminal at selected folder".into(),
            shortcut: "",
            action: UiAction::OpenTerminal(scope_dir.clone()),
        });
        let targets = app.action_target_paths();
        let copy_title = if targets.len() > 1 {
            format!("Copy {} selected paths", targets.len())
        } else {
            format!("Copy \"{shown}\" path")
        };
        list.push(PaletteEntry {
            title: copy_title,
            shortcut: "Ctrl+C",
            action: UiAction::CopySelectedPaths,
        });
        list.push(PaletteEntry {
            title: "Scope search to selected folder".into(),
            shortcut: "",
            action: UiAction::SetScope(Some(scope_dir)),
        });
        if app.selected_regular_file_count() >= 2 {
            list.push(PaletteEntry {
                title: "Compare selected files (SHA-256)".into(),
                shortcut: "",
                action: UiAction::CompareSelectedFiles,
            });
        }
        if !targets.is_empty() {
            let trash_title = if targets.len() > 1 {
                format!("Move {} selected items to Trash…", targets.len())
            } else {
                format!("Move \"{shown}\" to Trash…")
            };
            list.push(PaletteEntry {
                title: trash_title,
                shortcut: "Delete",
                action: UiAction::AskTrashSelected,
            });
        }
    }

    if app.scope_dir.is_some() {
        list.push(PaletteEntry {
            title: "Clear folder scope".into(),
            shortcut: "",
            action: UiAction::SetScope(None),
        });
    }

    list.extend([
        PaletteEntry {
            title: "Switch to Files view".into(),
            shortcut: "Alt+1",
            action: UiAction::SetLens(Lens::Files),
        },
        PaletteEntry {
            title: "Switch to Storage breakdown view".into(),
            shortcut: "Alt+2",
            action: UiAction::SetLens(Lens::Storage),
        },
        PaletteEntry {
            title: "Switch to Recent files view".into(),
            shortcut: "Alt+3",
            action: UiAction::SetLens(Lens::Recent),
        },
        PaletteEntry {
            title: "Switch to Duplicates (same name)".into(),
            shortcut: "Alt+4",
            action: UiAction::SetDuplicates(DuplicateKind::SameName),
        },
        PaletteEntry {
            title: "Switch to Duplicates (same byte size)".into(),
            shortcut: "",
            action: UiAction::SetDuplicates(DuplicateKind::SameSize),
        },
        PaletteEntry {
            title: "Toggle Preview & Inspector pane".into(),
            shortcut: "Alt+P",
            action: UiAction::TogglePreview,
        },
        PaletteEntry {
            title: "Toggle Inside-files content search".into(),
            shortcut: "Ctrl+G",
            action: UiAction::ToggleContentBar,
        },
        PaletteEntry {
            title: "Toggle Match Case".into(),
            shortcut: "Ctrl+I",
            action: UiAction::ToggleCase,
        },
        PaletteEntry {
            title: "Toggle Match Full Path".into(),
            shortcut: "Ctrl+U",
            action: UiAction::TogglePathMode,
        },
        PaletteEntry {
            title: "Toggle Whole Word".into(),
            shortcut: "Ctrl+B",
            action: UiAction::ToggleWholeWord,
        },
        PaletteEntry {
            title: "Toggle Regular Expression mode".into(),
            shortcut: "Ctrl+R",
            action: UiAction::ToggleRegex,
        },
        PaletteEntry {
            title: "Toggle Match Accents".into(),
            shortcut: "Ctrl+M",
            action: UiAction::ToggleDiacritics,
        },
        PaletteEntry {
            title: "Toggle Skip build & cache folders".into(),
            shortcut: "",
            action: UiAction::ToggleSkipIgnored,
        },
        PaletteEntry {
            title: "Toggle Show hidden files".into(),
            shortcut: "",
            action: UiAction::ToggleHidden,
        },
        PaletteEntry {
            title: format!("Cycle Theme ({})", app.prefs.theme_mode.label()),
            shortcut: "",
            action: UiAction::CycleTheme,
        },
        PaletteEntry {
            title: "Save / remove Bookmark for current search".into(),
            shortcut: "Ctrl+D",
            action: UiAction::ToggleBookmarkCurrent,
        },
        PaletteEntry {
            title: "Export current view to CSV".into(),
            shortcut: "Ctrl+E",
            action: UiAction::ExportCsv,
        },
        PaletteEntry {
            title: "Rebuild drive index".into(),
            shortcut: "F5",
            action: UiAction::TriggerReindex,
        },
        PaletteEntry {
            title: "Open Search Reference & Shortcuts".into(),
            shortcut: "F1",
            action: UiAction::OpenHelp,
        },
    ]);

    for bm in &app.bookmarks {
        list.push(PaletteEntry {
            title: format!("Bookmark: {}", bm.label),
            shortcut: "",
            action: UiAction::ApplyBookmark {
                query: bm.query.clone(),
                scope: bm.scope.clone(),
            },
        });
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

pub fn render_command_palette(app: &mut ZenFindApp, ctx: &egui::Context) {
    if !app.show_palette {
        return;
    }
    let t = app.theme;
    let screen = ctx.content_rect();
    let mut close_palette = false;
    let mut chosen: Option<UiAction> = None;

    egui::Area::new(egui::Id::unique("palette_scrim"))
        .order(egui::Order::Middle)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            let r = ui.allocate_rect(screen, Sense::click());
            ui.painter().rect_filled(
                screen,
                CornerRadius::ZERO,
                Color32::from_black_alpha(if t.dark { 135 } else { 75 }),
            );
            if r.clicked() {
                close_palette = true;
            }
        });

    let entries = build_palette_entries(app);
    if entries.is_empty() {
        app.palette_cursor = 0;
    } else if app.palette_cursor >= entries.len() {
        app.palette_cursor = entries.len() - 1;
    }

    let modal_w = (screen.width() - 40.0).min(540.0);
    let modal_h = (screen.height() - 60.0).min(380.0);
    egui::Window::new("Command Palette")
        .title_bar(false)
        .collapsible(false)
        .resizable(false)
        .fade_in(false)
        .order(egui::Order::Foreground)
        .anchor(
            egui::Align2::CENTER_TOP,
            Vec2::new(0.0, 56.0_f32.min(screen.height() * 0.1)),
        )
        .fixed_size(Vec2::new(modal_w, modal_h))
        .frame(
            Frame::new()
                .fill(t.surface)
                .stroke(Stroke::new(1.0, t.border_strong))
                .corner_radius(CornerRadius::same(9))
                .inner_margin(Margin::same(14)),
        )
        .show(ctx, |ui| {
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), 28.0),
                Layout::right_to_left(Align::Center),
                |ui| {
                    if icon_close_button(ui, "close_palette", "Close (Esc)", t).clicked() {
                        close_palette = true;
                    }
                    let w = ui.available_width().max(120.0);
                    let resp = ui.add_sized(
                        [w, 28.0],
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
                        let row_w = ui.available_width();
                        let (rect, resp) =
                            ui.allocate_exact_size(Vec2::new(row_w, 27.0), Sense::click());
                        if is_sel {
                            ui.painter()
                                .rect_filled(rect, CornerRadius::same(5), t.row_selected);
                            if app.palette_scroll_to_cursor {
                                ui.scroll_to_rect(rect, None);
                            }
                        } else if resp.hovered() {
                            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                            ui.painter()
                                .rect_filled(rect, CornerRadius::same(5), t.row_hover);
                        }
                        if !entry.shortcut.is_empty() {
                            let sg = ui.painter().layout_no_wrap(
                                entry.shortcut.to_string(),
                                mono_sm(),
                                t.text_subtle,
                            );
                            ui.painter().galley(
                                egui::Pos2::new(
                                    rect.right() - sg.size().x - 8.0,
                                    rect.center().y - sg.size().y * 0.5,
                                ),
                                sg,
                                t.text_subtle,
                            );
                        }
                        let tg = ui.painter().layout_no_wrap(
                            entry.title.clone(),
                            font_md(),
                            if is_sel { t.accent } else { t.text },
                        );
                        ui.painter().galley(
                            egui::Pos2::new(rect.left() + 8.0, rect.center().y - tg.size().y * 0.5),
                            tg,
                            if is_sel { t.accent } else { t.text },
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

pub fn render_help_modal(app: &mut ZenFindApp, ctx: &egui::Context) {
    if !app.show_help_modal {
        return;
    }
    let t = app.theme;
    let mut pick_example: Option<String> = None;
    let mut close_modal = false;

    let screen = ctx.content_rect();
    egui::Area::new(egui::Id::unique("help_scrim"))
        .order(egui::Order::Middle)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            let r = ui.allocate_rect(screen, Sense::click());
            ui.painter().rect_filled(
                screen,
                CornerRadius::ZERO,
                Color32::from_black_alpha(if t.dark { 135 } else { 75 }),
            );
            if r.clicked() {
                close_modal = true;
            }
        });

    let modal_w = (screen.width() - 40.0).min(790.0);
    let modal_h = (screen.height() - 48.0).min(435.0);
    egui::Window::new("Search Reference")
        .title_bar(false)
        .collapsible(false)
        .resizable(false)
        .fade_in(false)
        .order(egui::Order::Foreground)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .fixed_size(Vec2::new(modal_w, modal_h))
        .frame(
            Frame::new()
                .fill(t.surface)
                .stroke(Stroke::new(1.0, t.border_strong))
                .corner_radius(CornerRadius::same(9))
                .inner_margin(Margin::same(16)),
        )
        .show(ctx, |ui| {
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), 24.0),
                Layout::right_to_left(Align::Center),
                |ui| {
                    if icon_close_button(ui, "close_help", "Close (Esc)", t).clicked() {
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

            // Quoted multi-word `content:"fn main"`
            const EXAMPLES: &[(&str, &str)] = &[
                ("*.rs | *.toml", "Wildcards and OR matching"),
                ("doc: !draft", "Category filter with exclusion"),
                ("size:>100mb", "Size filter (tiny / small / large / huge)"),
                ("dm:today", "Modified date (today, past7d, 2026-12)"),
                ("child:Cargo.toml", "Folders containing a direct child"),
                ("empty: folder:", "Empty folders across the index"),
                ("dupe: *.pdf", "Same-name or sizedupe: candidates"),
                ("startwith:zen", "Prefix, endwith:, and whole-word (ww:)"),
                ("*.rs <simd | trigram>", "Grouped boolean expressions"),
                ("*.rs content:\"fn main\"", "Search inside matched files"),
            ];

            const SHORTCUTS: &[(&str, &str)] = &[
                ("Ctrl+L / Ctrl+F", "Focus search box"),
                ("Ctrl+K", "Open Command Palette"),
                ("Enter / Ctrl+Enter", "Open / Reveal in Folder"),
                ("Ctrl+C / Ctrl+Shift+C", "Copy selected path(s)"),
                ("Alt+P", "Toggle Preview pane"),
                ("Ctrl+G", "Search inside matched files"),
                ("Alt+1 / 2 / 3 / 4", "Files / Storage / Recent / Duplicates"),
                (
                    "Up / Down / PgUp / PgDn",
                    "Navigate results (+ Shift multi)",
                ),
                ("Home / End (Alt in box)", "Jump to first / last result"),
                ("Alt+Up / Alt+Down", "Previous / next search history"),
                (
                    "Ctrl+I / U / B / R / M",
                    "Case / Path / Word / Regex / Accents",
                ),
                ("Ctrl+D / Ctrl+E", "Bookmark search / Export CSV"),
                ("Delete / Ctrl+Del / F5", "Move to Trash / Reindex"),
            ];

            egui::ScrollArea::vertical().show(ui, |ui| {
                if modal_w >= 660.0 {
                    ui.columns(2, |cols| {
                        cols[0].label(
                            RichText::new("Query Examples")
                                .font(font_lg())
                                .strong()
                                .color(t.text),
                        );
                        cols[0].add_space(5.0);
                        for &(ex, desc) in EXAMPLES {
                            cols[0].horizontal(|ui| {
                                if filter_pill(ui, ex, false, false, t)
                                    .on_hover_text("Click to run this search")
                                    .clicked()
                                {
                                    pick_example = Some(ex.to_string());
                                }
                                ui.add_space(4.0);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(desc).font(font_sm()).color(t.text_muted),
                                    )
                                    .truncate(),
                                );
                            });
                            cols[0].add_space(3.0);
                        }

                        cols[1].label(
                            RichText::new("Keyboard Shortcuts")
                                .font(font_lg())
                                .strong()
                                .color(t.text),
                        );
                        cols[1].add_space(5.0);
                        for &(keys, label) in SHORTCUTS {
                            cols[1].horizontal(|ui| {
                                ui.label(RichText::new(keys).font(mono_sm()).color(t.accent));
                                ui.add_space(6.0);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(label).font(font_sm()).color(t.text_muted),
                                    )
                                    .truncate(),
                                );
                            });
                            cols[1].add_space(4.0);
                        }
                    });
                } else {
                    for &(ex, desc) in EXAMPLES {
                        ui.horizontal(|ui| {
                            if filter_pill(ui, ex, false, false, t).clicked() {
                                pick_example = Some(ex.to_string());
                            }
                            ui.label(RichText::new(desc).font(font_sm()).color(t.text_muted));
                        });
                    }
                    ui.separator();
                    for &(keys, label) in SHORTCUTS {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(keys).font(mono_sm()).color(t.accent));
                            ui.label(RichText::new(label).font(font_sm()).color(t.text_muted));
                        });
                    }
                }
            });
        });

    if let Some(ex) = pick_example {
        app.push_history();
        app.lens = Lens::Files;
        app.auto_opened_recent = false;
        app.category = crate::app::CategoryFilter::All;
        app.query = ex;
        app.close_help_and_refocus();
        app.dispatch_user_search();
    } else if close_modal {
        app.close_help_and_refocus();
    }
}

pub fn render_trash_confirm_bar(app: &mut ZenFindApp, ui: &mut egui::Ui, ctx: &egui::Context) {
    let Some(paths) = app.pending_trash.clone() else {
        return;
    };
    let t = app.theme;
    let mut confirm = false;
    let mut cancel = false;

    // Folder-aware confirmation copy!
    let dir_count = paths
        .iter()
        .filter(|p| {
            app.hits
                .iter()
                .find(|h| &h.path == *p)
                .map(|h| h.is_dir)
                .unwrap_or_else(|| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir()))
        })
        .count();

    Frame::new()
        .fill(t.status_warn_bg)
        .stroke(Stroke::new(1.0, t.status_warn))
        .corner_radius(CornerRadius::same(7))
        .inner_margin(Margin::symmetric(12, 7))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                let describe_item = |raw: &str| -> (String, String) {
                    let p = std::path::Path::new(raw);
                    let name = p
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| raw.to_string());
                    let parent = p
                        .parent()
                        .map(|d| app.shorten_path(&d.to_string_lossy()))
                        .unwrap_or_else(|| "/".into());
                    (name, parent)
                };
                let prompt = if paths.len() == 1 {
                    let (name, parent) = describe_item(&paths[0]);
                    if dir_count == 1 {
                        format!(
                            "Move folder \"{name}\" (in {parent}) and all its contents to desktop Trash?"
                        )
                    } else {
                        format!("Move \"{name}\" (in {parent}) to desktop Trash?")
                    }
                } else {
                    let preview_items: Vec<String> = paths
                        .iter()
                        .take(3)
                        .map(|p| {
                            let (n, par) = describe_item(p);
                            format!("\"{n}\" (in {par})")
                        })
                        .collect();
                    let extra = if paths.len() > 3 {
                        format!(", +{} more", paths.len() - 3)
                    } else {
                        String::new()
                    };
                    if dir_count > 0 {
                        let fnoun = if dir_count == 1 { "folder" } else { "folders" };
                        format!(
                            "Move {} items ({preview}{extra}; includes {dir_count} {fnoun}) to desktop Trash?",
                            paths.len(),
                            preview = preview_items.join(", "),
                        )
                    } else {
                        format!(
                            "Move {} files ({preview}{extra}) to desktop Trash?",
                            paths.len(),
                            preview = preview_items.join(", "),
                        )
                    }
                };
                ui.label(
                    RichText::new(prompt)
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
                let btn_lbl = if app.trash_in_flight {
                    "Moving…"
                } else {
                    "Move to Trash"
                };
                let trash_btn = ui.add_enabled(
                    !app.trash_in_flight,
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
                if trash_btn.hovered() && !app.trash_in_flight {
                    ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                }
                if trash_btn.clicked() && !app.trash_in_flight {
                    confirm = true;
                }
            });
        });

    if cancel {
        app.pending_trash = None;
        app.focus_search_box = true;
    } else if confirm {
        let targets = paths;
        app.pending_trash = None;
        app.perform_trash(&targets, ctx);
    }
}
