//! Right/bottom Inspector & Preview pane:
//! - Places Close `×` button first so long filenames never push it off-screen.
//! - Guards `preview_loaded` by exact `preview_path == hit.path` so stale content never flashes.
//! - Scrolls automatically to `focus_line` inside the code window.
//! - Caches syntax-highlighted `LayoutJob` + line-number gutter by `(seq, path, focus, term, dark, zoom)`.
//! - Caches SHA-256 digests by `(path, size, mtime_sec)`, supports cancellation & 2+ file comparison.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;

use eframe::egui::{
    self, Align, CornerRadius, CursorIcon, FontId, Frame, Layout, Pos2, Rect, RichText, Sense,
    Stroke, Vec2,
};
use zenfind_core::search::SearchHit;
use zenfind_core::{format_bytes, format_count, format_timestamp};

use crate::app::{CachedCodePreview, UiAction, ZenFindApp};
use crate::preview::{PreviewBody, build_code_block_job, is_image_path};
use crate::theme::{FONT_SM, Theme, font_lg, font_md, font_sm, mono_sm};
use crate::widgets::{
    action_button, clean_entry_name, count_label, drag_started_past_threshold, draw_drag_grip,
    draw_entry_icon, elide_filename_middle, icon_close_button, join_child_path,
    paint_bar_metric_row, surface_card, warn_banner,
};

fn subtle_sm(ui: &mut egui::Ui, text: impl Into<String>, t: Theme) {
    ui.label(
        RichText::new(text.into())
            .font(font_sm())
            .color(t.text_subtle),
    );
}

#[allow(clippy::too_many_arguments)]
fn draggable_file_sense(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    text: String,
    font: FontId,
    strong: bool,
    color: egui::Color32,
    sense: Sense,
    hover_tip: &str,
    drag_already_started: bool,
) -> (egui::Response, bool) {
    let rt = RichText::new(text).font(font).color(color);
    let rt = if strong { rt.strong() } else { rt };
    let resp = ui
        .add(
            egui::Label::new(rt)
                .selectable(false)
                .sense(sense)
                .truncate(),
        )
        .on_hover_text(hover_tip);
    if resp.hovered() {
        ctx.set_cursor_icon(if sense.senses_click() {
            CursorIcon::PointingHand
        } else {
            CursorIcon::Grab
        });
    }
    let started_drag = !drag_already_started && drag_started_past_threshold(ctx, &resp, 5.0);
    (resp, started_drag)
}

fn action_btn_tip(ui: &mut egui::Ui, label: &str, enabled: bool, tip: &str, t: Theme) -> bool {
    action_button(ui, label, enabled, t)
        .on_hover_text(tip)
        .clicked()
}

fn render_open_button(
    ui: &mut egui::Ui,
    hit: &SearchHit,
    focus_line: Option<usize>,
    target_count: usize,
    can_act: bool,
    with_tips: bool,
    t: Theme,
) -> Option<UiAction> {
    let (lbl, tip, act) = match focus_line.filter(|_| !hit.is_dir) {
        Some(line) => (
            format!("Open :{line}"),
            "Open file directly at this line in your editor",
            UiAction::OpenAtLine {
                path: hit.path.clone(),
                line,
            },
        ),
        None => (
            if target_count > 1 {
                "Open Primary".into()
            } else {
                "Open".into()
            },
            if target_count > 1 {
                "Open only the item shown here in its default application (Enter)"
            } else {
                "Open in default application (Enter)"
            },
            UiAction::Open {
                path: hit.path.clone(),
                name: hit.name.clone(),
            },
        ),
    };
    let btn = action_button(ui, &lbl, can_act, t);
    let resp = if with_tips {
        btn.on_hover_text(tip)
    } else {
        btn
    };
    resp.clicked().then_some(act)
}

/// Label, tooltip, and action for copying paths. Matches what `Ctrl+C` copies.
fn copy_path_action(hit: &SearchHit, target_count: usize) -> (String, &'static str, UiAction) {
    if target_count > 1 {
        (
            format!("Copy {} Paths", format_count(target_count as u64)),
            "Copy the full path of every selected item (Ctrl+C)",
            UiAction::CopySelectedPaths,
        )
    } else {
        (
            "Copy Path".into(),
            "Copy full path (Ctrl+C)",
            UiAction::CopyText {
                text: hit.path.clone(),
                toast: "Copied path".into(),
            },
        )
    }
}

fn copy_files_label(target_count: usize, is_dir: bool) -> &'static str {
    match (target_count > 1, is_dir) {
        (true, _) => "Copy Items",
        (false, true) => "Copy Folder",
        (false, false) => "Copy File",
    }
}

fn render_trash_button(
    ui: &mut egui::Ui,
    hit_path: &str,
    target_count: usize,
    can_act: bool,
    single_protected: bool,
    tip: &str,
    t: Theme,
) -> Option<UiAction> {
    if !can_act {
        return None;
    }
    let protected = target_count <= 1 && single_protected;
    let lbl = if target_count > 1 {
        format!("Trash {target_count}")
    } else {
        "Trash".into()
    };
    let eff_tip = if protected {
        "Protected directory (cannot move /, mount root, or home folder to Trash)"
    } else {
        tip
    };
    (action_btn_tip(ui, &lbl, !protected, eff_tip, t) && !protected).then(|| {
        if target_count > 1 {
            UiAction::AskTrashSelected
        } else {
            UiAction::AskTrash(vec![hit_path.to_string()])
        }
    })
}

pub fn render_inspector_contents(app: &mut ZenFindApp, ui: &mut egui::Ui, ctx: &egui::Context) {
    let t = app.theme;
    let mut close_preview = false;
    let mut action: Option<UiAction> = None;
    let mut request_hash_for: Option<(String, u64, i64)> = None;
    let mut cancel_hash = false;
    let mut cancel_compare = false;
    let mut compare_selected = false;
    let mut drill_folder: Option<String> = None;
    let mut inspect_child_file: Option<String> = None;
    let mut custom_drag: Option<(String, String, bool)> = None;
    let mut start_header_drag = false;

    let Some(hit) = app.inspected_hit().cloned() else {
        ui.vertical_centered(|ui| {
            ui.add_space(28.0);
            ui.label(
                RichText::new("Select a file or folder to inspect")
                    .font(font_md())
                    .color(t.text_subtle),
            );
        });
        return;
    };

    // Stale-preview guard: ONLY read `preview_loaded` when it matches `hit.path`!
    let matching_preview = (app.preview_path == hit.path)
        .then_some(app.preview_loaded.as_ref())
        .flatten();
    let meta = matching_preview.map(|p| &p.meta);
    let is_missing = matches!(
        matching_preview.map(|p| &p.body),
        Some(PreviewBody::Missing)
    );
    let is_symlink = meta.is_some_and(|m| m.is_symlink) || hit.is_symlink;
    let exact_bytes = meta.and_then(|m| m.exact_bytes).unwrap_or(hit.size);
    let exact_mtime = meta.and_then(|m| m.mtime_sec).unwrap_or(hit.mtime_sec);
    // Opened from a content match or folder listing whose details have not loaded yet.
    let details_unknown =
        hit.size == 0 && hit.mtime_sec == 0 && meta.and_then(|m| m.mtime_sec).is_none();
    let can_act = !is_missing;
    let scope_dir = if hit.is_dir { &hit.path } else { &hit.parent }.clone();
    let multi_regular_count = app.selected_regular_file_count();
    let target_count = app.action_target_count();
    let single_trash_protected =
        can_act && target_count <= 1 && app.is_inspected_trash_protected(&hit.path);
    let is_image_file = !hit.is_dir && is_image_path(&hit.path);
    let this_hash_computing = app.hash_computing_path.as_deref() == Some(hit.path.as_str());
    let compact_header = ui.available_height() < 210.0;
    app.preview_header_compact = compact_header;
    // A docked-right pane is too narrow for the title and four buttons on one row; the same actions
    // stay reachable from the row menu, the palette, and shortcuts.
    let inline_actions = compact_header && ui.available_width() >= 420.0;
    let clean_name = clean_entry_name(&hit, &app.home_prefix);

    // Top row: shared Close `×` + grip + entry icon + draggable title (+ inline buttons in compact mode).
    ui.allocate_ui_with_layout(
        Vec2::new(ui.available_width(), 24.0),
        Layout::right_to_left(Align::Center),
        |ui| {
            if icon_close_button(ui, "Close Preview (Alt+P)", t).clicked() {
                close_preview = true;
            }
            if inline_actions {
                if let Some(a) = render_trash_button(
                    ui,
                    &hit.path,
                    target_count,
                    can_act,
                    single_trash_protected,
                    "Move to desktop Trash (Delete)",
                    t,
                ) {
                    action = Some(a);
                }
                if can_act
                    && action_btn_tip(
                        ui,
                        copy_files_label(target_count, hit.is_dir),
                        true,
                        "Copy for Ctrl+V in Slack or file manager (Ctrl+Shift+C)",
                        t,
                    )
                {
                    action = Some(UiAction::CopySelectedFiles);
                }
                let (lbl, tip, act) = copy_path_action(&hit, target_count);
                if action_btn_tip(ui, &lbl, true, tip, t) {
                    action = Some(act);
                }
                if let Some(a) = render_open_button(
                    ui,
                    &hit,
                    app.preview_focus_line,
                    target_count,
                    can_act,
                    false,
                    t,
                ) {
                    action = Some(a);
                }
            }

            let rem_w = ui.available_width().max(80.0);
            let name_max_chars = if compact_header {
                ((rem_w - 60.0) / 7.5).max(10.0) as usize
            } else {
                ((rem_w - 32.0) / 7.6).floor().max(12.0) as usize
            };
            let shown_name = elide_filename_middle(&clean_name, name_max_chars);
            let tip = if compact_header {
                format!(
                    "{} · {} · Drag to drop into Slack or folder",
                    app.shorten_path(&hit.path),
                    format_bytes(exact_bytes)
                )
            } else {
                format!("{clean_name}\nDrag to drop into Slack, browser, or folder")
            };
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                let g_rect = ui
                    .allocate_exact_size(Vec2::new(7.0, 16.0), Sense::hover())
                    .0;
                draw_drag_grip(ui.painter(), g_rect.center(), t.text_subtle);
                draw_entry_icon(ui, hit.is_dir, is_symlink, t);
                let (_, dragged) = draggable_file_sense(
                    ui,
                    ctx,
                    shown_name,
                    if compact_header { font_md() } else { font_lg() },
                    true,
                    t.text,
                    Sense::drag(),
                    &tip,
                    app.os_drag_started_for_gesture,
                );
                if dragged {
                    start_header_drag = true;
                }
            });
        },
    );

    if compact_header {
        ui.add_space(3.0);
        ui.separator();
        ui.add_space(3.0);
    } else {
        ui.add_space(2.0);
        let short_parent = app.shorten_path(&hit.parent);
        let parent_resp = ui
            .add(
                egui::Label::new(
                    RichText::new(&short_parent)
                        .font(font_sm())
                        .color(t.text_muted),
                )
                .selectable(false)
                .sense(Sense::click())
                .truncate(),
            )
            .on_hover_text(format!("Click to search inside {short_parent}"));
        if parent_resp.hovered() {
            ctx.set_cursor_icon(CursorIcon::PointingHand);
        }
        if parent_resp.clicked() && !hit.parent.is_empty() {
            action = Some(UiAction::SetScope(Some(hit.parent.clone())));
        }

        if let Some(target) = meta.and_then(|m| m.symlink_target.as_deref()) {
            let shown_target = app.shorten_path(target);
            ui.add_space(2.0);
            ui.add(
                egui::Label::new(
                    RichText::new(format!("Symlink -> {shown_target}"))
                        .font(font_sm())
                        .color(t.accent),
                )
                .truncate(),
            )
            .on_hover_text(&shown_target);
        }

        ui.add_space(5.0);
        if details_unknown {
            let note = if matching_preview.is_none() {
                "Reading details…"
            } else {
                "Details unavailable"
            };
            subtle_sm(ui, note, t);
        } else {
            let size_text = if hit.is_dir {
                match matching_preview.map(|p| &p.body) {
                    Some(PreviewBody::Folder {
                        stats: Some(st), ..
                    }) => {
                        let files = count_label(st.total_files, "file");
                        let total = format!("{} across {files}", format_bytes(st.total_bytes));
                        if st.total_dirs > 0 {
                            format!("{total} in {}", count_label(st.total_dirs, "folder"))
                        } else {
                            total
                        }
                    }
                    _ => "Folder".into(),
                }
            } else {
                let base = if exact_bytes >= 1024 {
                    format!(
                        "{} ({} B)",
                        format_bytes(exact_bytes),
                        format_count(exact_bytes)
                    )
                } else {
                    format_bytes(exact_bytes)
                };
                if is_symlink && meta.and_then(|m| m.exact_bytes).is_some() {
                    format!("{base} target")
                } else {
                    base
                }
            };
            // Size and date share a line when they fit, and take one line each when they do not, so
            // neither the date nor its separator is ever left hanging.
            let modified = format_timestamp(exact_mtime).replace(' ', "\u{00A0}");
            let joined = format!("{size_text} · {modified}");
            let joined_w = ui
                .painter()
                .layout_no_wrap(joined.clone(), font_sm(), t.text_muted)
                .size()
                .x;
            let lines = if joined_w <= ui.available_width() {
                vec![joined]
            } else {
                vec![size_text, modified]
            };
            for line in lines {
                ui.label(RichText::new(line).font(font_sm()).color(t.text_muted));
            }
            if let Some(m) = meta
                && !m.mode_str.is_empty()
            {
                ui.label(
                    RichText::new(m.mode_str.replace(' ', "\u{00A0}"))
                        .font(mono_sm())
                        .color(t.text_subtle),
                )
                .on_hover_text("Unix file permissions");
            }
        }

        ui.add_space(7.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(5.0, 5.0);
            let push = |action: &mut Option<UiAction>,
                        ui: &mut egui::Ui,
                        lbl: &str,
                        en: bool,
                        tip: &str,
                        act: UiAction| {
                if action_btn_tip(ui, lbl, en, tip, t) {
                    *action = Some(act);
                }
            };
            if hit.is_dir {
                push(
                    &mut action,
                    ui,
                    "Search Inside",
                    true,
                    "Search files inside this folder (Tab)",
                    UiAction::EnterFolder(hit.path.clone()),
                );
            }
            if let Some(a) = render_open_button(
                ui,
                &hit,
                app.preview_focus_line,
                target_count,
                can_act,
                true,
                t,
            ) {
                action = Some(a);
            }
            push(
                &mut action,
                ui,
                "Reveal",
                can_act,
                "Reveal in file manager (Ctrl+Enter)",
                UiAction::Reveal(hit.path.clone()),
            );
            push(
                &mut action,
                ui,
                "Terminal",
                can_act,
                "Open terminal in folder",
                UiAction::OpenTerminal(scope_dir.clone()),
            );
            if can_act {
                push(
                    &mut action,
                    ui,
                    copy_files_label(target_count, hit.is_dir),
                    true,
                    "Copy attachment for Ctrl+V in Slack, browser, or file manager (Ctrl+Shift+C)",
                    UiAction::CopySelectedFiles,
                );
            }
            if is_image_file && can_act {
                push(
                    &mut action,
                    ui,
                    "Copy Image",
                    true,
                    "Copy full-resolution PNG image pixels to clipboard",
                    UiAction::CopyImage {
                        path: hit.path.clone(),
                        name: hit.name.clone(),
                    },
                );
            }
            let (lbl, tip, act) = copy_path_action(&hit, target_count);
            push(&mut action, ui, &lbl, true, tip, act);
            if !hit.is_dir && can_act && !details_unknown {
                if this_hash_computing {
                    if action_btn_tip(
                        ui,
                        "Cancel Hash",
                        true,
                        "Stop in-progress SHA-256 calculation",
                        t,
                    ) {
                        cancel_hash = true;
                    }
                } else if action_btn_tip(
                    ui,
                    "SHA-256",
                    true,
                    "Compute exact SHA-256 content hash (cached while file is unchanged)",
                    t,
                ) {
                    request_hash_for = Some((hit.path.clone(), exact_bytes, exact_mtime));
                }
            }
            if app.compare_computing {
                if action_btn_tip(
                    ui,
                    "Cancel Compare",
                    true,
                    "Stop in-progress multi-file byte comparison",
                    t,
                ) {
                    cancel_compare = true;
                }
            } else if multi_regular_count >= 2
                && action_btn_tip(
                    ui,
                    &format!("Compare {multi_regular_count}"),
                    true,
                    "Verify whether selected files have identical byte-for-byte contents",
                    t,
                )
            {
                compare_selected = true;
            }
            if let Some(a) = render_trash_button(
                ui,
                &hit.path,
                target_count,
                can_act,
                single_trash_protected,
                "Move to desktop Trash (Delete — asks confirmation)",
                t,
            ) {
                action = Some(a);
            }
        });

        let hash_key = (hit.path.clone(), exact_bytes, exact_mtime);
        if let Some(digest) = app.sha256_cache.get(&hash_key).cloned() {
            ui.add_space(5.0);
            surface_card(t, 5, 8, 4).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("SHA-256: {}…{}", &digest[..12], &digest[52..]))
                            .font(mono_sm())
                            .color(t.text_muted),
                    )
                    .on_hover_text(&digest);
                    if action_button(ui, "Copy Hash", true, t).clicked() {
                        action = Some(UiAction::CopyText {
                            text: digest,
                            toast: "Copied SHA-256".into(),
                        });
                    }
                });
            });
        } else if this_hash_computing {
            ui.add_space(5.0);
            subtle_sm(ui, "Computing SHA-256 digest…", t);
        }

        if app.compare_computing {
            ui.add_space(5.0);
            subtle_sm(ui, "Comparing selected files…", t);
        } else if let Some(ref verdict) = app.compare_verdict
            && multi_regular_count >= 2
            && app.selected_regular_files_match(&verdict.paths)
        {
            ui.add_space(5.0);
            let (col, fill) = if verdict.identical {
                (t.status_live, t.surface)
            } else {
                (t.status_warn, t.status_warn_bg)
            };
            Frame::new()
                .fill(fill)
                .stroke(Stroke::new(1.0, col))
                .corner_radius(CornerRadius::same(5))
                .inner_margin(egui::Margin::symmetric(8, 4))
                .show(ui, |ui| {
                    ui.label(RichText::new(&verdict.summary).font(font_sm()).color(col));
                });
        }

        ui.add_space(7.0);
        ui.separator();
        ui.add_space(5.0);
    }

    let mut clear_scroll_focus = false;
    // Key the ScrollArea ID on `(hit.path, preview_focus_line)` so switching files resets scroll!
    egui::ScrollArea::both()
        .id_salt(("inspector_scroll", &hit.path, app.preview_focus_line))
        .auto_shrink([false, false])
        .show(ui, |ui| {
            // A live reload keeps showing the current text until the new one arrives.
            let Some(loaded) = matching_preview else {
                subtle_sm(ui, "Loading preview…", t);
                return;
            };
            match &loaded.body {
                PreviewBody::Missing => {
                    warn_banner(ui, "Moved or deleted since indexing.", font_md(), 10, 8, t);
                }
                PreviewBody::Special(note) | PreviewBody::Binary { summary: note } => {
                    ui.label(RichText::new(note).font(font_sm()).color(t.text_muted));
                }
                PreviewBody::Archive { .. } => render_archive_preview_body(ui, &loaded.body, t),
                PreviewBody::Table { .. } => render_table_preview_body(ui, &loaded.body, t),
                PreviewBody::Image {
                    orig_w,
                    orig_h,
                    format_label,
                    ..
                } => {
                    subtle_sm(ui, format!("{format_label} · {orig_w} × {orig_h} px"), t);
                    ui.add_space(6.0);
                    if let Some(ref tex) = app.preview_texture {
                        let avail_w = ui.available_width().max(120.0);
                        let avail_h = ui.available_height().clamp(140.0, 420.0);
                        let sz = tex.resolution_vec2();
                        let scale = (avail_w / sz.x.max(1.0))
                            .min(avail_h / sz.y.max(1.0))
                            .min(1.0);
                        ui.image((tex.id(), sz * scale));
                    }
                }
                PreviewBody::Folder { .. } => render_folder_preview_body(
                    ui,
                    ctx,
                    &hit.path,
                    &loaded.body,
                    compact_header,
                    app.os_drag_started_for_gesture,
                    (&mut drill_folder, &mut inspect_child_file, &mut custom_drag),
                    t,
                ),
                PreviewBody::Code { .. } => {
                    clear_scroll_focus =
                        render_code_preview_body(app, ui, ctx, &hit.path, &loaded.body, t);
                }
            }
        });
    if clear_scroll_focus {
        app.preview_scroll_to_focus = false;
    }

    if close_preview {
        app.inspected_override = None;
        app.set_show_preview(false);
    }
    if let Some(dir) = drill_folder {
        app.execute_action(ctx, UiAction::SetScope(Some(dir)));
    }
    if let Some(path) = inspect_child_file {
        app.execute_action(ctx, UiAction::InspectFileFromFolderPreview { path });
    }
    if cancel_hash {
        app.cancel_hash_check();
    }
    if cancel_compare {
        app.cancel_compare_check();
    }
    if let Some(key) = request_hash_for {
        app.start_hash_check(key, ctx);
    }
    if compare_selected {
        app.start_compare_selected(ctx);
    }
    if let Some((path, badge, is_dir)) = custom_drag {
        app.start_os_file_drag(ctx, vec![path], badge, is_dir);
    } else if start_header_drag {
        let mut paths = app.action_target_paths();
        if paths.is_empty() {
            paths.push(hit.path.clone());
        }
        let badge = clean_entry_name(&hit, &app.home_prefix).into_owned();
        app.start_os_file_drag(ctx, paths, badge, hit.is_dir);
    }
    if let Some(act) = action {
        app.execute_action(ctx, act);
    }
}

fn render_code_preview_body(
    app: &ZenFindApp,
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    hit_path: &str,
    body: &PreviewBody,
    t: Theme,
) -> bool {
    let PreviewBody::Code {
        first_line,
        lines,
        truncated,
        more_below,
        beyond_note,
        ext,
        encoding,
    } = body
    else {
        return false;
    };
    let (first_line, truncated, more_below) = (*first_line, *truncated, *more_below);
    if let Some(note) = beyond_note {
        warn_banner(ui, note, font_sm(), 8, 4, t);
        ui.add_space(4.0);
    }
    if lines.is_empty() {
        subtle_sm(ui, "(Empty file)", t);
        return false;
    }
    let last_line = first_line + lines.len().saturating_sub(1);
    if truncated || more_below || *encoding != "UTF-8" {
        let tail = if more_below {
            format!(" · more lines below ({encoding})")
        } else {
            format!(" ({encoding})")
        };
        let caption = if truncated || more_below {
            format!("Lines {first_line}–{last_line}{tail}")
        } else {
            encoding.to_string()
        };
        subtle_sm(ui, caption, t);
        ui.add_space(4.0);
    }

    let highlight_term = (app.show_content_bar && !app.content_query.trim().is_empty())
        .then(|| app.content_query.trim());
    let atlas_size = ui.fonts(|f| f.font_image_resolution());
    let cache_key = {
        let mut h = DefaultHasher::new();
        (
            app.preview_seq,
            hit_path,
            app.preview_focus_line,
            highlight_term,
            t.dark,
            atlas_size,
            ctx.zoom_factor().to_bits(),
            ctx.pixels_per_point().to_bits(),
        )
            .hash(&mut h);
        h.finish()
    };
    let (gutter_galley, code_galley) = {
        let mut cache = app.cached_code_preview.borrow_mut();
        if let Some(ref entry) = *cache
            && entry.key == cache_key
        {
            (
                Arc::clone(&entry.gutter_galley),
                Arc::clone(&entry.code_galley),
            )
        } else {
            use std::fmt::Write as _;
            let w = last_line.to_string().len().max(3);
            let mut gutter_buf = String::with_capacity(lines.len() * (w + 1));
            for i in 0..lines.len() {
                if i > 0 {
                    gutter_buf.push('\n');
                }
                let _ = write!(&mut gutter_buf, "{:>w$}", first_line + i);
            }
            let mut gutter_job = egui::text::LayoutJob::single_section(
                gutter_buf,
                egui::TextFormat {
                    font_id: mono_sm(),
                    color: t.text_subtle,
                    ..Default::default()
                },
            );
            gutter_job.wrap.max_width = f32::INFINITY;
            let mut code_job = build_code_block_job(
                lines,
                ext,
                first_line,
                app.preview_focus_line,
                highlight_term,
                t,
            );
            code_job.wrap.max_width = f32::INFINITY;
            let (gutter_galley, code_galley) =
                ui.fonts_mut(|f| (f.layout_job(gutter_job), f.layout_job(code_job)));
            *cache = Some(CachedCodePreview {
                key: cache_key,
                gutter_galley: Arc::clone(&gutter_galley),
                code_galley: Arc::clone(&code_galley),
            });
            (gutter_galley, code_galley)
        }
    };

    let mut code_rect_opt = None;
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        ui.add(
            egui::Label::new(gutter_galley)
                .selectable(false)
                .wrap_mode(egui::TextWrapMode::Extend),
        );
        let sep_h = (lines.len() as f32 * (FONT_SM + 4.0)).max(18.0);
        let (sep_rect, _) = ui.allocate_exact_size(Vec2::new(1.0, sep_h), Sense::hover());
        ui.painter().line_segment(
            [sep_rect.left_top(), sep_rect.left_bottom()],
            Stroke::new(1.0, t.border),
        );
        let c_resp = ui.add(
            egui::Label::new(code_galley)
                .selectable(true)
                .wrap_mode(egui::TextWrapMode::Extend),
        );
        if c_resp.clicked() {
            let _ = ui
                .ctx()
                .with_plugin::<egui::text_selection::LabelSelectionState, _>(|s| {
                    if s.has_selection() {
                        *s = Default::default();
                    }
                });
        }
        code_rect_opt = Some(c_resp.rect);
    });

    if app.preview_scroll_to_focus
        && let (Some(target_line), Some(code_rect)) = (app.preview_focus_line, code_rect_opt)
    {
        if target_line >= first_line && target_line <= last_line {
            let row_h = (code_rect.height() / lines.len().max(1) as f32).max(14.0);
            let y = code_rect.top() + (target_line - first_line) as f32 * row_h;
            let focus_rect =
                Rect::from_min_size(Pos2::new(code_rect.left(), y), Vec2::new(40.0, row_h));
            ui.scroll_to_rect(focus_rect, Some(Align::Center));
        }
        return true;
    }
    false
}

type FolderOut<'a> = (
    &'a mut Option<String>,
    &'a mut Option<String>,
    &'a mut Option<(String, String, bool)>,
);

/// `show_totals` states the folder's size and counts here because the one-row header leaves them out.
#[allow(clippy::too_many_arguments)]
fn render_folder_preview_body(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    folder_path: &str,
    body: &PreviewBody,
    show_totals: bool,
    drag_already_started: bool,
    (drill_folder, inspect_child_file, custom_drag): FolderOut<'_>,
    t: Theme,
) {
    let PreviewBody::Folder {
        stats,
        direct_dirs,
        direct_files,
        more_entries,
    } = body
    else {
        return;
    };
    let more_entries = *more_entries;
    if let Some(st) = stats {
        if show_totals {
            ui.label(
                RichText::new(format!(
                    "{} · {} · {}",
                    count_label(st.total_dirs, "folder"),
                    count_label(st.total_files, "file"),
                    format_bytes(st.total_bytes),
                ))
                .font(font_sm())
                .color(t.text_muted),
            );
            ui.add_space(6.0);
        }
        // A single subfolder is already the first row of the contents list below.
        if st.top_subdirs.len() >= 2 {
            subtle_sm(ui, "Largest subfolders (click to scope)", t);
            ui.add_space(3.0);
            let max_b = st.top_subdirs.first().map_or(1, |s| s.bytes.max(1));
            for sub in st.top_subdirs.iter().take(6) {
                let left = format!("{}/", sub.name);
                if paint_bar_metric_row(
                    ui,
                    20.0,
                    Sense::click(),
                    false,
                    false,
                    &left,
                    true,
                    font_sm(),
                    format_bytes(sub.bytes),
                    66.0,
                    sub.bytes as f32 / max_b as f32,
                    0.28,
                    6.0,
                    44,
                    false,
                    t,
                )
                .clicked()
                {
                    *drill_folder = Some(join_child_path(folder_path, &sub.name));
                }
            }
            ui.add_space(8.0);
            ui.separator();
            ui.add_space(6.0);
        }
    }

    if direct_dirs.is_empty() && direct_files.is_empty() {
        subtle_sm(ui, "Empty folder", t);
        return;
    }

    let heading = if more_entries {
        format!(
            "Contents (first {} items)",
            direct_dirs.len() + direct_files.len()
        )
    } else {
        "Contents".into()
    };
    subtle_sm(ui, heading, t);
    ui.add_space(3.0);

    for (items, is_dir, col, tip) in [
        (
            direct_dirs,
            true,
            t.text,
            "Click to scope · Drag to drop folder",
        ),
        (
            direct_files,
            false,
            t.text_muted,
            "Click to preview file · Drag to drop",
        ),
    ] {
        for name in items {
            let child = join_child_path(folder_path, name);
            let shown = if is_dir {
                format!("{name}/")
            } else {
                name.clone()
            };
            let (r, dragged) = draggable_file_sense(
                ui,
                ctx,
                shown,
                mono_sm(),
                false,
                col,
                Sense::click_and_drag(),
                tip,
                drag_already_started,
            );
            if dragged {
                *custom_drag = Some((child.clone(), name.clone(), is_dir));
            }
            if r.clicked() {
                if is_dir {
                    *drill_folder = Some(child);
                } else {
                    *inspect_child_file = Some(child);
                }
            }
        }
    }
}

fn render_archive_preview_body(ui: &mut egui::Ui, body: &PreviewBody, t: Theme) {
    let PreviewBody::Archive {
        format_label: kind,
        entries,
        total_entries,
        total_uncompressed,
        truncated,
    } = body
    else {
        return;
    };
    let (total_entries, uncompressed_bytes, truncated) =
        (*total_entries, *total_uncompressed, *truncated);
    let noun = if total_entries == 1 {
        "entry"
    } else {
        "entries"
    };
    let summary = if truncated {
        format!(
            "{kind} · showing {} of {}+ {noun} · {}+ uncompressed",
            format_count(entries.len() as u64),
            format_count(total_entries as u64),
            format_bytes(uncompressed_bytes),
        )
    } else {
        format!(
            "{kind} · {} {noun} · {} uncompressed",
            format_count(total_entries as u64),
            format_bytes(uncompressed_bytes),
        )
    };
    ui.label(RichText::new(summary).font(font_sm()).color(t.text_muted));
    ui.add_space(6.0);
    ui.separator();
    ui.add_space(4.0);

    if entries.is_empty() {
        subtle_sm(ui, "(Empty archive)", t);
        return;
    }

    egui::Grid::new("preview_archive_grid")
        .num_columns(2)
        .spacing([12.0, 4.0])
        .striped(true)
        .show(ui, |ui| {
            for e in entries {
                let name_col = if e.is_dir { t.accent } else { t.text };
                render_grid_cell(ui, &e.path, 52, mono_sm(), false, name_col);
                let sz_str = if e.is_dir {
                    "Folder".into()
                } else {
                    format_bytes(e.size)
                };
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    subtle_sm(ui, sz_str, t);
                });
                ui.end_row();
            }
        });
}

fn render_grid_cell(
    ui: &mut egui::Ui,
    raw: &str,
    max_chars: usize,
    font: FontId,
    strong: bool,
    color: egui::Color32,
) {
    let rt = RichText::new(elide_filename_middle(raw, max_chars))
        .font(font)
        .color(color);
    let rt = if strong { rt.strong() } else { rt };
    ui.add(
        egui::Label::new(rt)
            .selectable(true)
            .wrap_mode(egui::TextWrapMode::Extend),
    )
    .on_hover_text(raw);
}

fn render_table_preview_body(ui: &mut egui::Ui, body: &PreviewBody, t: Theme) {
    let PreviewBody::Table {
        delimiter_label,
        headers,
        rows,
        total_columns,
        truncated,
    } = body
    else {
        return;
    };
    let col_count = headers
        .len()
        .max(rows.iter().map(Vec::len).max().unwrap_or(0));
    let row_note = count_label(rows.len() as u64, "row");
    let first = if *truncated { "first " } else { "" };
    let col_note = if *total_columns > col_count {
        format!(
            "first {col_count} of {}",
            count_label(*total_columns as u64, "column")
        )
    } else {
        count_label(col_count as u64, "column")
    };
    ui.label(
        RichText::new(format!(
            "{delimiter_label} · {first}{row_note} · {col_note}"
        ))
        .font(font_sm())
        .color(t.text_muted),
    );
    ui.add_space(6.0);
    ui.separator();
    ui.add_space(4.0);

    if headers.is_empty() && rows.is_empty() {
        subtle_sm(ui, "(Empty table)", t);
        return;
    }

    egui::Grid::new("preview_csv_grid")
        .num_columns(col_count.max(1))
        .spacing([14.0, 5.0])
        .striped(true)
        .show(ui, |ui| {
            if !headers.is_empty() {
                for c in 0..col_count {
                    let h = headers.get(c).map_or("", String::as_str);
                    render_grid_cell(ui, h, 28, font_sm(), true, t.accent);
                }
                ui.end_row();
            }
            for row in rows {
                for c in 0..col_count {
                    let cell = row.get(c).map_or("", String::as_str);
                    render_grid_cell(ui, cell, 34, mono_sm(), false, t.text);
                }
                ui.end_row();
            }
        });
}
