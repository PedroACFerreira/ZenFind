//! Right/bottom Inspector & Preview pane:
//! - Places Close `×` button first so long filenames never push it off-screen.
//! - Guards `preview_loaded` by exact `preview_path == hit.path` so stale content never flashes.
//! - Scrolls automatically to `focus_line` inside the code window.
//! - Caches SHA-256 digests by `(path, size, mtime_sec)`, supports cancellation & 2+ file comparison.
//! - Supports inspecting files picked from `Storage` or `Inside files` via `inspected_hit()`.

use eframe::egui::{
    self, Align, Color32, CornerRadius, CursorIcon, Frame, Layout, Pos2, Rect, RichText, Sense,
    Stroke, Vec2,
};
use zenfind_core::{format_bytes, format_count, format_timestamp};

use crate::app::{UiAction, ZenFindApp};
use crate::preview::{PreviewBody, build_code_block_job};
use crate::theme::{FONT_SM, Theme, font_lg, font_md, font_sm, mono_sm};
use crate::widgets::{
    action_button, clean_entry_name, draw_entry_icon, elide_filename_middle, icon_close_button,
};

pub fn render_inspector_contents(app: &mut ZenFindApp, ui: &mut egui::Ui, ctx: &egui::Context) {
    let t = app.theme;
    let mut close_preview = false;
    let mut action: Option<UiAction> = None;
    let mut request_hash_for: Option<(String, u64, i64)> = None;
    let mut cancel_hash = false;
    let mut cancel_compare = false;
    let mut compare_selected = false;
    let mut drill_folder: Option<String> = None;

    let selected_item = app.inspected_hit().cloned();
    let Some(hit) = selected_item else {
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
    let matching_preview = if app.preview_path == hit.path {
        app.preview_loaded.as_ref()
    } else {
        None
    };
    let meta = matching_preview.map(|p| &p.meta);
    let is_missing = matches!(
        matching_preview.map(|p| &p.body),
        Some(PreviewBody::Missing)
    );
    let is_symlink = meta.is_some_and(|m| m.is_symlink) || hit.is_symlink;
    let exact_bytes = meta.and_then(|m| m.exact_bytes).unwrap_or(hit.size);
    let exact_mtime = meta.and_then(|m| m.mtime_sec).unwrap_or(hit.mtime_sec);
    let can_act = !is_missing;
    let scope_dir = if hit.is_dir {
        hit.path.clone()
    } else {
        hit.parent.clone()
    };
    let multi_regular_count = app.selected_regular_file_count();
    let compact_header = ui.available_height() < 210.0;

    if compact_header {
        // Compact 1-row bar for short bottom drawers (e.g. `780x460`) so 7+ lines of code stay visible!
        let avail_w = ui.available_width();
        let clean_name = clean_entry_name(&hit, &app.home_prefix);
        ui.allocate_ui_with_layout(
            Vec2::new(avail_w, 24.0),
            Layout::right_to_left(Align::Center),
            |ui| {
                if icon_close_button(ui, "close_preview", "Close Preview (Alt+P)", t).clicked() {
                    close_preview = true;
                }
                if can_act
                    && action_button(ui, "Trash", true, t)
                        .on_hover_text("Move to desktop Trash (Delete)")
                        .clicked()
                {
                    action = Some(UiAction::AskTrash(vec![hit.path.clone()]));
                }
                if action_button(ui, "Copy", true, t)
                    .on_hover_text("Copy full path (Ctrl+C)")
                    .clicked()
                {
                    action = Some(UiAction::CopyText {
                        text: hit.path.clone(),
                        toast: "Copied path".into(),
                    });
                }
                if let Some(line) = app.preview_focus_line
                    && !hit.is_dir
                {
                    if action_button(ui, &format!("Open :{line}"), can_act, t).clicked() {
                        action = Some(UiAction::OpenAtLine {
                            path: hit.path.clone(),
                            line,
                        });
                    }
                } else if action_button(ui, "Open", can_act, t).clicked() {
                    action = Some(UiAction::Open {
                        path: hit.path.clone(),
                        name: hit.name.clone(),
                    });
                }
                let rem_w = ui.available_width().max(80.0);
                let shown_name =
                    elide_filename_middle(&clean_name, ((rem_w - 60.0) / 7.5).max(10.0) as usize);
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    draw_entry_icon(ui, hit.is_dir, is_symlink, t);
                    ui.add(
                        egui::Label::new(
                            RichText::new(shown_name)
                                .font(font_md())
                                .strong()
                                .color(t.text),
                        )
                        .selectable(false)
                        .truncate(),
                    )
                    .on_hover_text(format!(
                        "{} · {}",
                        app.shorten_path(&hit.path),
                        format_bytes(exact_bytes)
                    ));
                });
            },
        );
        ui.add_space(3.0);
        ui.separator();
        ui.add_space(3.0);
    } else {
        // Full vertical Inspector header for roomy side/tall panels.
        let avail_header_w = ui.available_width();
        let clean_name = clean_entry_name(&hit, &app.home_prefix);
        ui.allocate_ui_with_layout(
            Vec2::new(avail_header_w, 24.0),
            Layout::right_to_left(Align::Center),
            |ui| {
                if icon_close_button(ui, "close_preview", "Close Preview (Alt+P)", t).clicked() {
                    close_preview = true;
                }
                let name_max_chars =
                    ((ui.available_width() - 24.0) / 7.6).floor().max(12.0) as usize;
                let shown_name = elide_filename_middle(&clean_name, name_max_chars);
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    draw_entry_icon(ui, hit.is_dir, is_symlink, t);
                    ui.add(
                        egui::Label::new(
                            RichText::new(shown_name)
                                .font(font_lg())
                                .strong()
                                .color(t.text),
                        )
                        .selectable(false)
                        .truncate(),
                    )
                    .on_hover_text(&*clean_name);
                });
            },
        );

        ui.add_space(2.0);
        let short_parent = app.shorten_path(&hit.parent);
        ui.add(
            egui::Label::new(
                RichText::new(&short_parent)
                    .font(font_sm())
                    .color(t.text_muted),
            )
            .truncate(),
        )
        .on_hover_text(&short_parent);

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
        ui.horizontal_wrapped(|ui| {
            let size_text = if hit.is_dir {
                if let Some(PreviewBody::Folder {
                    stats: Some(st), ..
                }) = matching_preview.map(|p| &p.body)
                {
                    format!(
                        "{} across {} files",
                        format_bytes(st.total_bytes),
                        format_count(st.total_files)
                    )
                } else {
                    "Folder".into()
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
            ui.label(RichText::new(size_text).font(font_sm()).color(t.text_muted));
            ui.label(RichText::new("·").font(font_sm()).color(t.text_subtle));
            ui.label(
                RichText::new(format_timestamp(exact_mtime))
                    .font(font_sm())
                    .color(t.text_muted),
            );
            if let Some(m) = meta
                && !m.mode_str.is_empty()
            {
                ui.label(RichText::new("·").font(font_sm()).color(t.text_subtle));
                ui.label(
                    RichText::new(&m.mode_str)
                        .font(mono_sm())
                        .color(t.text_subtle),
                )
                .on_hover_text("Unix file permissions");
            }
        });

        ui.add_space(7.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(5.0, 5.0);
            if let Some(line) = app.preview_focus_line
                && !hit.is_dir
            {
                if action_button(ui, &format!("Open :{line}"), can_act, t)
                    .on_hover_text("Open file directly at this line in your editor")
                    .clicked()
                {
                    action = Some(UiAction::OpenAtLine {
                        path: hit.path.clone(),
                        line,
                    });
                }
            } else if action_button(ui, "Open", can_act, t)
                .on_hover_text("Open in default application (Enter)")
                .clicked()
            {
                action = Some(UiAction::Open {
                    path: hit.path.clone(),
                    name: hit.name.clone(),
                });
            }
            if action_button(ui, "Reveal", can_act, t)
                .on_hover_text("Reveal in file manager (Ctrl+Enter)")
                .clicked()
            {
                action = Some(UiAction::Reveal(hit.path.clone()));
            }
            if action_button(ui, "Terminal", can_act, t)
                .on_hover_text("Open terminal in folder")
                .clicked()
            {
                action = Some(UiAction::OpenTerminal(scope_dir.clone()));
            }
            if action_button(ui, "Copy Path", true, t)
                .on_hover_text("Copy full path (Ctrl+C)")
                .clicked()
            {
                action = Some(UiAction::CopyText {
                    text: hit.path.clone(),
                    toast: "Copied path".into(),
                });
            }
            if hit.is_dir
                && action_button(ui, "Scope Here", true, t)
                    .on_hover_text("Filter search to this folder (keeps your query)")
                    .clicked()
            {
                action = Some(UiAction::SetScope(Some(hit.path.clone())));
            }
            if !hit.is_dir && can_act {
                if app.hash_computing {
                    if action_button(ui, "Cancel Hash", true, t)
                        .on_hover_text("Stop in-progress SHA-256 calculation")
                        .clicked()
                    {
                        cancel_hash = true;
                    }
                } else if action_button(ui, "SHA-256", true, t)
                    .on_hover_text("Compute exact SHA-256 content hash (cached while file is unchanged)")
                    .clicked()
                {
                    request_hash_for = Some((hit.path.clone(), exact_bytes, exact_mtime));
                }
            }
            if multi_regular_count >= 2 {
                if app.compare_computing {
                    if action_button(ui, "Cancel Compare", true, t)
                        .on_hover_text("Stop in-progress multi-file SHA-256 comparison")
                        .clicked()
                    {
                        cancel_compare = true;
                    }
                } else if action_button(ui, &format!("Compare {multi_regular_count}"), true, t)
                    .on_hover_text("Verify whether selected files have identical byte-for-byte SHA-256 contents")
                    .clicked()
                {
                    compare_selected = true;
                }
            }
            if can_act
                && action_button(ui, "Trash", true, t)
                    .on_hover_text("Move to desktop Trash (Delete — asks confirmation)")
                    .clicked()
            {
                action = Some(UiAction::AskTrash(vec![hit.path.clone()]));
            }
        });

        let hash_key = (hit.path.clone(), exact_bytes, exact_mtime);
        if let Some(digest) = app.sha256_cache.get(&hash_key).cloned() {
            ui.add_space(5.0);
            Frame::new()
                .fill(t.surface)
                .stroke(Stroke::new(1.0, t.border))
                .corner_radius(CornerRadius::same(5))
                .inner_margin(egui::Margin::symmetric(8, 4))
                .show(ui, |ui| {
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
        } else if app.hash_computing {
            ui.add_space(5.0);
            ui.label(
                RichText::new("Computing SHA-256 digest…")
                    .font(font_sm())
                    .color(t.text_subtle),
            );
        }

        if app.compare_computing {
            ui.add_space(5.0);
            ui.label(
                RichText::new("Comparing selected files (SHA-256)…")
                    .font(font_sm())
                    .color(t.text_subtle),
            );
        } else if let Some(ref verdict) = app.compare_verdict
            && multi_regular_count >= 2
            && verdict.paths == app.selected_regular_file_paths()
        {
            ui.add_space(5.0);
            let col = if verdict.identical {
                t.status_live
            } else {
                t.status_warn
            };
            Frame::new()
                .fill(if verdict.identical {
                    t.surface
                } else {
                    t.status_warn_bg
                })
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

    // Key the ScrollArea ID on `(hit.path, preview_focus_line)` so switching files resets scroll!
    egui::ScrollArea::both()
        .id_salt(("inspector_scroll", &hit.path, app.preview_focus_line))
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if app.preview_loading || matching_preview.is_none() {
                ui.label(
                    RichText::new("Loading preview…")
                        .font(font_sm())
                        .color(t.text_subtle),
                );
                return;
            }
            let Some(loaded) = matching_preview else {
                return;
            };
            match &loaded.body {
                PreviewBody::Missing => {
                    Frame::new()
                        .fill(t.status_warn_bg)
                        .stroke(Stroke::new(1.0, t.status_warn))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(egui::Margin::symmetric(10, 8))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("Moved or deleted since indexing.")
                                    .font(font_md())
                                    .color(t.status_warn),
                            );
                        });
                }
                PreviewBody::Special(note) => {
                    ui.label(RichText::new(note).font(font_sm()).color(t.text_muted));
                }
                PreviewBody::Binary { summary } => {
                    ui.label(RichText::new(summary).font(font_sm()).color(t.text_muted));
                }
                PreviewBody::Image {
                    orig_w,
                    orig_h,
                    format_label,
                    ..
                } => {
                    ui.label(
                        RichText::new(format!("{format_label} · {orig_w} × {orig_h} px"))
                            .font(font_sm())
                            .color(t.text_subtle),
                    );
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
                PreviewBody::Folder {
                    stats,
                    direct_dirs,
                    direct_files,
                    more_entries,
                } => {
                    render_folder_preview_body(
                        ui,
                        &hit.path,
                        stats.as_ref(),
                        direct_dirs,
                        direct_files,
                        *more_entries,
                        &mut drill_folder,
                        t,
                    );
                }
                PreviewBody::Code {
                    first_line,
                    lines,
                    truncated,
                    more_below,
                    beyond_note,
                    ext,
                    encoding,
                } => {
                    if let Some(note) = beyond_note {
                        Frame::new()
                            .fill(t.status_warn_bg)
                            .stroke(Stroke::new(1.0, t.status_warn))
                            .corner_radius(CornerRadius::same(5))
                            .inner_margin(egui::Margin::symmetric(8, 4))
                            .show(ui, |ui| {
                                ui.label(RichText::new(note).font(font_sm()).color(t.status_warn));
                            });
                        ui.add_space(4.0);
                    }
                    if lines.is_empty() {
                        ui.label(
                            RichText::new("(Empty file)")
                                .font(font_sm())
                                .color(t.text_subtle),
                        );
                        return;
                    }
                    let last_line = first_line + lines.len().saturating_sub(1);
                    if *truncated || *more_below || *encoding != "UTF-8" {
                        let tail = if *more_below {
                            format!(" · more lines below ({encoding})")
                        } else {
                            format!(" ({encoding})")
                        };
                        let caption = if *truncated || *more_below {
                            format!("Lines {first_line}–{last_line}{tail}")
                        } else {
                            (*encoding).to_string()
                        };
                        ui.label(RichText::new(caption).font(font_sm()).color(t.text_subtle));
                        ui.add_space(4.0);
                    }

                    // Separate non-selectable line-number gutter + selectable code column.
                    let width_digits = last_line.to_string().len().max(3);
                    let gutter_str: String = (0..lines.len())
                        .map(|i| format!("{:>width$}", first_line + i, width = width_digits))
                        .collect::<Vec<_>>()
                        .join("\n");

                    let highlight_term =
                        if app.show_content_bar && !app.content_query.trim().is_empty() {
                            Some(app.content_query.trim())
                        } else {
                            None
                        };
                    let code_job = build_code_block_job(
                        lines,
                        ext,
                        *first_line,
                        app.preview_focus_line,
                        highlight_term,
                        t,
                    );

                    let mut code_rect_opt: Option<Rect> = None;
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        ui.add(
                            egui::Label::new(
                                RichText::new(gutter_str)
                                    .font(mono_sm())
                                    .color(t.text_subtle),
                            )
                            .selectable(false)
                            .wrap_mode(egui::TextWrapMode::Extend),
                        );
                        let (sep_rect, _) = ui.allocate_exact_size(
                            Vec2::new(1.0, (lines.len() as f32 * (FONT_SM + 4.0)).max(18.0)),
                            Sense::hover(),
                        );
                        ui.painter().line_segment(
                            [sep_rect.left_top(), sep_rect.left_bottom()],
                            Stroke::new(1.0, t.border),
                        );
                        let c_resp = ui.add(
                            egui::Label::new(code_job)
                                .selectable(true)
                                .wrap_mode(egui::TextWrapMode::Extend),
                        );
                        code_rect_opt = Some(c_resp.rect);
                    });

                    // Auto-scroll to `focus_line` within the loaded code window
                    if app.preview_scroll_to_focus
                        && let (Some(target_line), Some(code_rect)) =
                            (app.preview_focus_line, code_rect_opt)
                    {
                        app.preview_scroll_to_focus = false;
                        if target_line >= *first_line && target_line <= last_line {
                            let total_lines = lines.len().max(1) as f32;
                            let row_h = (code_rect.height() / total_lines).max(14.0);
                            let rel_idx = (target_line - *first_line) as f32;
                            let y = code_rect.top() + rel_idx * row_h;
                            let target_rect = Rect::from_min_size(
                                Pos2::new(code_rect.left(), y),
                                Vec2::new(40.0, row_h),
                            );
                            ui.scroll_to_rect(target_rect, Some(Align::Center));
                        }
                    }
                }
            }
        });

    if close_preview {
        app.inspected_override = None;
        app.set_show_preview(false);
    }
    if let Some(dir) = drill_folder {
        app.execute_action(ctx, UiAction::SetScope(Some(dir)));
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
    if let Some(act) = action {
        app.execute_action(ctx, act);
    }
}

#[allow(clippy::too_many_arguments)]
fn render_folder_preview_body(
    ui: &mut egui::Ui,
    folder_path: &str,
    stats: Option<&zenfind_core::search::DirStats>,
    direct_dirs: &[String],
    direct_files: &[String],
    more_entries: bool,
    drill_folder: &mut Option<String>,
    t: Theme,
) {
    if let Some(st) = stats {
        ui.label(
            RichText::new(format!(
                "{} folders · {} files · {} logical size",
                format_count(st.total_dirs),
                format_count(st.total_files),
                format_bytes(st.total_bytes),
            ))
            .font(font_sm())
            .color(t.text_muted),
        );
        if !st.top_subdirs.is_empty() {
            ui.add_space(6.0);
            ui.label(
                RichText::new("Largest subfolders (click to scope)")
                    .font(font_sm())
                    .color(t.text_subtle),
            );
            ui.add_space(3.0);
            let max_b = st.top_subdirs.first().map(|s| s.bytes.max(1)).unwrap_or(1);
            for sub in st.top_subdirs.iter().take(6) {
                let row_w = ui.available_width().max(140.0);
                let (rect, resp) = ui.allocate_exact_size(Vec2::new(row_w, 20.0), Sense::click());
                if resp.hovered() {
                    ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                    ui.painter()
                        .rect_filled(rect, CornerRadius::same(4), t.row_hover);
                }
                let size_s = format_bytes(sub.bytes);
                let sz_galley = ui.painter().layout_no_wrap(size_s, font_sm(), t.text_muted);
                let metric_w = (sz_galley.size().x + 12.0).max(66.0);
                let track_right = rect.right() - metric_w;
                let frac = (sub.bytes as f32 / max_b as f32).clamp(0.02, 1.0);
                let bar_w =
                    ((row_w * 0.28).min((track_right - rect.left() - 90.0).max(16.0))) * frac;
                if track_right > rect.left() + 80.0 {
                    let bar_rect = Rect::from_min_max(
                        Pos2::new(track_right - bar_w, rect.top() + 4.0),
                        Pos2::new(track_right, rect.bottom() - 4.0),
                    );
                    ui.painter().rect_filled(
                        bar_rect,
                        CornerRadius::same(3),
                        Color32::from_rgba_unmultiplied(
                            t.accent.r(),
                            t.accent.g(),
                            t.accent.b(),
                            44,
                        ),
                    );
                }
                ui.painter().galley(
                    Pos2::new(
                        rect.right() - sz_galley.size().x - 4.0,
                        rect.center().y - sz_galley.size().y * 0.5,
                    ),
                    sz_galley,
                    t.text_muted,
                );
                let name_s = elide_filename_middle(&format!("{}/", sub.name), 24);
                let nm_galley = ui.painter().layout_no_wrap(name_s, font_sm(), t.text);
                ui.painter().galley(
                    Pos2::new(
                        rect.left() + 4.0,
                        rect.center().y - nm_galley.size().y * 0.5,
                    ),
                    nm_galley,
                    t.text,
                );
                if resp.clicked() {
                    let child = if folder_path == "/" {
                        format!("/{}", sub.name)
                    } else {
                        format!("{}/{}", folder_path.trim_end_matches('/'), sub.name)
                    };
                    *drill_folder = Some(child);
                }
            }
        }
        ui.add_space(8.0);
        ui.separator();
        ui.add_space(6.0);
    }

    if direct_dirs.is_empty() && direct_files.is_empty() {
        ui.label(
            RichText::new("Empty folder")
                .font(font_sm())
                .color(t.text_subtle),
        );
        return;
    }

    if more_entries {
        ui.label(
            RichText::new(format!(
                "First {} direct items shown:",
                direct_dirs.len() + direct_files.len()
            ))
            .font(font_sm())
            .color(t.text_subtle),
        );
        ui.add_space(4.0);
    }

    for d in direct_dirs {
        let r = ui.add(
            egui::Label::new(RichText::new(format!("{d}/")).font(mono_sm()).color(t.text))
                .sense(Sense::click()),
        );
        if r.hovered() {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        if r.clicked() {
            let child = if folder_path == "/" {
                format!("/{d}")
            } else {
                format!("{}/{}", folder_path.trim_end_matches('/'), d)
            };
            *drill_folder = Some(child);
        }
    }
    for f in direct_files {
        ui.add(
            egui::Label::new(RichText::new(f).font(mono_sm()).color(t.text_muted))
                .selectable(false),
        );
    }
}
