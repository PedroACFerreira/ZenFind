//! Instant zero-disk-I/O `Storage` lens (`DirStats` from `zenfind-core`):
//! - Ranks `By File Type` strictly by storage bytes descending.
//! - Separates proportional bar tracks from right-aligned metric numbers.
//! - Clicking a file in `Largest Individual Files` opens the Inspector right in `Storage`.
//! - Supports `Up` / `Down` / `Enter` / `Backspace` keyboard tree navigation.

use eframe::egui::{
    self, Align, Color32, CornerRadius, CursorIcon, Frame, Layout, Pos2, Rect, RichText, Sense,
    Stroke, Vec2,
};
use zenfind_core::search::{ExtStat, FileStat};
use zenfind_core::{format_bytes, format_count};

use crate::app::{Lens, UiAction, ZenFindApp};
use crate::theme::{font_lg, font_md, font_sm, mono_sm};
use crate::widgets::{action_button, elide_filename_middle, elide_path_start};

pub fn render_storage_lens(app: &mut ZenFindApp, ui: &mut egui::Ui, ctx: &egui::Context) {
    let t = app.theme;
    let current_root = app.effective_storage_root();

    let mut next_scope: Option<Option<String>> = None;
    let mut filter_ext: Option<String> = None;
    let mut pick_file: Option<FileStat> = None;

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(4.0, 4.0);
        let home_trimmed = app.home_prefix.trim_end_matches('/');
        let under_home = !home_trimmed.is_empty()
            && (current_root == home_trimmed
                || current_root
                    .strip_prefix(home_trimmed)
                    .is_some_and(|rest| rest.starts_with('/')));

        if under_home {
            let home_target = home_trimmed.to_string();
            if action_button(ui, "~", true, t)
                .on_hover_text("Inspect home folder")
                .clicked()
            {
                next_scope = Some(Some(home_target));
            }
            let rel = current_root
                .strip_prefix(home_trimmed)
                .unwrap_or("")
                .trim_matches('/');
            let mut accum = home_trimmed.to_string();
            for seg in rel.split('/').filter(|s| !s.is_empty()) {
                accum.push('/');
                accum.push_str(seg);
                ui.label(RichText::new("›").font(font_sm()).color(t.text_subtle));
                let target = accum.clone();
                if action_button(ui, seg, true, t).clicked() {
                    next_scope = Some(Some(target));
                }
            }
        } else {
            if action_button(ui, "/", true, t)
                .on_hover_text("Inspect whole indexed filesystem")
                .clicked()
            {
                next_scope = Some(Some("/".into()));
            }
            let segments: Vec<&str> = current_root
                .trim_matches('/')
                .split('/')
                .filter(|s| !s.is_empty())
                .collect();
            let mut accum = String::new();
            for seg in &segments {
                accum.push('/');
                accum.push_str(seg);
                ui.label(RichText::new("›").font(font_sm()).color(t.text_subtle));
                let target = accum.clone();
                if action_button(ui, seg, true, t).clicked() {
                    next_scope = Some(Some(target));
                }
            }
        }
        let can_step_up = if under_home {
            current_root != home_trimmed
        } else {
            current_root != "/"
        };
        if can_step_up && let Some(parent) = std::path::Path::new(&current_root).parent() {
            let p_str = parent.to_string_lossy().into_owned();
            ui.add_space(6.0);
            if action_button(ui, "Up", true, t)
                .on_hover_text("Step up to parent folder (Backspace)")
                .clicked()
            {
                next_scope = Some(Some(if p_str.is_empty() { "/".into() } else { p_str }));
            }
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(
                RichText::new("Logical file sizes from index")
                    .font(font_sm())
                    .color(t.text_subtle),
            );
        });
    });

    ui.add_space(6.0);

    if app.stats_loading && app.storage_stats.is_none() {
        ui.centered_and_justified(|ui| {
            ui.label(
                RichText::new("Computing storage breakdown…")
                    .font(font_md())
                    .color(t.text_muted),
            );
        });
        if let Some(sc) = next_scope {
            app.execute_action(ctx, UiAction::SetScope(sc));
        }
        return;
    }

    if let Some(ref err) = app.stats_error {
        Frame::new()
            .fill(t.status_warn_bg)
            .stroke(Stroke::new(1.0, t.status_warn))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(egui::Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.label(RichText::new(err).font(font_md()).color(t.status_warn));
            });
        if let Some(sc) = next_scope {
            app.execute_action(ctx, UiAction::SetScope(sc));
        }
        return;
    }

    let Some(st) = app.storage_stats.clone() else {
        ui.centered_and_justified(|ui| {
            ui.label(
                RichText::new("No storage statistics available yet.")
                    .font(font_md())
                    .color(t.text_muted),
            );
        });
        return;
    };

    if !st.top_subdirs.is_empty() && app.storage_cursor >= st.top_subdirs.len() {
        app.storage_cursor = st.top_subdirs.len() - 1;
    }

    // Sort extensions strictly by storage bytes descending!
    let mut sorted_exts: Vec<ExtStat> = st.top_extensions.clone();
    sorted_exts.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| b.files.cmp(&a.files)));

    // Summary Strip
    Frame::new()
        .fill(t.surface)
        .stroke(Stroke::new(1.0, t.border))
        .corner_radius(CornerRadius::same(7))
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format_bytes(st.total_bytes))
                        .font(font_lg())
                        .strong()
                        .color(t.text),
                );
                ui.label(RichText::new("·").font(font_md()).color(t.text_subtle));
                ui.label(
                    RichText::new(format!(
                        "{} files in {} folders",
                        format_count(st.total_files),
                        format_count(st.total_dirs)
                    ))
                    .font(font_md())
                    .color(t.text_muted),
                );
                ui.label(RichText::new("·").font(font_md()).color(t.text_subtle));
                ui.label(
                    RichText::new(format!(
                        "computed in {:.1} ms",
                        st.elapsed_us as f64 / 1000.0
                    ))
                    .font(font_sm())
                    .color(t.text_subtle),
                );
            });
        });

    ui.add_space(8.0);

    let total_bytes = st.total_bytes.max(1);
    let wide = ui.available_width() >= 720.0;
    let cursor_idx = app.storage_cursor;

    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if wide {
                ui.columns(2, |cols| {
                    render_subdirs_card(
                        &mut cols[0],
                        &st.path,
                        &st.top_subdirs,
                        cursor_idx,
                        total_bytes,
                        &mut next_scope,
                        t,
                    );
                    render_extensions_and_largest_card(
                        &mut cols[1],
                        &st.path,
                        &sorted_exts,
                        &st.largest_files,
                        total_bytes,
                        &mut filter_ext,
                        &mut pick_file,
                        t,
                    );
                });
            } else {
                render_subdirs_card(
                    ui,
                    &st.path,
                    &st.top_subdirs,
                    cursor_idx,
                    total_bytes,
                    &mut next_scope,
                    t,
                );
                ui.add_space(8.0);
                render_extensions_and_largest_card(
                    ui,
                    &st.path,
                    &sorted_exts,
                    &st.largest_files,
                    total_bytes,
                    &mut filter_ext,
                    &mut pick_file,
                    t,
                );
            }
        });

    let stats_base_path = st.path.clone();

    if let Some(sc) = next_scope {
        app.storage_cursor = 0;
        app.execute_action(ctx, UiAction::SetScope(sc));
    }
    if let Some(ext) = filter_ext {
        app.scope_dir = if stats_base_path == "/" {
            None
        } else {
            Some(stats_base_path)
        };
        app.inspected_override = None;
        app.category = crate::app::CategoryFilter::All;
        app.lens = Lens::Files;
        app.query = if ext == "(no ext)" {
            "!*.* file:".into()
        } else {
            format!("ext:{}", ext.trim_start_matches('.'))
        };
        app.files_sort_override = Some(zenfind_core::query::SortBy::SizeDesc);
        app.dispatch_search();
    }
    if let Some(f) = pick_file {
        app.inspect_storage_file(f);
    }
}

fn render_subdirs_card(
    ui: &mut egui::Ui,
    base_path: &str,
    subdirs: &[zenfind_core::search::SubdirStat],
    cursor_idx: usize,
    total_bytes: u64,
    next_scope: &mut Option<Option<String>>,
    t: crate::theme::Theme,
) {
    Frame::new()
        .fill(t.surface)
        .stroke(Stroke::new(1.0, t.border))
        .corner_radius(CornerRadius::same(7))
        .inner_margin(egui::Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.label(
                RichText::new("Largest Subfolders (click or Enter to drill in)")
                    .font(font_md())
                    .strong()
                    .color(t.text),
            );
            ui.add_space(6.0);
            if subdirs.is_empty() {
                ui.label(
                    RichText::new("No subfolders inside this directory.")
                        .font(font_sm())
                        .color(t.text_subtle),
                );
                return;
            }
            let max_sub = subdirs.first().map(|s| s.bytes.max(1)).unwrap_or(1);
            for (idx, sub) in subdirs.iter().enumerate() {
                let row_w = ui.available_width().max(180.0);
                let (rect, resp) = ui.allocate_exact_size(Vec2::new(row_w, 25.0), Sense::click());
                let is_kbd_sel = idx == cursor_idx;
                if resp.hovered() {
                    ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                    ui.painter()
                        .rect_filled(rect, CornerRadius::same(4), t.row_hover);
                } else if is_kbd_sel {
                    ui.painter()
                        .rect_filled(rect, CornerRadius::same(4), t.row_selected);
                }

                // Separate right-aligned metric column from proportional bar track
                let share = (sub.bytes as f64 / total_bytes as f64) * 100.0;
                let right_txt = format!("{}  ({share:.1}%)", format_bytes(sub.bytes));
                let rg = ui
                    .painter()
                    .layout_no_wrap(right_txt, font_sm(), t.text_muted);
                let metric_col_w = (rg.size().x + 14.0).max(118.0);
                ui.painter().galley(
                    Pos2::new(
                        rect.right() - rg.size().x - 6.0,
                        rect.center().y - rg.size().y * 0.5,
                    ),
                    rg,
                    t.text_muted,
                );

                let bar_right = rect.right() - metric_col_w;
                let bar_track_w = (row_w * 0.28).clamp(36.0, 120.0);
                let bar_left_limit = (bar_right - bar_track_w).max(rect.left() + 92.0);
                if bar_right > bar_left_limit + 8.0 {
                    let avail_bar = bar_right - bar_left_limit;
                    let bar_frac = (sub.bytes as f32 / max_sub as f32).clamp(0.02, 1.0);
                    let bar_bg = Rect::from_min_max(
                        Pos2::new(bar_left_limit, rect.center().y - 3.5),
                        Pos2::new(bar_right, rect.center().y + 3.5),
                    );
                    ui.painter().rect_filled(
                        bar_bg,
                        CornerRadius::same(3),
                        Color32::from_rgba_unmultiplied(
                            t.border.r(),
                            t.border.g(),
                            t.border.b(),
                            90,
                        ),
                    );
                    let bar_fill = Rect::from_min_max(
                        Pos2::new(bar_left_limit, rect.center().y - 3.5),
                        Pos2::new(bar_left_limit + avail_bar * bar_frac, rect.center().y + 3.5),
                    );
                    ui.painter().rect_filled(
                        bar_fill,
                        CornerRadius::same(3),
                        Color32::from_rgba_unmultiplied(
                            t.accent.r(),
                            t.accent.g(),
                            t.accent.b(),
                            185,
                        ),
                    );
                }

                let name_px_budget = (bar_left_limit - rect.left() - 14.0).max(76.0);
                let name_budget = (name_px_budget / 7.2).floor().max(10.0) as usize;
                let left_txt = elide_filename_middle(&format!("{}/", sub.name), name_budget);
                let lg = ui.painter().layout_no_wrap(left_txt, font_md(), t.text);
                ui.painter().galley(
                    Pos2::new(rect.left() + 6.0, rect.center().y - lg.size().y * 0.5),
                    lg,
                    t.text,
                );

                if resp
                    .on_hover_text(format!(
                        "{} files, {} folders — click to drill into {}",
                        format_count(sub.files),
                        format_count(sub.dirs),
                        sub.name
                    ))
                    .clicked()
                {
                    let child = if base_path == "/" {
                        format!("/{}", sub.name)
                    } else {
                        format!("{}/{}", base_path.trim_end_matches('/'), sub.name)
                    };
                    *next_scope = Some(Some(child));
                }
            }
        });
}

#[allow(clippy::too_many_arguments)]
fn render_extensions_and_largest_card(
    ui: &mut egui::Ui,
    base_path: &str,
    exts: &[ExtStat],
    largest: &[FileStat],
    total_bytes: u64,
    filter_ext: &mut Option<String>,
    pick_file: &mut Option<FileStat>,
    t: crate::theme::Theme,
) {
    Frame::new()
        .fill(t.surface)
        .stroke(Stroke::new(1.0, t.border))
        .corner_radius(CornerRadius::same(7))
        .inner_margin(egui::Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.label(
                RichText::new("By File Type (click to list files)")
                    .font(font_md())
                    .strong()
                    .color(t.text),
            );
            ui.add_space(6.0);
            let max_ext = exts.first().map(|e| e.bytes.max(1)).unwrap_or(1);
            for ex in exts.iter().take(8) {
                let row_w = ui.available_width().max(180.0);
                let (rect, resp) = ui.allocate_exact_size(Vec2::new(row_w, 22.0), Sense::click());
                if resp.hovered() {
                    ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                    ui.painter()
                        .rect_filled(rect, CornerRadius::same(4), t.row_hover);
                }
                let share = (ex.bytes as f64 / total_bytes as f64) * 100.0;
                let count_noun = if ex.files == 1 { "file" } else { "files" };
                let right_s = format!(
                    "{} · {} {count_noun} ({share:.1}%)",
                    format_bytes(ex.bytes),
                    format_count(ex.files)
                );
                let rg = ui
                    .painter()
                    .layout_no_wrap(right_s, font_sm(), t.text_muted);
                let metric_col_w = (rg.size().x + 14.0).max(145.0);
                ui.painter().galley(
                    Pos2::new(
                        rect.right() - rg.size().x - 6.0,
                        rect.center().y - rg.size().y * 0.5,
                    ),
                    rg,
                    t.text_muted,
                );

                // Dedicated non-overlapping bar track!
                let bar_right = rect.right() - metric_col_w;
                let bar_track_w = (row_w * 0.24).clamp(32.0, 105.0);
                let bar_left_limit = (bar_right - bar_track_w).max(rect.left() + 84.0);
                if bar_right > bar_left_limit + 8.0 {
                    let avail_bar = bar_right - bar_left_limit;
                    let frac = (ex.bytes as f32 / max_ext as f32).clamp(0.02, 1.0);
                    let bar_bg = Rect::from_min_max(
                        Pos2::new(bar_left_limit, rect.center().y - 3.0),
                        Pos2::new(bar_right, rect.center().y + 3.0),
                    );
                    ui.painter().rect_filled(
                        bar_bg,
                        CornerRadius::same(3),
                        Color32::from_rgba_unmultiplied(
                            t.border.r(),
                            t.border.g(),
                            t.border.b(),
                            90,
                        ),
                    );
                    let bar_fill = Rect::from_min_max(
                        Pos2::new(bar_left_limit, rect.center().y - 3.0),
                        Pos2::new(bar_left_limit + avail_bar * frac, rect.center().y + 3.0),
                    );
                    ui.painter().rect_filled(
                        bar_fill,
                        CornerRadius::same(3),
                        Color32::from_rgba_unmultiplied(
                            t.accent.r(),
                            t.accent.g(),
                            t.accent.b(),
                            165,
                        ),
                    );
                }

                let lbl = if ex.ext.is_empty() || ex.ext == "(none)" || ex.ext == "(no ext)" {
                    "(no ext)".to_string()
                } else if ex.ext.starts_with('.') {
                    ex.ext.clone()
                } else {
                    format!(".{}", ex.ext)
                };
                let lg = ui.painter().layout_no_wrap(lbl.clone(), mono_sm(), t.text);
                ui.painter().galley(
                    Pos2::new(rect.left() + 6.0, rect.center().y - lg.size().y * 0.5),
                    lg,
                    t.text,
                );
                if resp.clicked() {
                    *filter_ext = Some(lbl);
                }
            }

            if !largest.is_empty() {
                ui.add_space(10.0);
                ui.separator();
                ui.add_space(6.0);
                ui.label(
                    RichText::new("Largest Individual Files (click to inspect)")
                        .font(font_md())
                        .strong()
                        .color(t.text),
                );
                ui.add_space(4.0);
                let clean_base = base_path.trim_end_matches('/');
                for f in largest.iter().take(7) {
                    let row_w = ui.available_width().max(180.0);
                    let (rect, resp) =
                        ui.allocate_exact_size(Vec2::new(row_w, 22.0), Sense::click());
                    if resp.hovered() {
                        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                        ui.painter()
                            .rect_filled(rect, CornerRadius::same(4), t.row_hover);
                    }
                    let sz_g =
                        ui.painter()
                            .layout_no_wrap(format_bytes(f.size), font_sm(), t.text_muted);
                    ui.painter().galley(
                        Pos2::new(
                            rect.right() - sz_g.size().x - 6.0,
                            rect.center().y - sz_g.size().y * 0.5,
                        ),
                        sz_g.clone(),
                        t.text_muted,
                    );
                    let rel = f
                        .path
                        .strip_prefix(clean_base)
                        .and_then(|r| r.strip_prefix('/'))
                        .unwrap_or(&f.path);
                    let max_c = ((row_w - sz_g.size().x - 20.0) / 7.0).floor().max(14.0) as usize;
                    let disp = elide_path_start(rel, max_c);
                    let fg = ui.painter().layout_no_wrap(disp, font_sm(), t.text);
                    ui.painter().galley(
                        Pos2::new(rect.left() + 6.0, rect.center().y - fg.size().y * 0.5),
                        fg,
                        t.text,
                    );
                    if resp.on_hover_text("Click to open file inspector").clicked() {
                        *pick_file = Some(f.clone());
                    }
                }
            }
        });
}
