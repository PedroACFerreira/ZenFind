//! Instant zero-disk-I/O `Storage` lens (`DirStats` borrowed directly from `ZenFindApp`):
//! - Zero per-frame `DirStats` cloning or `Vec<ExtStat>` sorting (`top_extensions` sorted once on arrival).
//! - Separates proportional bar tracks from right-aligned metric numbers.
//! - Clicking a file in `Largest Individual Files` opens the Inspector right in `Storage`.
//! - Supports `Up` / `Down` / `Enter` / `Backspace` keyboard tree navigation.

use eframe::egui::{self, Align, Layout, RichText, Sense, Vec2};
use zenfind_core::format_bytes;
use zenfind_core::search::{DirStats, FileStat};

use crate::app::{Lens, UiAction, ZenFindApp};
use crate::theme::{Theme, font_lg, font_md, font_sm, mono_sm};
use crate::widgets::{
    action_button, allocate_interactive_row, count_label, drag_started_past_threshold,
    elide_path_start, join_child_path, paint_bar_metric_row, paint_row_text, path_leaf_or,
    surface_card, warn_banner,
};

pub fn render_storage_lens(app: &mut ZenFindApp, ui: &mut egui::Ui, ctx: &egui::Context) {
    let t = app.theme;
    let current_root = app.effective_storage_root();

    let mut next_scope: Option<Option<String>> = None;
    let mut filter_ext: Option<String> = None;
    let mut pick_file: Option<FileStat> = None;
    let mut drag_item: Option<(String, String, bool)> = None;

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(4.0, 4.0);
        let home_trimmed = app.home_prefix.trim_end_matches('/');
        let under_home = app.is_under_home(&current_root);

        let (root_lbl, root_tip, root_target, rel_str, mut accum) = if under_home {
            (
                "~",
                "Inspect home folder",
                home_trimmed.to_string(),
                current_root.strip_prefix(home_trimmed).unwrap_or(""),
                home_trimmed.to_string(),
            )
        } else {
            (
                "/",
                "Inspect whole indexed filesystem",
                "/".to_string(),
                current_root.as_str(),
                String::new(),
            )
        };
        if action_button(ui, root_lbl, true, t)
            .on_hover_text(root_tip)
            .clicked()
        {
            next_scope = Some(Some(root_target));
        }
        for seg in rel_str
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
        {
            accum.push('/');
            accum.push_str(seg);
            ui.label(RichText::new("›").font(font_sm()).color(t.text_subtle));
            if action_button(ui, seg, true, t).clicked() {
                next_scope = Some(Some(accum.clone()));
            }
        }

        if let Some(parent_dir) = app.storage_parent_dir() {
            ui.add_space(6.0);
            if action_button(ui, "Up", true, t)
                .on_hover_text("Step up to parent folder (Backspace)")
                .clicked()
            {
                next_scope = Some(Some(parent_dir));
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
        warn_banner(ui, err, font_md(), 12, 8, t);
        if let Some(sc) = next_scope {
            app.execute_action(ctx, UiAction::SetScope(sc));
        }
        return;
    }

    let subdir_count = app
        .storage_stats
        .as_ref()
        .map_or(0, |s| s.top_subdirs.len());
    if subdir_count > 0 && app.storage_cursor >= subdir_count {
        app.storage_cursor = subdir_count - 1;
    }
    let cursor_idx = app.storage_cursor;
    let scroll_to_cursor = std::mem::take(&mut app.storage_scroll_to_cursor);

    let stats_base_path: Option<String> = {
        let Some(st) = app.storage_stats.as_ref() else {
            ui.centered_and_justified(|ui| {
                ui.label(
                    RichText::new("No storage statistics available yet.")
                        .font(font_md())
                        .color(t.text_muted),
                );
            });
            if let Some(sc) = next_scope {
                app.execute_action(ctx, UiAction::SetScope(sc));
            }
            return;
        };

        let refreshing = app.stats_loading;
        let metric_alpha = if refreshing { 0.55 } else { 1.0 };

        surface_card(t, 7, 12, 8).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format_bytes(st.total_bytes))
                        .font(font_lg())
                        .strong()
                        .color(t.text.gamma_multiply(metric_alpha)),
                );
                ui.label(RichText::new("·").font(font_md()).color(t.text_subtle));
                ui.label(
                    RichText::new(format!(
                        "{} in {}",
                        count_label(st.total_files, "file"),
                        count_label(st.total_dirs, "folder")
                    ))
                    .font(font_md())
                    .color(t.text_muted.gamma_multiply(metric_alpha)),
                );
                ui.label(RichText::new("·").font(font_md()).color(t.text_subtle));
                if refreshing {
                    ui.label(
                        RichText::new("Refreshing folder…")
                            .font(font_sm())
                            .color(t.accent),
                    );
                } else {
                    let scope_note = if app.skip_ignored {
                        "Skipping build & cache folders"
                    } else {
                        "Including build & cache folders"
                    };
                    ui.label(
                        RichText::new(scope_note)
                            .font(font_sm())
                            .color(t.text_subtle),
                    );
                }
            });
        });

        ui.add_space(8.0);

        let wide = ui.available_width() >= 720.0;
        let mut cards = StorageCards {
            st,
            cursor_idx,
            scroll_to_cursor,
            total_bytes: st.total_bytes.max(1),
            next_scope: &mut next_scope,
            filter_ext: &mut filter_ext,
            pick_file: &mut pick_file,
            drag_item: &mut drag_item,
            t,
        };

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if refreshing {
                    ui.multiply_opacity(0.6);
                }
                if wide {
                    ui.columns(2, |cols| {
                        cards.render_subdirs(&mut cols[0]);
                        cards.render_exts_and_largest(&mut cols[1]);
                    });
                } else {
                    cards.render_subdirs(ui);
                    ui.add_space(8.0);
                    cards.render_exts_and_largest(ui);
                }
            });

        filter_ext.is_some().then(|| st.path.clone())
    };

    if let Some(sc) = next_scope {
        app.storage_cursor = 0;
        app.execute_action(ctx, UiAction::SetScope(sc));
    }
    if let (Some(ext), Some(base_path)) = (filter_ext, stats_base_path) {
        app.change_scope_with_history((base_path != "/").then_some(base_path));
        app.inspected_override = None;
        app.modes = zenfind_core::query::QueryModes::default();
        app.category = crate::app::CategoryFilter::All;
        app.lens = Lens::Files;
        app.query = if ext == "(no ext)" {
            "<!*.* | regex:^\\.[^.]+$> file:".into()
        } else {
            format!("ext:{}", ext.trim_start_matches('.'))
        };
        app.files_sort_override = Some(zenfind_core::query::SortBy::SizeDesc);
        app.dispatch_search();
    }
    if let Some(f) = pick_file {
        app.inspect_storage_file(f);
    }
    if let Some((path, badge, is_dir)) = drag_item {
        app.start_os_file_drag(ctx, vec![path], badge, is_dir);
    }
}

struct StorageCards<'a> {
    st: &'a DirStats,
    cursor_idx: usize,
    scroll_to_cursor: bool,
    total_bytes: u64,
    next_scope: &'a mut Option<Option<String>>,
    filter_ext: &'a mut Option<String>,
    pick_file: &'a mut Option<FileStat>,
    drag_item: &'a mut Option<(String, String, bool)>,
    t: Theme,
}

impl StorageCards<'_> {
    fn render_subdirs(&mut self, ui: &mut egui::Ui) {
        let t = self.t;
        surface_card(t, 7, 12, 10).show(ui, |ui| {
            ui.label(
                RichText::new("Largest Subfolders (click or Enter to drill in)")
                    .font(font_md())
                    .strong()
                    .color(t.text),
            );
            ui.add_space(6.0);
            if self.st.top_subdirs.is_empty() {
                ui.label(
                    RichText::new("No subfolders inside this directory.")
                        .font(font_sm())
                        .color(t.text_subtle),
                );
                return;
            }
            for (idx, sub) in self.st.top_subdirs.iter().enumerate() {
                let share = (sub.bytes as f64 / self.total_bytes as f64) * 100.0;
                let bar_frac = (sub.bytes as f32 / self.total_bytes as f32).clamp(0.0, 1.0);
                let left = format!("{}/", sub.name);
                let resp = paint_bar_metric_row(
                    ui,
                    25.0,
                    Sense::click_and_drag(),
                    idx == self.cursor_idx,
                    self.scroll_to_cursor,
                    &left,
                    true,
                    font_md(),
                    format!("{}  ({share:.1}%)", format_bytes(sub.bytes)),
                    118.0,
                    bar_frac,
                    0.28,
                    3.5,
                    185,
                    true,
                    t,
                );
                let child = join_child_path(&self.st.path, &sub.name);
                if drag_started_past_threshold(ui.ctx(), &resp, 6.0) {
                    *self.drag_item = Some((child.clone(), sub.name.clone(), true));
                }
                if resp
                    .on_hover_text(format!(
                        "{}, {} — click to drill into {} · drag to drop folder",
                        count_label(sub.files, "file"),
                        count_label(sub.dirs, "folder"),
                        sub.name
                    ))
                    .clicked()
                {
                    *self.next_scope = Some(Some(child));
                }
            }
        });
    }

    fn render_exts_and_largest(&mut self, ui: &mut egui::Ui) {
        let t = self.t;
        surface_card(t, 7, 12, 10).show(ui, |ui| {
            ui.label(
                RichText::new("By File Type (click to list files)")
                    .font(font_md())
                    .strong()
                    .color(t.text),
            );
            ui.add_space(6.0);
            for ex in self.st.top_extensions.iter().take(8) {
                let share = (ex.bytes as f64 / self.total_bytes as f64) * 100.0;
                let bar_frac = (ex.bytes as f32 / self.total_bytes as f32).clamp(0.0, 1.0);
                let lbl = if ex.ext.is_empty() || ex.ext == "(none)" || ex.ext == "(no ext)" {
                    "(no ext)".to_string()
                } else if ex.ext.starts_with('.') {
                    ex.ext.clone()
                } else {
                    format!(".{}", ex.ext)
                };
                let resp = paint_bar_metric_row(
                    ui,
                    22.0,
                    Sense::click(),
                    false,
                    false,
                    &lbl,
                    false,
                    mono_sm(),
                    format!(
                        "{} · {} ({share:.1}%)",
                        format_bytes(ex.bytes),
                        count_label(ex.files, "file")
                    ),
                    145.0,
                    bar_frac,
                    0.24,
                    3.0,
                    165,
                    true,
                    t,
                );
                if resp.clicked() {
                    *self.filter_ext = Some(lbl);
                }
            }

            if !self.st.largest_files.is_empty() {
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
                let clean_base = self.st.path.trim_end_matches('/');
                for f in self.st.largest_files.iter().take(7) {
                    let row_w = ui.available_width().max(180.0);
                    let (rect, resp) = allocate_interactive_row(
                        ui,
                        row_w,
                        22.0,
                        4,
                        false,
                        false,
                        Sense::click_and_drag(),
                        t,
                    );
                    let sz_w = paint_row_text(
                        ui,
                        rect.right() - 6.0,
                        rect.center().y,
                        true,
                        format_bytes(f.size),
                        font_sm(),
                        t.text_muted,
                    );
                    let rel = f
                        .path
                        .strip_prefix(clean_base)
                        .and_then(|r| r.strip_prefix('/'))
                        .unwrap_or(&f.path);
                    let max_c = ((row_w - sz_w - 20.0) / 7.0).floor().max(14.0) as usize;
                    paint_row_text(
                        ui,
                        rect.left() + 6.0,
                        rect.center().y,
                        false,
                        elide_path_start(rel, max_c),
                        font_sm(),
                        t.text,
                    );
                    if drag_started_past_threshold(ui.ctx(), &resp, 6.0) {
                        let name = path_leaf_or(&f.path, &f.path).to_string();
                        *self.drag_item = Some((f.path.clone(), name, false));
                    }
                    if resp
                        .on_hover_text("Click to inspect · Drag to drop into Slack or folder")
                        .clicked()
                    {
                        *self.pick_file = Some(f.clone());
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use zenfind_core::TestScratchDir;
    use zenfind_core::index::build_and_write_index;
    use zenfind_core::query::ParsedQuery;
    use zenfind_core::scanner::scan_roots;
    use zenfind_core::search::{SearchOptions, execute_mmap_search};

    #[test]
    fn no_ext_storage_query_includes_extensionless_dotfiles_and_excludes_folders() {
        let scratch = TestScratchDir::new("zf-ui-storage", "no-ext");
        let root = scratch.join("repo");
        fs::create_dir_all(root.join("nodot_dir")).unwrap();
        fs::create_dir_all(root.join(".hidden_dir")).unwrap();
        for name in [
            "Makefile",
            "LICENSE",
            ".gitignore",
            ".bashrc",
            "main.rs",
            ".eslintrc.json",
        ] {
            fs::write(root.join(name), b"x").unwrap();
        }
        let idx_path = scratch.join("test.zfn");
        let scanned = scan_roots(std::slice::from_ref(&root), &[], None).unwrap();
        let idx = build_and_write_index(scanned, &idx_path).unwrap();
        let pq = ParsedQuery::parse("<!*.* | regex:^\\.[^.]+$> file:");
        assert!(pq.error.is_none(), "query error: {:?}", pq.error);
        let res = execute_mmap_search(
            &idx,
            &pq,
            &SearchOptions {
                limit: 50,
                include_hidden: true,
                skip_ignored: false,
                ..SearchOptions::default()
            },
        );
        let mut names: Vec<String> = res
            .hits
            .iter()
            .map(|h| {
                std::path::Path::new(&h.path)
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        assert_eq!(names, [".bashrc", ".gitignore", "LICENSE", "Makefile"]);
    }
}
