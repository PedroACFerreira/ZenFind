//! Reusable UI primitives: buttons, pills, vector icons, table headers, and smart path elision.
//! Zero emoji, screen-reader labeled, zero focus traps in table rows, and reserved icon alignment.

use std::path::Path;

use eframe::egui::{
    self, Color32, CornerRadius, CursorIcon, Pos2, Rect, Response, Sense, Stroke, Vec2,
    text::LayoutJob,
};
use zenfind_core::query::SortBy;
use zenfind_core::search::SearchHit;

use crate::theme::{FONT_MD, Theme, font_md, font_sm};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PillStyle {
    /// Calm elevated neutral state for toggled controls (`Preview`, `Inside files`, `All`, `Files`).
    NeutralSelected,
    /// Warm-amber accent strictly for active search-narrowing departures.
    AccentActive,
    /// Inactive button / pill.
    Inactive,
}

pub fn paint_button(
    ui: &mut egui::Ui,
    label: &str,
    style: PillStyle,
    enabled: bool,
    trailing_chevron: bool,
    badge: Option<usize>,
    t: Theme,
) -> Response {
    let font = font_sm();
    let full_label = match badge.filter(|&n| n > 0) {
        Some(n) => format!("{label} ({n})"),
        None => label.to_string(),
    };
    let a11y_label = full_label.clone();
    let galley = ui
        .painter()
        .layout_no_wrap(full_label, font, Color32::PLACEHOLDER);
    let pad_x = 9.0;
    let chevron_w = if trailing_chevron { 12.0 } else { 0.0 };
    let desired = Vec2::new((galley.size().x + pad_x * 2.0 + chevron_w).max(26.0), 25.0);
    let (rect, resp) = ui.allocate_exact_size(
        desired,
        if enabled {
            Sense::click()
        } else {
            Sense::hover()
        },
    );

    let is_selected = matches!(style, PillStyle::AccentActive | PillStyle::NeutralSelected);
    resp.widget_info(move || {
        egui::WidgetInfo::selected(egui::Role::Button, enabled, is_selected, &a11y_label)
    });

    let hovered = enabled && resp.hovered();
    let pressed = enabled && resp.is_pointer_button_down_on();

    if resp.hovered() {
        ui.ctx().set_cursor_icon(if enabled {
            CursorIcon::PointingHand
        } else {
            CursorIcon::NotAllowed
        });
    }

    let (fill, border, text_color) = if !enabled {
        (t.surface_alt, t.border, t.text_subtle)
    } else {
        match style {
            PillStyle::AccentActive => {
                if pressed {
                    (t.accent_bg, t.accent, t.text)
                } else if hovered {
                    (t.accent_bg_hover, t.accent, t.accent)
                } else {
                    (t.accent_bg, t.accent, t.accent)
                }
            }
            PillStyle::NeutralSelected => {
                if pressed || hovered {
                    (t.btn_active, t.border_strong, t.text)
                } else {
                    (t.btn_hover, t.border_strong, t.text)
                }
            }
            PillStyle::Inactive => {
                if pressed {
                    (t.btn_active, t.accent, t.text)
                } else if hovered {
                    (t.btn_hover, t.border_strong, t.text)
                } else {
                    (t.surface_alt, t.border, t.text_muted)
                }
            }
        }
    };

    let stroke_w = if resp.has_focus() { 1.8 } else { 1.0 };
    let stroke_col = if resp.has_focus() { t.accent } else { border };
    ui.painter().rect(
        rect,
        CornerRadius::same(6),
        fill,
        Stroke::new(stroke_w, stroke_col),
        egui::StrokeKind::Inside,
    );

    let text_x = rect.left() + (rect.width() - chevron_w - galley.size().x) * 0.5;
    let text_y = rect.center().y - galley.size().y * 0.5;
    ui.painter()
        .galley(Pos2::new(text_x, text_y), galley, text_color);

    if trailing_chevron {
        draw_chevron(
            ui.painter(),
            Pos2::new(rect.right() - 10.5, rect.center().y),
            true,
            text_color,
        );
    }

    resp
}

pub fn filter_pill(
    ui: &mut egui::Ui,
    label: &str,
    active: bool,
    neutral_when_active: bool,
    t: Theme,
) -> Response {
    let style = if !active {
        PillStyle::Inactive
    } else if neutral_when_active {
        PillStyle::NeutralSelected
    } else {
        PillStyle::AccentActive
    };
    paint_button(ui, label, style, true, false, None, t)
}

pub fn action_button(ui: &mut egui::Ui, label: &str, enabled: bool, t: Theme) -> Response {
    paint_button(ui, label, PillStyle::Inactive, enabled, false, None, t)
}

pub fn menu_button(
    ui: &mut egui::Ui,
    label: &str,
    active_count: usize,
    show_count_badge: bool,
    t: Theme,
) -> Response {
    let style = if active_count > 0 {
        PillStyle::AccentActive
    } else {
        PillStyle::Inactive
    };
    let badge = show_count_badge.then_some(active_count);
    paint_button(ui, label, style, true, true, badge, t)
}

/// Consistent vector `×` icon button used across Search clear, Scope chip, Preview close, Toasts, and Modals.
pub fn icon_close_button(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash,
    tip: &str,
    t: Theme,
) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(22.0), Sense::click());
    let _ = id_salt;
    let a11y = tip.to_string();
    resp.widget_info(move || egui::WidgetInfo::labeled(egui::Role::Button, true, &a11y));
    if resp.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        ui.painter()
            .rect_filled(rect, CornerRadius::same(5), t.btn_hover);
    }
    if resp.has_focus() {
        ui.painter().rect_stroke(
            rect,
            CornerRadius::same(5),
            Stroke::new(1.5, t.accent),
            egui::StrokeKind::Inside,
        );
    }
    draw_cross(
        ui.painter(),
        rect.center(),
        3.6,
        if resp.hovered() { t.text } else { t.text_muted },
    );
    resp.on_hover_text(tip)
}

pub fn draw_cross(painter: &egui::Painter, center: Pos2, r: f32, color: Color32) {
    let s = Stroke::new(1.5, color);
    painter.line_segment([center + Vec2::new(-r, -r), center + Vec2::new(r, r)], s);
    painter.line_segment([center + Vec2::new(r, -r), center + Vec2::new(-r, r)], s);
}

pub fn draw_chevron(painter: &egui::Painter, center: Pos2, down: bool, color: Color32) {
    let s = Stroke::new(1.4, color);
    let dy = if down { 2.0 } else { -2.0 };
    let top_y = center.y - dy * 0.6;
    let tip_y = center.y + dy * 0.8;
    painter.line_segment(
        [Pos2::new(center.x - 3.2, top_y), Pos2::new(center.x, tip_y)],
        s,
    );
    painter.line_segment(
        [Pos2::new(center.x, tip_y), Pos2::new(center.x + 3.2, top_y)],
        s,
    );
}

/// Draws a fixed-width `15x13` neutral vector icon for every row so folders and files align to the exact pixel.
pub fn draw_entry_icon(ui: &mut egui::Ui, is_dir: bool, is_symlink: bool, t: Theme) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(15.0, 13.0), Sense::hover());
    let p = ui.painter();
    let col = t.text_muted;
    let s = Stroke::new(1.15, col);
    if is_dir {
        let tab = Rect::from_min_max(
            Pos2::new(rect.left() + 0.5, rect.top() + 1.0),
            Pos2::new(rect.left() + 6.5, rect.top() + 3.5),
        );
        let body = Rect::from_min_max(
            Pos2::new(rect.left() + 0.5, rect.top() + 3.0),
            Pos2::new(rect.right() - 1.5, rect.bottom() - 1.0),
        );
        p.rect_stroke(tab, CornerRadius::same(1), s, egui::StrokeKind::Inside);
        p.rect_stroke(body, CornerRadius::same(2), s, egui::StrokeKind::Inside);
    } else {
        let doc = Rect::from_min_max(
            Pos2::new(rect.left() + 2.0, rect.top() + 0.5),
            Pos2::new(rect.right() - 3.0, rect.bottom() - 0.5),
        );
        p.rect_stroke(doc, CornerRadius::same(1), s, egui::StrokeKind::Inside);
        if is_symlink {
            let c = doc.center();
            p.line_segment([c + Vec2::new(-2.0, 1.5), c + Vec2::new(2.0, -1.5)], s);
        }
    }
}

pub fn sort_header(
    ui: &mut egui::Ui,
    title: &str,
    current: SortBy,
    primary: SortBy,
    secondary: SortBy,
    align_right: bool,
    t: Theme,
) -> bool {
    let dir = if current == primary {
        Some(true)
    } else if current == secondary && primary != secondary {
        Some(false)
    } else {
        None
    };

    let avail = ui.available_size();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(avail.x.max(36.0), 26.0), Sense::click());
    let a11y = format!("Sort by {title}");
    resp.widget_info(move || egui::WidgetInfo::labeled(egui::Role::Button, true, &a11y));

    if resp.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        ui.painter()
            .rect_filled(rect, CornerRadius::same(4), t.row_hover);
    }

    let color = if dir.is_some() {
        t.accent
    } else if resp.hovered() {
        t.text
    } else {
        t.text_muted
    };
    let galley = ui
        .painter()
        .layout_no_wrap(title.to_string(), font_sm(), color);
    let chev_space = if dir.is_some() { 12.0 } else { 0.0 };
    // Exact left/right alignment matching cell contents.
    let text_x = if align_right {
        rect.right() - galley.size().x - chev_space
    } else {
        rect.left()
    };
    let text_y = rect.center().y - galley.size().y * 0.5;
    ui.painter()
        .galley(Pos2::new(text_x, text_y), galley.clone(), color);

    if let Some(down) = dir {
        draw_chevron(
            ui.painter(),
            Pos2::new(text_x + galley.size().x + 7.0, rect.center().y),
            down,
            t.accent,
        );
    }

    let tip = match dir {
        Some(true) => format!("{title} (click to reverse sort)"),
        Some(false) => format!("{title} (click to return to relevance order)"),
        None => format!("Sort by {title}"),
    };
    resp.on_hover_text(tip).clicked()
}

pub fn cycle_sort(current: SortBy, primary: SortBy, secondary: SortBy) -> SortBy {
    if current == primary {
        secondary
    } else if current == secondary {
        SortBy::Relevance
    } else {
        primary
    }
}

/// Normalizes root-folder names: index root entries carry their mount/root path in `hit.name`,
/// so collapse `$HOME` to `~` and other root paths to their leaf name (or `/`).
pub fn clean_entry_name<'a>(hit: &'a SearchHit, home_prefix: &str) -> std::borrow::Cow<'a, str> {
    if !hit.name.starts_with('/') {
        return std::borrow::Cow::Borrowed(&hit.name);
    }
    let trimmed_home = home_prefix.trim_end_matches('/');
    if !trimmed_home.is_empty() && hit.path.trim_end_matches('/') == trimmed_home {
        return std::borrow::Cow::Borrowed("~");
    }
    if hit.path == "/" {
        return std::borrow::Cow::Borrowed("/");
    }
    if let Some(leaf) = Path::new(&hit.name).file_name().and_then(|s| s.to_str())
        && !leaf.is_empty()
    {
        return std::borrow::Cow::Owned(leaf.to_string());
    }
    std::borrow::Cow::Borrowed(&hit.name)
}

pub fn build_highlighted_name(hit: &SearchHit, home_prefix: &str, t: Theme) -> LayoutJob {
    let shown = clean_entry_name(hit, home_prefix);
    let mut job = LayoutJob::default();
    job.wrap.max_rows = 1;
    job.wrap.break_anywhere = true;
    let base_fmt = egui::TextFormat {
        font_id: font_md(),
        color: t.text,
        ..Default::default()
    };
    if shown.as_ref() == hit.name
        && let (Some(s), Some(e)) = (hit.match_start, hit.match_end)
    {
        let (s, e) = (
            (s as usize).min(hit.name.len()),
            (e as usize).min(hit.name.len()),
        );
        if s < e && hit.name.is_char_boundary(s) && hit.name.is_char_boundary(e) {
            if s > 0 {
                job.append(&hit.name[..s], 0.0, base_fmt.clone());
            }
            job.append(
                &hit.name[s..e],
                0.0,
                egui::TextFormat {
                    font_id: eframe::egui::FontId::proportional(FONT_MD),
                    color: t.accent,
                    background: t.accent_bg,
                    ..Default::default()
                },
            );
            if e < hit.name.len() {
                job.append(&hit.name[e..], 0.0, base_fmt);
            }
            return job;
        }
    }
    job.append(shown.as_ref(), 0.0, base_fmt);
    job
}

/// Truncates a long filename in the middle so the extension remains visible, never panicking on UTF-8.
pub fn elide_filename_middle(name: &str, max_chars: usize) -> String {
    let chars: Vec<char> = name.chars().collect();
    if chars.len() <= max_chars || max_chars < 10 {
        return name.to_string();
    }
    let tail_len = (max_chars / 3).clamp(5, 14);
    let head_len = max_chars.saturating_sub(tail_len + 1);
    let head: String = chars[..head_len].iter().collect();
    let tail: String = chars[chars.len() - tail_len..].iter().collect();
    format!("{head}…{tail}")
}

/// Shortens folder paths relative to an active scope, or from the start (`…/crates/zenfind-core/src`)
/// so the distinguishing leaf folders are always visible.
pub fn format_folder_column(
    parent: &str,
    home_prefix: &str,
    scope_dir: Option<&str>,
    max_chars: usize,
) -> String {
    if parent.is_empty() {
        return "-".into();
    }
    if let Some(sc) = scope_dir {
        let clean = sc.trim_end_matches('/');
        if parent == clean || (clean.is_empty() && parent == "/") {
            return ".".into();
        }
        if let Some(rel) = parent.strip_prefix(clean).and_then(|r| r.strip_prefix('/')) {
            return elide_path_start(rel, max_chars);
        }
    }
    let home_trimmed = home_prefix.trim_end_matches('/');
    let tilde = if !home_trimmed.is_empty()
        && let Some(rest) = parent.strip_prefix(home_trimmed)
    {
        if rest.is_empty() {
            "~".to_string()
        } else if rest.starts_with('/') {
            format!("~{rest}")
        } else {
            parent.to_string()
        }
    } else {
        parent.to_string()
    };
    elide_path_start(&tilde, max_chars)
}

pub fn elide_path_start(path: &str, max_chars: usize) -> String {
    let chars: Vec<char> = path.chars().collect();
    if chars.len() <= max_chars || max_chars < 12 {
        return path.to_string();
    }
    let keep = max_chars.saturating_sub(1);
    let tail: String = chars[chars.len() - keep..].iter().collect();
    if let Some(slash) = tail.find('/')
        && slash + 4 < tail.len()
    {
        return format!("…{}", &tail[slash..]);
    }
    format!("…{tail}")
}
