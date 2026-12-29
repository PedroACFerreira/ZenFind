//! Reusable UI primitives: buttons, pills, vector icons, table headers, popup menus,
//! proportional metric bars, and zero-allocation UTF-8 path/filename elision.

use std::borrow::Cow;
use std::path::Path;

use eframe::egui::{
    self, Color32, CornerRadius, CursorIcon, FontId, Frame, Margin, Pos2, Rect, Response, RichText,
    Sense, Stroke, Vec2, text::LayoutJob,
};
use zenfind_core::format_count;
use zenfind_core::query::SortBy;
use zenfind_core::search::SearchHit;

use crate::theme::{FONT_MD, Theme, font_md, font_sm, mono_sm};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PillStyle {
    /// Calm elevated neutral state for toggled controls (`Preview`, `Inside files`, `All`, `Files`).
    NeutralSelected,
    /// Warm-amber accent strictly for active search-narrowing departures.
    AccentActive,
    /// Inactive button / pill.
    Inactive,
}

pub fn surface_card(t: Theme, corner: u8, margin_x: i8, margin_y: i8) -> Frame {
    Frame::new()
        .fill(t.surface)
        .stroke(Stroke::new(1.0, t.border))
        .corner_radius(CornerRadius::same(corner))
        .inner_margin(Margin::symmetric(margin_x, margin_y))
}

pub fn warn_banner(
    ui: &mut egui::Ui,
    text: &str,
    font: FontId,
    margin_x: i8,
    margin_y: i8,
    t: Theme,
) {
    Frame::new()
        .fill(t.status_warn_bg)
        .stroke(Stroke::new(1.0, t.status_warn))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(margin_x, margin_y))
        .show(ui, |ui| {
            ui.label(RichText::new(text).font(font).color(t.status_warn));
        });
}

#[allow(clippy::too_many_arguments)]
pub fn allocate_interactive_row(
    ui: &mut egui::Ui,
    width: f32,
    height: f32,
    corner: u8,
    selected: bool,
    scroll_into_view: bool,
    sense: Sense,
    t: Theme,
) -> (Rect, Response) {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), sense);
    resp.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::ListItem, true, selected, String::new())
    });
    if selected && scroll_into_view {
        ui.scroll_to_rect(rect, None);
    }
    if resp.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    let fill = if selected {
        Some(t.row_selected)
    } else if resp.hovered() {
        Some(t.row_hover)
    } else {
        None
    };
    if let Some(bg) = fill {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(corner), bg);
    }
    (rect, resp)
}

pub fn paint_row_text(
    ui: &mut egui::Ui,
    x: f32,
    center_y: f32,
    align_right: bool,
    text: impl Into<String>,
    font: FontId,
    color: Color32,
) -> f32 {
    let galley = ui.painter().layout_no_wrap(text.into(), font, color);
    let w = galley.size().x;
    let draw_x = if align_right { x - w } else { x };
    ui.painter().galley(
        Pos2::new(draw_x, center_y - galley.size().y * 0.5),
        galley,
        color,
    );
    w
}

pub fn show_menu_popup(
    ui: &mut egui::Ui,
    id_salt: &'static str,
    btn: &Response,
    min_w: f32,
    max_w: f32,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    let pop_id = ui.make_persistent_id(id_salt);
    egui::Popup::from_toggle_button_response(btn)
        .id(pop_id)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .show(|ui| {
            ui.set_min_width(min_w);
            ui.set_max_width(max_w);
            add_contents(ui);
        });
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
) -> Response {
    let (rect, resp) =
        allocate_interactive_row(ui, width, 24.0, 4, false, false, Sense::click(), t);
    if checked {
        ui.painter()
            .circle_filled(Pos2::new(rect.left() + 8.0, rect.center().y), 3.0, t.accent);
    }
    let text_col = if checked { t.accent } else { t.text };
    paint_row_text(
        ui,
        rect.left() + 18.0,
        rect.center().y,
        false,
        label,
        font_sm(),
        text_col,
    );
    if !shortcut.is_empty() {
        paint_row_text(
            ui,
            rect.right() - 6.0,
            rect.center().y,
            true,
            shortcut,
            mono_sm(),
            t.text_subtle,
        );
    }
    resp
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
    let full_label: Cow<'_, str> = match badge.filter(|&n| n > 0) {
        Some(n) => Cow::Owned(format!("{label} ({n})")),
        None => Cow::Borrowed(label),
    };
    let galley = ui.painter().layout_no_wrap(
        full_label.as_ref().to_owned(),
        font_sm(),
        Color32::PLACEHOLDER,
    );
    let chevron_w = if trailing_chevron { 12.0 } else { 0.0 };
    let desired = Vec2::new((galley.size().x + 18.0 + chevron_w).max(26.0), 25.0);
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(desired, sense);

    let is_selected = matches!(style, PillStyle::AccentActive | PillStyle::NeutralSelected);
    resp.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::Role::Button,
            enabled,
            is_selected,
            full_label.as_ref(),
        )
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
            PillStyle::AccentActive if pressed => (t.accent_bg, t.accent, t.text),
            PillStyle::AccentActive if hovered => (t.accent_bg_hover, t.accent, t.accent),
            PillStyle::AccentActive => (t.accent_bg, t.accent, t.accent),
            PillStyle::NeutralSelected if pressed || hovered => {
                (t.btn_active, t.border_strong, t.text)
            }
            PillStyle::NeutralSelected => (t.btn_hover, t.border_strong, t.text),
            PillStyle::Inactive if pressed => (t.btn_active, t.accent, t.text),
            PillStyle::Inactive if hovered => (t.btn_hover, t.border_strong, t.text),
            PillStyle::Inactive => (t.surface_alt, t.border, t.text_muted),
        }
    };

    let (stroke_w, stroke_col) = if resp.has_focus() {
        (1.8, t.accent)
    } else {
        (1.0, border)
    };
    ui.painter().rect(
        rect,
        CornerRadius::same(6),
        fill,
        Stroke::new(stroke_w, stroke_col),
        egui::StrokeKind::Inside,
    );

    let text_x = rect.left() + (rect.width() - chevron_w - galley.size().x) * 0.5;
    ui.painter().galley(
        Pos2::new(text_x, rect.center().y - galley.size().y * 0.5),
        galley,
        text_color,
    );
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
    let style = match (active, neutral_when_active) {
        (false, _) => PillStyle::Inactive,
        (true, true) => PillStyle::NeutralSelected,
        (true, false) => PillStyle::AccentActive,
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
    paint_button(
        ui,
        label,
        style,
        true,
        true,
        show_count_badge.then_some(active_count),
        t,
    )
}

/// Consistent vector `×` icon button used across Scope chip, Preview close, and Modals.
pub fn icon_close_button(ui: &mut egui::Ui, tip: &str, t: Theme) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(22.0), Sense::click());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, tip));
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

/// Subtle 2x3 six-dot drag affordance shown on hovered/selected rows and Inspector headers.
pub fn draw_drag_grip(painter: &egui::Painter, center: Pos2, color: Color32) {
    for dx in [-1.8_f32, 1.8_f32] {
        for dy in [-3.8_f32, 0.0_f32, 3.8_f32] {
            painter.circle_filled(center + Vec2::new(dx, dy), 1.0, color);
        }
    }
}

pub fn draw_chevron(painter: &egui::Painter, center: Pos2, down: bool, color: Color32) {
    let s = Stroke::new(1.4, color);
    let dy = if down { 2.0 } else { -2.0 };
    let (top_y, tip_y) = (center.y - dy * 0.6, center.y + dy * 0.8);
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
    let s = Stroke::new(1.15, t.text_muted);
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

    let (rect, resp) = allocate_interactive_row(
        ui,
        ui.available_width().max(36.0),
        26.0,
        4,
        false,
        false,
        Sense::click(),
        t,
    );
    resp.widget_info(|| {
        egui::WidgetInfo::labeled(egui::Role::Button, true, format!("Sort by {title}"))
    });

    let color = if dir.is_some() {
        t.accent
    } else if resp.hovered() {
        t.text
    } else {
        t.text_muted
    };
    let chev_space = if dir.is_some() { 12.0 } else { 0.0 };
    let anchor_x = if align_right {
        rect.right() - chev_space
    } else {
        rect.left()
    };
    let text_w = paint_row_text(
        ui,
        anchor_x,
        rect.center().y,
        align_right,
        title,
        font_sm(),
        color,
    );
    if let Some(down) = dir {
        let chev_x = if align_right {
            rect.right() - 5.0
        } else {
            rect.left() + text_w + 7.0
        };
        draw_chevron(
            ui.painter(),
            Pos2::new(chev_x, rect.center().y),
            down,
            t.accent,
        );
    }

    let clicked = resp.clicked();
    if resp.hovered() {
        let tip = match dir {
            Some(true) => format!("{title} (click to reverse sort)"),
            Some(false) => format!("{title} (click to return to relevance order)"),
            None => format!("Sort by {title}"),
        };
        resp.on_hover_text(tip);
    }
    clicked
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

/// Shared proportional-bar metric row used across `Storage` cards and Inspector folder previews.
#[allow(clippy::too_many_arguments)]
pub fn paint_bar_metric_row(
    ui: &mut egui::Ui,
    row_h: f32,
    sense: Sense,
    selected: bool,
    scroll_into_view: bool,
    left_label: &str,
    elide_left_label: bool,
    left_font: FontId,
    right_text: String,
    min_metric_w: f32,
    bar_frac: f32,
    bar_track_ratio: f32,
    bar_half_h: f32,
    fill_alpha: u8,
    draw_track_bg: bool,
    t: Theme,
) -> Response {
    let row_w = ui.available_width().max(140.0);
    let (rect, resp) =
        allocate_interactive_row(ui, row_w, row_h, 4, selected, scroll_into_view, sense, t);
    if selected {
        // Keyboard cursor: same fill as a selected result row, plus an accent edge.
        let corner = CornerRadius::same(4);
        let fill = ui.visuals().selection.bg_fill;
        ui.painter().rect_filled(rect, corner, fill);
        ui.painter().rect_filled(
            Rect::from_min_max(rect.min, Pos2::new(rect.left() + 2.5, rect.bottom())),
            corner,
            t.accent,
        );
    }
    let right_w = paint_row_text(
        ui,
        rect.right() - 6.0,
        rect.center().y,
        true,
        right_text,
        font_sm(),
        t.text_muted,
    );
    let metric_col_w = (right_w + 14.0).max(min_metric_w);
    let bar_right = rect.right() - metric_col_w;
    let bar_track_w = (row_w * bar_track_ratio).clamp(32.0, 120.0);
    let bar_left_limit = (bar_right - bar_track_w).max(rect.left() + 84.0);

    if bar_right > bar_left_limit + 8.0 {
        // `max` turns the NaN of "0 of 0 bytes" into 0, which `clamp` alone would let through.
        let bar_w = (bar_right - bar_left_limit) * bar_frac.max(0.0).clamp(0.02, 1.0);
        let (y0, y1) = (rect.center().y - bar_half_h, rect.center().y + bar_half_h);
        if draw_track_bg {
            ui.painter().rect_filled(
                Rect::from_min_max(Pos2::new(bar_left_limit, y0), Pos2::new(bar_right, y1)),
                CornerRadius::same(3),
                Color32::from_rgba_unmultiplied(t.border.r(), t.border.g(), t.border.b(), 90),
            );
        }
        let fill_rect = if draw_track_bg {
            Rect::from_min_max(
                Pos2::new(bar_left_limit, y0),
                Pos2::new(bar_left_limit + bar_w, y1),
            )
        } else {
            Rect::from_min_max(Pos2::new(bar_right - bar_w, y0), Pos2::new(bar_right, y1))
        };
        ui.painter().rect_filled(
            fill_rect,
            CornerRadius::same(3),
            Color32::from_rgba_unmultiplied(t.accent.r(), t.accent.g(), t.accent.b(), fill_alpha),
        );
    }

    let shown_left: Cow<'_, str> = if elide_left_label {
        let budget = (((bar_left_limit - rect.left() - 14.0).max(76.0)) / 7.2)
            .floor()
            .max(10.0) as usize;
        Cow::Owned(elide_filename_middle(left_label, budget))
    } else {
        Cow::Borrowed(left_label)
    };
    paint_row_text(
        ui,
        rect.left() + 6.0,
        rect.center().y,
        false,
        shown_left.as_ref(),
        left_font,
        t.text,
    );
    resp
}

/// True when `resp` is actively dragged past `min_dist` logical points from press origin.
#[inline]
pub fn drag_started_past_threshold(ctx: &egui::Context, resp: &Response, min_dist: f32) -> bool {
    resp.dragged()
        && ctx.input(
            |i| match (i.pointer.press_origin(), i.pointer.interact_pos()) {
                (Some(a), Some(b)) => a.distance(b),
                _ => resp.drag_delta().length(),
            },
        ) >= min_dist
}

/// `1 file`, `2 files`, `1,204 files`: a grouped count with a noun that agrees with it.
pub fn count_label(n: u64, noun: &str) -> String {
    let plural = if n == 1 { "" } else { "s" };
    format!("{} {noun}{plural}", format_count(n))
}

#[inline]
pub fn join_child_path(base: &str, child: &str) -> String {
    if base == "/" {
        format!("/{child}")
    } else {
        format!("{}/{child}", base.trim_end_matches('/'))
    }
}

pub fn step_up_dir(path: &str) -> Option<String> {
    let clean = if path.len() > 1 {
        path.trim_end_matches('/')
    } else {
        path
    };
    if clean.is_empty() || clean == "/" {
        return None;
    }
    let p_str = Path::new(clean).parent()?.to_string_lossy().into_owned();
    Some(if p_str.is_empty() { "/".into() } else { p_str })
}

#[inline]
pub fn path_leaf_or<'a>(path: &'a str, fallback: &'a str) -> &'a str {
    Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback)
}

/// Normalizes root-folder names: index root entries carry their mount/root path in `hit.name`,
/// so collapse `$HOME` to `~` and other root paths to their leaf name (or `/`).
pub fn clean_entry_name<'a>(hit: &'a SearchHit, home_prefix: &str) -> Cow<'a, str> {
    if !hit.name.starts_with('/') {
        return Cow::Borrowed(&hit.name);
    }
    let trimmed_home = home_prefix.trim_end_matches('/');
    if !trimmed_home.is_empty() && hit.path.trim_end_matches('/') == trimmed_home {
        return Cow::Borrowed("~");
    }
    if hit.path == "/" {
        return Cow::Borrowed("/");
    }
    Cow::Borrowed(path_leaf_or(&hit.name, &hit.name))
}

/// Row filename with its match highlighted, shortened in the middle to `max_chars` when needed.
/// Highlight offsets follow the shortened text; a match hidden by the gap highlights the `…` instead.
pub fn build_highlighted_name(
    hit: &SearchHit,
    home_prefix: &str,
    max_chars: usize,
    t: Theme,
) -> LayoutJob {
    let shown_cow = clean_entry_name(hit, home_prefix);
    let shown = shown_cow.as_ref();
    let mut job = LayoutJob::default();
    job.wrap.max_rows = 1;
    job.wrap.break_anywhere = true;
    let base_fmt = egui::TextFormat {
        font_id: font_md(),
        color: t.text,
        ..Default::default()
    };
    let match_fmt = egui::TextFormat {
        font_id: FontId::proportional(FONT_MD),
        color: t.accent,
        background: t.accent_bg,
        ..Default::default()
    };
    let matched = if shown == hit.name {
        hit.match_start
            .zip(hit.match_end)
            .map(|(s, e)| ((s as usize).min(shown.len()), (e as usize).min(shown.len())))
            .filter(|&(s, e)| s < e && shown.is_char_boundary(s) && shown.is_char_boundary(e))
    } else {
        None
    };

    let gap = middle_split(shown, max_chars);
    let (head_end, tail_start) = gap.unwrap_or((shown.len(), shown.len()));
    for (piece_idx, (from, to)) in [(0, head_end), (tail_start, shown.len())]
        .into_iter()
        .enumerate()
    {
        if piece_idx == 1 && gap.is_some() {
            let hidden_match = matched.is_some_and(|(s, e)| s < tail_start && e > head_end);
            let fmt = if hidden_match { &match_fmt } else { &base_fmt };
            job.append("…", 0.0, fmt.clone());
        }
        let (s, e) = matched.map_or((to, to), |(s, e)| (s.clamp(from, to), e.clamp(from, to)));
        for (a, b, fmt) in [(from, s, &base_fmt), (s, e, &match_fmt), (e, to, &base_fmt)] {
            if a < b {
                job.append(&shown[a..b], 0.0, fmt.clone());
            }
        }
    }
    job
}

/// Returns the UTF-8 byte offset of character `char_idx` (or `s.len()` if past end), zero heap alloc.
#[inline]
pub fn char_byte_offset(s: &str, char_idx: usize) -> usize {
    s.char_indices().nth(char_idx).map_or(s.len(), |(b, _)| b)
}

/// Byte offsets `(head_end, tail_start)` that shorten `name` to `max_chars` including one `…`,
/// always keeping a normal-length extension in the tail. `None` when the name already fits.
fn middle_split(name: &str, max_chars: usize) -> Option<(usize, usize)> {
    if name.len() <= max_chars || max_chars < 6 {
        return None;
    }
    let total = name.chars().count();
    if total <= max_chars {
        return None;
    }
    let ext_chars = name
        .rfind('.')
        .filter(|&dot| dot > 0)
        .map_or(0, |dot| name[dot..].chars().count());
    let mut tail_len = (max_chars / 3).clamp(2, 14);
    if (2..=11).contains(&ext_chars) {
        tail_len = tail_len.max(ext_chars + 2);
    }
    let tail_len = tail_len.min(max_chars - 3);
    let head_len = max_chars - tail_len - 1;
    Some((
        char_byte_offset(name, head_len),
        char_byte_offset(name, total - tail_len),
    ))
}

/// Truncates a long filename in the middle so the extension remains visible, never allocating a `Vec<char>`.
pub fn elide_filename_middle(name: &str, max_chars: usize) -> String {
    match middle_split(name, max_chars) {
        Some((head_end, tail_start)) => format!("{}…{}", &name[..head_end], &name[tail_start..]),
        None => name.to_string(),
    }
}

/// Largest character budget for which `shorten(text, budget)` fits `max_w` points in `font`.
/// Returns `usize::MAX` when the full text already fits.
pub fn fit_char_budget(
    ui: &egui::Ui,
    text: &str,
    font: &FontId,
    max_w: f32,
    shorten: fn(&str, usize) -> String,
) -> usize {
    const MIN_CHARS: usize = 6;
    let measure = |s: String| {
        ui.painter()
            .layout_no_wrap(s, font.clone(), Color32::PLACEHOLDER)
            .size()
            .x
    };
    let full_w = measure(text.to_string());
    if full_w <= max_w {
        return usize::MAX;
    }
    let ratio = (max_w / full_w).max(0.0);
    let mut budget = ((text.chars().count() as f32 * ratio) as usize).max(MIN_CHARS);
    for _ in 0..8 {
        let w = measure(shorten(text, budget));
        if w <= max_w || budget == MIN_CHARS {
            break;
        }
        let scaled = (budget as f32 * (max_w / w).max(0.0)) as usize;
        budget = scaled.min(budget - 1).max(MIN_CHARS);
    }
    budget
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
            return if !clean.is_empty() && clean == home_prefix.trim_end_matches('/') {
                "~".into()
            } else {
                elide_path_start(path_leaf_or(clean, "/"), max_chars)
            };
        }
        if let Some(rel) = parent.strip_prefix(clean).and_then(|r| r.strip_prefix('/')) {
            return elide_path_start(rel, max_chars);
        }
    }
    let home_trimmed = home_prefix.trim_end_matches('/');
    if !home_trimmed.is_empty()
        && let Some(rest) = parent.strip_prefix(home_trimmed)
    {
        if rest.is_empty() {
            return "~".to_string();
        }
        if rest.starts_with('/') {
            return elide_path_start(&format!("~{rest}"), max_chars);
        }
    }
    elide_path_start(parent, max_chars)
}

pub fn elide_path_start(path: &str, max_chars: usize) -> String {
    if path.len() <= max_chars || max_chars < 6 {
        return path.to_string();
    }
    let total = path.chars().count();
    if total <= max_chars {
        return path.to_string();
    }
    let tail = &path[char_byte_offset(path, total - max_chars.saturating_sub(1))..];
    if let Some(slash) = tail.find('/')
        && slash + 4 < tail.len()
    {
        return format!("…{}", &tail[slash..]);
    }
    format!("…{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn middle_elision_keeps_extension_and_budget() {
        let name = "quarterly_revenue_forecast_by_region_2026_final.parquet";
        for budget in [12, 18, 24, 40] {
            let out = elide_filename_middle(name, budget);
            assert_eq!(out.chars().count(), budget, "{out}");
            assert!(out.contains('…'));
        }
        assert!(elide_filename_middle(name, 16).ends_with(".parquet"));
        assert_eq!(elide_filename_middle("short.rs", 24), "short.rs");
        assert_eq!(
            elide_filename_middle("ééééééééééééé.txt", 10)
                .chars()
                .count(),
            10
        );
    }

    #[test]
    fn highlight_follows_elided_name() {
        let name = "quarterly_revenue_forecast_by_region_2026_final.parquet";
        let start = name.find("region").unwrap() as u32;
        let hit = SearchHit {
            path: format!("/w/{name}"),
            name: name.into(),
            parent: "/w".into(),
            size: 1,
            mtime_sec: 1,
            is_dir: false,
            is_symlink: false,
            match_start: Some(start),
            match_end: Some(start + 6),
        };
        let t = Theme::dark();
        let marked = |max_chars: usize| -> String {
            let job = build_highlighted_name(&hit, "", max_chars, t);
            job.sections
                .iter()
                .filter(|s| s.format.background == t.accent_bg)
                .map(|s| &job.text[s.byte_range.start.0..s.byte_range.end.0])
                .collect()
        };
        assert_eq!(marked(usize::MAX), "region");
        assert_eq!(marked(20), "…");
    }

    #[test]
    fn folder_column_names_the_scope_folder() {
        let col = |parent, scope| format_folder_column(parent, "/home/u", Some(scope), 40);
        assert_eq!(col("/w/hyperion", "/w/hyperion"), "hyperion");
        assert_eq!(col("/home/u", "/home/u"), "~");
        assert_eq!(col("/", "/"), "/");
        assert_eq!(col("/w/hyperion/docs", "/w/hyperion"), "docs");
    }
}
