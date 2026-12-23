//! Centralized monochrome + single warm-ochre accent theme tokens and Linux font loader.
//! Strictly follows `anti-slop-ui`: 4-step type scale, >=4.8:1 text contrast, zero neon/gradients,
//! neutral icons, and automatic CJK / RTL / Indic / symbol fallback font registration.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Stroke,
};

pub const FONT_SM: f32 = 11.5;
pub const FONT_MD: f32 = 12.5;
pub const FONT_LG: f32 = 14.0;
pub const FONT_XL: f32 = 15.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeMode {
    Dark,
    Light,
    System,
}

impl ThemeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
            Self::System => "system",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Self> {
        if s.eq_ignore_ascii_case("dark") {
            Some(Self::Dark)
        } else if s.eq_ignore_ascii_case("light") {
            Some(Self::Light)
        } else if s.eq_ignore_ascii_case("system") || s.eq_ignore_ascii_case("auto") {
            Some(Self::System)
        } else {
            None
        }
    }

    pub fn cycle(self) -> Self {
        match self {
            Self::Dark => Self::Light,
            Self::Light => Self::System,
            Self::System => Self::Dark,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Dark => "Theme: Dark",
            Self::Light => "Theme: Light",
            Self::System => "Theme: Auto",
        }
    }

    pub fn resolve_dark(self, ctx: &egui::Context) -> bool {
        match self {
            Self::Dark => true,
            Self::Light => false,
            Self::System => !matches!(ctx.system_theme(), Some(egui::Theme::Light)),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Theme {
    pub dark: bool,
    pub bg: Color32,
    pub surface: Color32,
    pub surface_alt: Color32,
    pub input_bg: Color32,
    pub btn_hover: Color32,
    pub btn_active: Color32,
    pub row_hover: Color32,
    pub row_selected: Color32,
    pub border: Color32,
    pub border_strong: Color32,
    pub text: Color32,
    pub text_muted: Color32,
    pub text_subtle: Color32,
    pub accent: Color32,
    pub accent_bg: Color32,
    pub accent_bg_hover: Color32,
    pub syn_keyword: Color32,
    pub syn_string: Color32,
    pub syn_comment: Color32,
    pub status_live: Color32,
    pub status_busy: Color32,
    pub status_warn: Color32,
    pub status_warn_bg: Color32,
}

const fn rgb(r: u8, g: u8, b: u8) -> Color32 {
    Color32::from_rgb(r, g, b)
}

impl Theme {
    pub const fn for_dark(dark: bool) -> Self {
        if dark { Self::dark() } else { Self::light() }
    }

    pub const fn dark() -> Self {
        Self {
            dark: true,
            bg: rgb(0x13, 0x14, 0x17),
            surface: rgb(0x19, 0x1B, 0x1F),
            surface_alt: rgb(0x16, 0x18, 0x1C),
            input_bg: rgb(0x11, 0x12, 0x15),
            btn_hover: rgb(0x25, 0x29, 0x31),
            btn_active: rgb(0x2D, 0x32, 0x3C),
            row_hover: rgb(0x1D, 0x20, 0x27),
            row_selected: rgb(0x29, 0x24, 0x1B),
            border: rgb(0x2B, 0x2F, 0x37),
            border_strong: rgb(0x64, 0x6C, 0x7E),
            text: rgb(0xED, 0xEF, 0xF3),
            text_muted: rgb(0xAA, 0xB0, 0xBC),
            text_subtle: rgb(0x90, 0x97, 0xA5),
            accent: rgb(0xE0, 0xAE, 0x60),
            accent_bg: rgb(0x2C, 0x25, 0x1A),
            accent_bg_hover: rgb(0x38, 0x2F, 0x20),
            syn_keyword: rgb(0xD8, 0xB0, 0x74),
            syn_string: rgb(0x9E, 0xBA, 0x96),
            syn_comment: rgb(0x8C, 0x94, 0xA4),
            status_live: rgb(0x63, 0xB2, 0x7B),
            status_busy: rgb(0x82, 0x9E, 0xBE),
            status_warn: rgb(0xE0, 0x82, 0x79),
            status_warn_bg: rgb(0x2D, 0x1B, 0x1A),
        }
    }

    pub const fn light() -> Self {
        Self {
            dark: false,
            bg: rgb(0xF6, 0xF5, 0xF0),
            surface: rgb(0xFF, 0xFF, 0xFF),
            surface_alt: rgb(0xEE, 0xEC, 0xE5),
            input_bg: rgb(0xFA, 0xF9, 0xF6),
            btn_hover: rgb(0xE5, 0xE1, 0xD7),
            btn_active: rgb(0xDB, 0xD6, 0xC9),
            row_hover: rgb(0xEC, 0xE9, 0xE0),
            row_selected: rgb(0xF2, 0xE5, 0xCB),
            border: rgb(0xD1, 0xCD, 0xC2),
            border_strong: rgb(0x7D, 0x77, 0x6A),
            text: rgb(0x16, 0x18, 0x1B),
            text_muted: rgb(0x49, 0x4D, 0x56),
            text_subtle: rgb(0x5A, 0x5E, 0x68),
            accent: rgb(0x7A, 0x49, 0x08),
            accent_bg: rgb(0xF5, 0xEA, 0xD4),
            accent_bg_hover: rgb(0xEC, 0xDD, 0xBF),
            syn_keyword: rgb(0x7A, 0x49, 0x08),
            syn_string: rgb(0x2A, 0x5E, 0x38),
            syn_comment: rgb(0x58, 0x5D, 0x67),
            status_live: rgb(0x26, 0x74, 0x42),
            status_busy: rgb(0x3D, 0x5B, 0x7A),
            status_warn: rgb(0xA6, 0x30, 0x28),
            status_warn_bg: rgb(0xFB, 0xE9, 0xE7),
        }
    }

    pub fn apply(&self, ctx: &egui::Context) {
        let mut v = if self.dark {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };
        v.panel_fill = self.bg;
        v.window_fill = self.surface;
        v.window_stroke = Stroke::new(1.0, self.border_strong);
        v.window_corner_radius = CornerRadius::same(8);
        v.menu_corner_radius = CornerRadius::same(7);
        v.extreme_bg_color = self.input_bg;
        v.faint_bg_color = self.surface_alt;

        set_widget_style(
            &mut v.widgets.noninteractive,
            self.surface,
            self.border,
            self.text,
        );
        set_widget_style(
            &mut v.widgets.inactive,
            self.surface_alt,
            self.border_strong,
            self.text,
        );
        set_widget_style(
            &mut v.widgets.hovered,
            self.btn_hover,
            self.border_strong,
            self.text,
        );
        set_widget_style(
            &mut v.widgets.active,
            self.btn_active,
            self.accent,
            self.text,
        );
        set_widget_style(
            &mut v.widgets.open,
            self.accent_bg,
            self.accent,
            self.accent,
        );

        v.selection.bg_fill = self.row_selected;
        v.selection.stroke = Stroke::new(1.5, self.accent);
        ctx.set_visuals(v);
    }
}

fn set_widget_style(w: &mut egui::style::WidgetVisuals, bg: Color32, border: Color32, fg: Color32) {
    w.bg_fill = bg;
    w.weak_bg_fill = bg;
    w.bg_stroke = Stroke::new(1.0, border);
    w.fg_stroke = Stroke::new(1.0, fg);
}

#[inline]
pub fn font_sm() -> FontId {
    FontId::proportional(FONT_SM)
}

#[inline]
pub fn font_md() -> FontId {
    FontId::proportional(FONT_MD)
}

#[inline]
pub fn font_lg() -> FontId {
    FontId::proportional(FONT_LG)
}

#[inline]
pub fn font_xl() -> FontId {
    FontId::proportional(FONT_XL)
}

#[inline]
pub fn mono_sm() -> FontId {
    FontId::monospace(FONT_SM)
}

/// Register crisp primary Linux fonts + international script fallbacks (CJK, Arabic, Hebrew,
/// Devanagari, Thai, Symbols, Emoji outlines) when present on disk. Never panics or blocks if absent.
pub fn install_system_fonts(ctx: &egui::Context) {
    let mut defs = FontDefinitions::default();

    const PRIMARY_SANS: &[(&str, &str)] = &[
        (
            "adwaita_sans",
            "/usr/share/fonts/adwaita-sans-fonts/AdwaitaSans-Regular.ttf",
        ),
        ("inter_regular", "/usr/share/fonts/inter/Inter-Regular.otf"),
        (
            "noto_sans_vf",
            "/usr/share/fonts/google-noto-vf/NotoSans[wght].ttf",
        ),
        (
            "noto_sans_deb",
            "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        ),
    ];
    for &(key, path) in PRIMARY_SANS {
        if try_insert_font(&mut defs, key, path, true, FontFamily::Proportional) {
            break;
        }
    }

    const PRIMARY_MONO: &[(&str, &str)] = &[
        (
            "jb_mono_fc",
            "/usr/share/fonts/jetbrains-mono-fonts/JetBrainsMono-Regular.otf",
        ),
        (
            "jb_mono_deb",
            "/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Regular.ttf",
        ),
        (
            "adwaita_mono",
            "/usr/share/fonts/adwaita-mono-fonts/AdwaitaMono-Regular.ttf",
        ),
        (
            "noto_mono_vf",
            "/usr/share/fonts/google-noto-vf/NotoSansMono[wght].ttf",
        ),
    ];
    for &(key, path) in PRIMARY_MONO {
        if try_insert_font(&mut defs, key, path, true, FontFamily::Monospace) {
            break;
        }
    }

    // International & symbol fallback chain appended to BOTH Proportional and Monospace families.
    const FALLBACKS: &[(&str, &[&str])] = &[
        (
            "cjk_fallback",
            &[
                "/usr/share/fonts/google-noto-sans-cjk-vf-fonts/NotoSansCJK-VF.ttc",
                "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
                "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
                "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
                "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
            ],
        ),
        (
            "arabic_fallback",
            &[
                "/usr/share/fonts/google-noto-vf/NotoSansArabic[wght].ttf",
                "/usr/share/fonts/truetype/noto/NotoSansArabic-Regular.ttf",
            ],
        ),
        (
            "hebrew_fallback",
            &[
                "/usr/share/fonts/google-noto-vf/NotoSansHebrew[wght].ttf",
                "/usr/share/fonts/truetype/noto/NotoSansHebrew-Regular.ttf",
            ],
        ),
        (
            "devanagari_fallback",
            &[
                "/usr/share/fonts/google-noto-vf/NotoSansDevanagari[wght].ttf",
                "/usr/share/fonts/truetype/noto/NotoSansDevanagari-Regular.ttf",
            ],
        ),
        (
            "thai_fallback",
            &[
                "/usr/share/fonts/google-noto-vf/NotoSansThai[wght].ttf",
                "/usr/share/fonts/truetype/noto/NotoSansThai-Regular.ttf",
            ],
        ),
        (
            "symbols_fallback",
            &[
                "/usr/share/fonts/google-noto-vf/NotoSansSymbols[wght].ttf",
                "/usr/share/fonts/gdouros-symbola/Symbola.ttf",
            ],
        ),
        (
            "emoji_outline",
            &[
                "/usr/share/fonts/google-noto-emoji-fonts/NotoEmoji-Regular.ttf",
                "/usr/share/fonts/truetype/noto/NotoEmoji-Regular.ttf",
            ],
        ),
    ];

    for &(key, candidates) in FALLBACKS {
        for &path in candidates {
            if let Some(bytes) = read_font_capped(path, 48 * 1024 * 1024) {
                defs.font_data
                    .insert(key.to_string(), Arc::new(FontData::from_owned(bytes)));
                if let Some(fam) = defs.families.get_mut(&FontFamily::Proportional) {
                    fam.push(key.to_string());
                }
                if let Some(fam) = defs.families.get_mut(&FontFamily::Monospace) {
                    fam.push(key.to_string());
                }
                break;
            }
        }
    }

    ctx.set_fonts(defs);
}

fn try_insert_font(
    defs: &mut FontDefinitions,
    key: &str,
    path: &str,
    prepend: bool,
    family: FontFamily,
) -> bool {
    let Some(bytes) = read_font_capped(path, 16 * 1024 * 1024) else {
        return false;
    };
    defs.font_data
        .insert(key.to_string(), Arc::new(FontData::from_owned(bytes)));
    if let Some(list) = defs.families.get_mut(&family) {
        if prepend {
            list.insert(0, key.to_string());
        } else {
            list.push(key.to_string());
        }
    }
    true
}

fn read_font_capped(path: &str, max_bytes: u64) -> Option<Vec<u8>> {
    let p = Path::new(path);
    let meta = fs::metadata(p).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > max_bytes {
        return None;
    }
    fs::read(p).ok()
}
