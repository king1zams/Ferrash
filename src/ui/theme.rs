//! Ferrash — Quiet Precision Design System (Windows).
//!
//! Centralized design tokens for color, typography, spacing (4px grid), corner radii,
//! elevation, and native Windows typography (`Segoe UI Variable` / `Consolas`).

use crate::config::ThemeMode;
use egui::{
    Color32, Context, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, IconData,
    Margin, Shadow, Stroke, TextStyle, Visuals,
};
use std::sync::Arc;

// 1. COLOR TOKENS — DARK PALETTE (Quiet Precision)

pub const DARK_BACKGROUND: [u8; 3] = [23, 25, 31]; // #17191F
pub const DARK_SIDEBAR: [u8; 3] = [29, 33, 41]; // #1D2129
pub const DARK_SURFACE: [u8; 3] = [37, 42, 52]; // #252A34
pub const DARK_ELEVATED: [u8; 3] = [43, 49, 61]; // #2B313D
pub const DARK_SURFACE_SUBTLE: [u8; 3] = [29, 33, 41]; // #1D2129
pub const DARK_HOVER: [u8; 3] = [43, 49, 61]; // #2B313D
pub const DARK_ACTIVE: [u8; 3] = [50, 57, 71]; // #323947
pub const DARK_BORDER: [u8; 3] = [52, 59, 72]; // #343B48
pub const DARK_PRIMARY_TEXT: [u8; 3] = [232, 234, 240]; // #E8EAF0
pub const DARK_SECONDARY_TEXT: [u8; 3] = [146, 155, 170]; // #929BAA
pub const DARK_MUTED_TEXT: [u8; 3] = [105, 115, 133]; // #697385

pub const DARK_ACCENT: [u8; 3] = [115, 152, 232]; // #7398E8
pub const DARK_ACCENT_HOVER: [u8; 3] = [140, 170, 240]; // #8CAAF0
pub const DARK_ACCENT_PRESSED: [u8; 3] = [95, 130, 208]; // #5F82D0
pub const DARK_ACCENT_TEXT: [u8; 3] = [140, 170, 240]; // #8CAAF0
pub const DARK_ACCENT_SOFT: [u8; 3] = [37, 47, 67]; // #252F43

pub const DARK_SUCCESS: [u8; 3] = [101, 185, 154]; // #65B99A
pub const DARK_WARNING: [u8; 3] = [221, 179, 111]; // #DDB36F
pub const DARK_ERROR: [u8; 3] = [223, 119, 119]; // #DF7777

// 2. COLOR TOKENS — LIGHT PALETTE (Soft Neutral Surfaces, No Harsh Pure White Canvas)

pub const LIGHT_BACKGROUND: [u8; 3] = [243, 244, 247]; // #F3F4F7
pub const LIGHT_SIDEBAR: [u8; 3] = [236, 238, 242]; // #ECEEF2
pub const LIGHT_SURFACE: [u8; 3] = [251, 251, 252]; // #FBFBFC
pub const LIGHT_ELEVATED: [u8; 3] = [255, 255, 255]; // #FFFFFF (elevated dialogs/popups)
pub const LIGHT_SURFACE_SUBTLE: [u8; 3] = [241, 243, 247]; // #F1F3F7
pub const LIGHT_HOVER: [u8; 3] = [232, 236, 243]; // #E8ECF3
pub const LIGHT_ACTIVE: [u8; 3] = [222, 228, 238]; // #DEE4EE
pub const LIGHT_BORDER: [u8; 3] = [220, 224, 232]; // #DCE0E8
pub const LIGHT_PRIMARY_TEXT: [u8; 3] = [26, 29, 36]; // #1A1D24
pub const LIGHT_SECONDARY_TEXT: [u8; 3] = [92, 101, 119]; // #5C6577
pub const LIGHT_MUTED_TEXT: [u8; 3] = [138, 147, 165]; // #8A93A5

pub const LIGHT_ACCENT: [u8; 3] = [77, 115, 199]; // #4D73C7
pub const LIGHT_ACCENT_HOVER: [u8; 3] = [62, 99, 181]; // #3E63B5
pub const LIGHT_ACCENT_PRESSED: [u8; 3] = [50, 84, 160]; // #3254A0
pub const LIGHT_ACCENT_TEXT: [u8; 3] = [62, 99, 181]; // #3E63B5
pub const LIGHT_ACCENT_SOFT: [u8; 3] = [230, 238, 249]; // #E6EEF9

pub const LIGHT_SUCCESS: [u8; 3] = [44, 142, 109]; // #2C8E6D
pub const LIGHT_WARNING: [u8; 3] = [181, 132, 42]; // #B5842A
pub const LIGHT_ERROR: [u8; 3] = [201, 75, 75]; // #C94B4B

// 3. TYPOGRAPHY SCALE

pub const FONT_DISPLAY: f32 = 24.0;
pub const FONT_PAGE_TITLE: f32 = 20.0;
pub const FONT_SECTION_TITLE: f32 = 14.0;
pub const FONT_SUBHEADING: f32 = 13.5;
pub const FONT_BODY: f32 = 13.0;
pub const FONT_SECONDARY: f32 = 12.0;
pub const FONT_CAPTION: f32 = 11.0;

// 4. SPACING SCALE (4px grid)

pub const SPACE_XS: f32 = 4.0;
pub const SPACE_SM: f32 = 8.0;
pub const SPACE_MD: f32 = 12.0;
pub const SPACE_LG: f32 = 16.0;
pub const SPACE_20: f32 = 20.0;
pub const SPACE_XL: f32 = 24.0;
pub const SPACE_2XL: f32 = 32.0;
pub const SPACE_3XL: f32 = 40.0;

pub const CONTENT_PADDING: i8 = 24;
pub const PANEL_PADDING: i8 = 16;
pub const DIALOG_PADDING: i8 = 24;

// 5. BORDER RADIUS SCALE

pub const RADIUS_SM: u8 = 6; // Buttons, inputs, nav items
pub const RADIUS_MD: u8 = 10; // Panels, list groups, cards
pub const RADIUS_LG: u8 = 12; // Floating dialogs

// 6. COMPONENT SIZING & ANIMATION TIMING

pub const SIDEBAR_WIDTH: f32 = 224.0;
pub const NAV_ITEM_HEIGHT: f32 = 34.0;
pub const BUTTON_HEIGHT: f32 = 32.0;
pub const BUTTON_HEIGHT_SM: f32 = 28.0;
pub const ICON_BUTTON_SIZE: f32 = 28.0;
pub const LIST_ROW_HEIGHT: f32 = 48.0;
pub const SETTINGS_ROW_MIN_HEIGHT: f32 = 52.0;
pub const PROGRESS_BAR_HEIGHT: f32 = 6.0;
pub const ICON_SM: f32 = 14.0;
pub const ICON_MD: f32 = 16.0;
pub const ICON_LG: f32 = 20.0;

pub const ANIM_FAST: f32 = 0.12;
pub const ANIM_NORMAL: f32 = 0.18;

// 7. THEME TOKENS STRUCT

#[derive(Debug, Clone, Copy)]
pub struct ThemeTokens {
    pub background: Color32,
    pub sidebar: Color32,
    pub sidebar_glass: Color32,
    pub surface: Color32,
    pub elevated: Color32,
    pub surface_subtle: Color32,
    pub glass_surface: Color32,
    pub border: Color32,
    pub highlight_rim: Color32,
    pub primary_text: Color32,
    pub secondary_text: Color32,
    pub muted_text: Color32,
    pub accent: Color32,
    pub accent_hover: Color32,
    pub accent_pressed: Color32,
    pub accent_text: Color32,
    pub accent_soft: Color32,
    pub ambient_primary: Color32,
    pub ambient_secondary: Color32,
    pub success: Color32,
    pub warning: Color32,
    pub error: Color32,
    pub hover: Color32,
    pub active: Color32,
    pub soft_shadow: Shadow,
    pub dialog_shadow: Shadow,
    pub is_dark: bool,
}

impl ThemeTokens {
    pub fn from_dark_flag(is_dark: bool) -> Self {
        if is_dark {
            let sidebar = rgb(DARK_SIDEBAR);
            let surface = rgb(DARK_SURFACE);
            let accent = rgb(DARK_ACCENT);
            Self {
                background: rgb(DARK_BACKGROUND),
                sidebar,
                sidebar_glass: sidebar,
                surface,
                elevated: rgb(DARK_ELEVATED),
                surface_subtle: rgb(DARK_SURFACE_SUBTLE),
                glass_surface: surface,
                border: rgb(DARK_BORDER),
                highlight_rim: Color32::from_white_alpha(12),
                primary_text: rgb(DARK_PRIMARY_TEXT),
                secondary_text: rgb(DARK_SECONDARY_TEXT),
                muted_text: rgb(DARK_MUTED_TEXT),
                accent,
                accent_hover: rgb(DARK_ACCENT_HOVER),
                accent_pressed: rgb(DARK_ACCENT_PRESSED),
                accent_text: rgb(DARK_ACCENT_TEXT),
                accent_soft: rgb(DARK_ACCENT_SOFT),
                ambient_primary: accent,
                ambient_secondary: accent,
                success: rgb(DARK_SUCCESS),
                warning: rgb(DARK_WARNING),
                error: rgb(DARK_ERROR),
                hover: rgb(DARK_HOVER),
                active: rgb(DARK_ACTIVE),
                soft_shadow: Shadow {
                    offset: [0, 2],
                    blur: 10,
                    spread: 0,
                    color: Color32::from_black_alpha(36),
                },
                dialog_shadow: Shadow {
                    offset: [0, 12],
                    blur: 32,
                    spread: 0,
                    color: Color32::from_black_alpha(96),
                },
                is_dark: true,
            }
        } else {
            let sidebar = rgb(LIGHT_SIDEBAR);
            let surface = rgb(LIGHT_SURFACE);
            let accent = rgb(LIGHT_ACCENT);
            Self {
                background: rgb(LIGHT_BACKGROUND),
                sidebar,
                sidebar_glass: sidebar,
                surface,
                elevated: rgb(LIGHT_ELEVATED),
                surface_subtle: rgb(LIGHT_SURFACE_SUBTLE),
                glass_surface: surface,
                border: rgb(LIGHT_BORDER),
                highlight_rim: Color32::from_white_alpha(180),
                primary_text: rgb(LIGHT_PRIMARY_TEXT),
                secondary_text: rgb(LIGHT_SECONDARY_TEXT),
                muted_text: rgb(LIGHT_MUTED_TEXT),
                accent,
                accent_hover: rgb(LIGHT_ACCENT_HOVER),
                accent_pressed: rgb(LIGHT_ACCENT_PRESSED),
                accent_text: rgb(LIGHT_ACCENT_TEXT),
                accent_soft: rgb(LIGHT_ACCENT_SOFT),
                ambient_primary: accent,
                ambient_secondary: accent,
                success: rgb(LIGHT_SUCCESS),
                warning: rgb(LIGHT_WARNING),
                error: rgb(LIGHT_ERROR),
                hover: rgb(LIGHT_HOVER),
                active: rgb(LIGHT_ACTIVE),
                soft_shadow: Shadow {
                    offset: [0, 2],
                    blur: 8,
                    spread: 0,
                    color: Color32::from_black_alpha(12),
                },
                dialog_shadow: Shadow {
                    offset: [0, 8],
                    blur: 24,
                    spread: 0,
                    color: Color32::from_black_alpha(28),
                },
                is_dark: false,
            }
        }
    }

    pub fn resolve(ctx: &Context, mode: ThemeMode) -> Self {
        Self::from_dark_flag(resolve_is_dark(ctx, mode))
    }
}

pub fn resolve_is_dark(ctx: &Context, mode: ThemeMode) -> bool {
    match mode {
        ThemeMode::Dark => true,
        ThemeMode::Light => false,
        ThemeMode::System => match ctx.system_theme() {
            Some(egui::Theme::Light) => false,
            Some(egui::Theme::Dark) | None => true,
        },
    }
}

pub const fn rgb(color: [u8; 3]) -> Color32 {
    Color32::from_rgb(color[0], color[1], color[2])
}

pub fn with_alpha(color: Color32, alpha: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha)
}

pub fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let inv = 1.0 - t;
    Color32::from_rgba_unmultiplied(
        (a.r() as f32 * inv + b.r() as f32 * t).round() as u8,
        (a.g() as f32 * inv + b.g() as f32 * t).round() as u8,
        (a.b() as f32 * inv + b.b() as f32 * t).round() as u8,
        (a.a() as f32 * inv + b.a() as f32 * t).round() as u8,
    )
}

/// Loads native Windows typography (`Segoe UI Variable` with `Segoe UI` fallback, plus `Consolas`).
pub fn configure_system_fonts(ctx: &Context) {
    let mut fonts = FontDefinitions::default();

    let candidate_paths = [
        r"C:\Windows\Fonts\SegUIVar.ttf",
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\arial.ttf",
    ];

    for path in candidate_paths {
        if let Ok(bytes) = std::fs::read(path) {
            fonts.font_data.insert(
                "windows_ui".to_owned(),
                Arc::new(FontData::from_owned(bytes)),
            );

            if let Some(family) = fonts.families.get_mut(&FontFamily::Proportional) {
                family.insert(0, "windows_ui".to_owned());
            }
            break;
        }
    }

    let mono_candidates = [
        r"C:\Windows\Fonts\consola.ttf",
        r"C:\Windows\Fonts\lucon.ttf",
    ];

    for path in mono_candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts.font_data.insert(
                "windows_mono".to_owned(),
                Arc::new(FontData::from_owned(bytes)),
            );

            if let Some(family) = fonts.families.get_mut(&FontFamily::Monospace) {
                family.insert(0, "windows_mono".to_owned());
            }
            break;
        }
    }

    ctx.set_fonts(fonts);
}

pub fn apply_theme(ctx: &Context, mode: ThemeMode) -> ThemeTokens {
    let tokens = ThemeTokens::resolve(ctx, mode);
    let mut style = (*ctx.style()).clone();

    style.text_styles = [
        (
            TextStyle::Heading,
            FontId::new(FONT_SECTION_TITLE, FontFamily::Proportional),
        ),
        (
            TextStyle::Body,
            FontId::new(FONT_BODY, FontFamily::Proportional),
        ),
        (
            TextStyle::Button,
            FontId::new(FONT_BODY, FontFamily::Proportional),
        ),
        (
            TextStyle::Small,
            FontId::new(FONT_SECONDARY, FontFamily::Proportional),
        ),
        (
            TextStyle::Monospace,
            FontId::new(FONT_SECONDARY, FontFamily::Monospace),
        ),
    ]
    .into();

    style.spacing.item_spacing = egui::vec2(SPACE_SM, SPACE_SM);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.interact_size = egui::vec2(36.0, BUTTON_HEIGHT);
    style.spacing.window_margin = Margin::same(DIALOG_PADDING);
    style.spacing.scroll = egui::style::ScrollStyle::solid();

    let mut visuals = if tokens.is_dark {
        Visuals::dark()
    } else {
        Visuals::light()
    };

    visuals.panel_fill = tokens.background;
    visuals.window_fill = tokens.elevated;
    visuals.faint_bg_color = tokens.surface_subtle;
    visuals.extreme_bg_color = tokens.sidebar;
    visuals.override_text_color = Some(tokens.primary_text);
    visuals.window_corner_radius = CornerRadius::same(RADIUS_LG);
    visuals.menu_corner_radius = CornerRadius::same(RADIUS_MD);
    visuals.window_stroke = Stroke::new(1.0_f32, tokens.border);
    visuals.window_shadow = tokens.dialog_shadow;
    visuals.popup_shadow = tokens.soft_shadow;

    visuals.selection.bg_fill = tokens.accent_soft;
    visuals.selection.stroke = Stroke::new(1.0_f32, tokens.accent);

    visuals.widgets.noninteractive.bg_fill = tokens.surface;
    visuals.widgets.noninteractive.weak_bg_fill = tokens.surface;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, tokens.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, tokens.primary_text);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(RADIUS_SM);

    let control_border = if tokens.is_dark {
        Color32::from_rgb(64, 73, 90)
    } else {
        Color32::from_rgb(194, 201, 214)
    };

    visuals.widgets.inactive.bg_fill = tokens.surface;
    visuals.widgets.inactive.weak_bg_fill = tokens.surface;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, control_border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, tokens.primary_text);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(RADIUS_SM);

    visuals.widgets.hovered.bg_fill = tokens.hover;
    visuals.widgets.hovered.weak_bg_fill = tokens.hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, with_alpha(tokens.accent, 140));
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, tokens.primary_text);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(RADIUS_SM);
    visuals.widgets.hovered.expansion = 0.0;

    visuals.widgets.active.bg_fill = tokens.active;
    visuals.widgets.active.weak_bg_fill = tokens.active;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, tokens.accent);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, tokens.primary_text);
    visuals.widgets.active.corner_radius = CornerRadius::same(RADIUS_SM);
    visuals.widgets.active.expansion = 0.0;

    visuals.widgets.open.bg_fill = tokens.hover;
    visuals.widgets.open.weak_bg_fill = tokens.hover;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, tokens.accent);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, tokens.primary_text);
    visuals.widgets.open.corner_radius = CornerRadius::same(RADIUS_SM);

    style.visuals = visuals;
    ctx.set_style(style);

    tokens
}

/// Generates the 32x32 Ferrash Quiet Precision application icon for Windows title bar & taskbar.
pub fn build_app_icon() -> IconData {
    const SIZE: usize = 32;
    let mut rgba = vec![0u8; SIZE * SIZE * 4];

    for y in 0..SIZE {
        for x in 0..SIZE {
            let idx = (y * SIZE + x) * 4;

            let dx = if x < 7 {
                7 - x
            } else if x >= SIZE - 7 {
                x - (SIZE - 8)
            } else {
                0
            };
            let dy = if y < 7 {
                7 - y
            } else if y >= SIZE - 7 {
                y - (SIZE - 8)
            } else {
                0
            };
            if dx * dx + dy * dy > 49 {
                continue;
            }

            let is_f_stem = (9..=12).contains(&x) && (7..=24).contains(&y);
            let is_f_top = (9..=23).contains(&x) && (7..=10).contains(&y);
            let is_f_mid = (9..=19).contains(&x) && (14..=17).contains(&y);
            let is_dot = (20..=23).contains(&x) && (21..=24).contains(&y);

            if is_f_stem || is_f_top || is_f_mid || is_dot {
                rgba[idx] = 232;
                rgba[idx + 1] = 234;
                rgba[idx + 2] = 240;
                rgba[idx + 3] = 255;
            } else {
                let t = y as f32 / (SIZE - 1) as f32;
                rgba[idx] = (115.0 * (1.0 - t) + 95.0 * t) as u8;
                rgba[idx + 1] = (152.0 * (1.0 - t) + 130.0 * t) as u8;
                rgba[idx + 2] = (232.0 * (1.0 - t) + 208.0 * t) as u8;
                rgba[idx + 3] = 255;
            }
        }
    }

    IconData {
        rgba,
        width: SIZE as u32,
        height: SIZE as u32,
    }
}
