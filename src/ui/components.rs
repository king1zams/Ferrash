//! Component Design System Ferrash — Soft Fluent × Liquid Glass × Functional UI.
//!
//! Prinsip keseimbangan (80/20):
//! - Konten utama (list, tabel, settings) tetap solid dan tajam agar 100% nyaman dibaca.
//! - Sentuhan Liquid Glass (translucent fill + top specular highlight + soft shadow) diterapkan
//!   secara selektif pada sidebar, dialog, dan panel informasi kunci.
//! - Micro-interaction halus (hover, press, nav indicator, smooth progress) memakai animasi
//!   bawaan egui berdurasi pendek (`0.12s`–`0.18s`).

use crate::config::AppLanguage;
use crate::i18n::{connection_status_label, device_type_label, tr};
use crate::models::device::{ConnectionStatus, Device, DeviceType};
use crate::models::transfer::{format_bytes, SelectedFile, TransferStatus};
use crate::ui::theme::{
    lerp_color, with_alpha, ThemeTokens, ANIM_FAST, ANIM_NORMAL, BUTTON_HEIGHT, BUTTON_HEIGHT_SM,
    FONT_BODY, FONT_CAPTION, FONT_PAGE_TITLE, FONT_SECONDARY, FONT_SECTION_TITLE, ICON_BUTTON_SIZE,
    ICON_MD, ICON_SM, LIST_ROW_HEIGHT, NAV_ITEM_HEIGHT, PANEL_PADDING, PROGRESS_BAR_HEIGHT,
    RADIUS_MD, RADIUS_SM, SETTINGS_ROW_MIN_HEIGHT, SPACE_MD, SPACE_SM, SPACE_XS,
};
use egui::{
    Align, Align2, Color32, CornerRadius, CursorIcon, Direction, FontId, Frame, Label, Layout,
    Margin, Pos2, Rect, Response, RichText, Sense, Stroke, StrokeKind, Ui, Vec2,
};

// 1. AMBIENT BACKDROP & SPECULAR GLASS HELPERS

/// Menggambar true smooth radial gradient menggunakan GPU vertex-colored triangle fan (`egui::Mesh`).
/// Tidak menghasilkan garis cincin/banding dan sangat ringan (hanya 32 segitiga).
pub fn paint_smooth_radial_glow(
    painter: &egui::Painter,
    center: Pos2,
    radius: f32,
    color: Color32,
    center_alpha: u8,
) {
    if radius <= 1.0 || center_alpha == 0 {
        return;
    }

    const SEGMENTS: usize = 36;
    let mut mesh = egui::Mesh::default();
    let center_color = with_alpha(color, center_alpha);
    let edge_color = with_alpha(color, 0);

    mesh.vertices.push(egui::epaint::Vertex {
        pos: center,
        uv: egui::epaint::WHITE_UV,
        color: center_color,
    });

    for i in 0..=SEGMENTS {
        let angle = (i as f32 / SEGMENTS as f32) * std::f32::consts::TAU;
        let pos = Pos2::new(
            center.x + angle.cos() * radius,
            center.y + angle.sin() * radius,
        );
        mesh.vertices.push(egui::epaint::Vertex {
            pos,
            uv: egui::epaint::WHITE_UV,
            color: edge_color,
        });
    }

    for i in 0..SEGMENTS {
        mesh.indices.push(0);
        mesh.indices.push((i + 1) as u32);
        mesh.indices.push((i + 2) as u32);
    }

    painter.add(egui::Shape::mesh(mesh));
}

/// Quiet Precision canvas uses a calm, distraction-free solid background without ambient blobs.
pub fn paint_ambient_backdrop(_painter: &egui::Painter, _rect: Rect, _tokens: &ThemeTokens) {}

/// Menggambar garis pantulan cahaya tipis (top specular highlight) 1px pada sisi atas permukaan.
pub fn paint_top_specular_rim(
    painter: &egui::Painter,
    rect: Rect,
    inset: f32,
    highlight_color: Color32,
) {
    if rect.width() <= inset * 2.0 + 4.0 {
        return;
    }
    let y = rect.top() + 1.0;
    painter.line_segment(
        [
            Pos2::new(rect.left() + inset, y),
            Pos2::new(rect.right() - inset, y),
        ],
        Stroke::new(1.0_f32, highlight_color),
    );
}

// 2. UNIFORM VECTOR ICON SYSTEM (No Emojis)

/// Set ikon vektor seragam untuk seluruh antarmuka Ferrash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiIcon {
    Overview,
    Send,
    Receive,
    History,
    Settings,
    Computer,
    Phone,
    DeviceGeneric,
    File,
    Folder,
    Refresh,
    Plus,
    Close,
    Check,
    Alert,
    Edit,
    Search,
    ArrowUpRight,
    ArrowDownLeft,
    Info,
    Network,
}

/// Menggambar ikon vektor di dalam kotak `rect` dengan ketebalan garis seragam.
pub fn paint_icon(painter: &egui::Painter, rect: Rect, icon: UiIcon, color: Color32) {
    let s = rect.width().min(rect.height());
    let c = rect.center();
    let stroke = Stroke::new(1.4_f32, color);

    match icon {
        UiIcon::Overview => {
            let gap = s * 0.10;
            let cell = (s * 0.72 - gap) * 0.5;
            let x0 = c.x - gap * 0.5 - cell;
            let x1 = c.x + gap * 0.5;
            let y0 = c.y - gap * 0.5 - cell;
            let y1 = c.y + gap * 0.5;
            for (x, y) in [(x0, y0), (x1, y0), (x0, y1), (x1, y1)] {
                let r = Rect::from_min_size(Pos2::new(x, y), Vec2::splat(cell));
                painter.rect_stroke(r, CornerRadius::same(2), stroke, StrokeKind::Inside);
            }
        }
        UiIcon::Send => {
            let p0 = Pos2::new(c.x - s * 0.28, c.y + s * 0.24);
            let p1 = Pos2::new(c.x + s * 0.28, c.y - s * 0.24);
            painter.line_segment([p0, p1], stroke);
            painter.line_segment([p1, Pos2::new(p1.x - s * 0.26, p1.y)], stroke);
            painter.line_segment([p1, Pos2::new(p1.x, p1.y + s * 0.26)], stroke);
        }
        UiIcon::Receive => {
            let top = Pos2::new(c.x, c.y - s * 0.30);
            let tip = Pos2::new(c.x, c.y + s * 0.14);
            painter.line_segment([top, tip], stroke);
            painter.line_segment([tip, Pos2::new(tip.x - s * 0.20, tip.y - s * 0.18)], stroke);
            painter.line_segment([tip, Pos2::new(tip.x + s * 0.20, tip.y - s * 0.18)], stroke);
            let tray_y = c.y + s * 0.30;
            painter.line_segment(
                [
                    Pos2::new(c.x - s * 0.30, tray_y),
                    Pos2::new(c.x + s * 0.30, tray_y),
                ],
                stroke,
            );
        }
        UiIcon::History => {
            painter.circle_stroke(c, s * 0.34, stroke);
            painter.line_segment([c, Pos2::new(c.x, c.y - s * 0.19)], stroke);
            painter.line_segment([c, Pos2::new(c.x + s * 0.16, c.y + s * 0.08)], stroke);
        }
        UiIcon::Settings => {
            let half = s * 0.32;
            for (dy, knob_x) in [
                (-s * 0.22, -s * 0.08),
                (0.0, s * 0.12),
                (s * 0.22, -s * 0.04),
            ] {
                let y = c.y + dy;
                painter.line_segment([Pos2::new(c.x - half, y), Pos2::new(c.x + half, y)], stroke);
                painter.circle_filled(Pos2::new(c.x + knob_x, y), s * 0.09, color);
            }
        }
        UiIcon::Computer => {
            let screen = Rect::from_center_size(
                Pos2::new(c.x, c.y - s * 0.07),
                Vec2::new(s * 0.72, s * 0.50),
            );
            painter.rect_stroke(screen, CornerRadius::same(2), stroke, StrokeKind::Inside);
            let stand_y = screen.bottom() + s * 0.15;
            painter.line_segment(
                [Pos2::new(c.x, screen.bottom()), Pos2::new(c.x, stand_y)],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(c.x - s * 0.20, stand_y),
                    Pos2::new(c.x + s * 0.20, stand_y),
                ],
                stroke,
            );
        }
        UiIcon::Phone => {
            let phone = Rect::from_center_size(c, Vec2::new(s * 0.48, s * 0.76));
            painter.rect_stroke(phone, CornerRadius::same(2), stroke, StrokeKind::Inside);
            painter.circle_filled(Pos2::new(c.x, phone.bottom() - s * 0.12), s * 0.05, color);
        }
        UiIcon::DeviceGeneric => {
            let box_rect = Rect::from_center_size(c, Vec2::splat(s * 0.62));
            painter.rect_stroke(box_rect, CornerRadius::same(3), stroke, StrokeKind::Inside);
            painter.circle_filled(c, s * 0.09, color);
        }
        UiIcon::File => {
            let doc = Rect::from_center_size(c, Vec2::new(s * 0.56, s * 0.72));
            painter.rect_stroke(doc, CornerRadius::same(2), stroke, StrokeKind::Inside);
            let lx = doc.left() + s * 0.12;
            let rx = doc.right() - s * 0.12;
            painter.line_segment(
                [Pos2::new(lx, c.y - s * 0.08), Pos2::new(rx, c.y - s * 0.08)],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(lx, c.y + s * 0.10),
                    Pos2::new(rx - s * 0.10, c.y + s * 0.10),
                ],
                stroke,
            );
        }
        UiIcon::Folder => {
            let body = Rect::from_center_size(
                Pos2::new(c.x, c.y + s * 0.06),
                Vec2::new(s * 0.74, s * 0.52),
            );
            painter.rect_stroke(body, CornerRadius::same(2), stroke, StrokeKind::Inside);
            painter.line_segment(
                [
                    Pos2::new(body.left(), body.top()),
                    Pos2::new(body.left() + s * 0.28, body.top() - s * 0.12),
                ],
                stroke,
            );
        }
        UiIcon::Refresh => {
            painter.circle_stroke(c, s * 0.28, stroke);
            let tip = Pos2::new(c.x + s * 0.28, c.y - s * 0.04);
            painter.line_segment([tip, Pos2::new(tip.x - s * 0.14, tip.y - s * 0.14)], stroke);
            painter.line_segment([tip, Pos2::new(tip.x + s * 0.08, tip.y - s * 0.14)], stroke);
        }
        UiIcon::Plus => {
            let half = s * 0.28;
            painter.line_segment(
                [Pos2::new(c.x - half, c.y), Pos2::new(c.x + half, c.y)],
                stroke,
            );
            painter.line_segment(
                [Pos2::new(c.x, c.y - half), Pos2::new(c.x, c.y + half)],
                stroke,
            );
        }
        UiIcon::Close => {
            let half = s * 0.24;
            painter.line_segment(
                [
                    Pos2::new(c.x - half, c.y - half),
                    Pos2::new(c.x + half, c.y + half),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(c.x + half, c.y - half),
                    Pos2::new(c.x - half, c.y + half),
                ],
                stroke,
            );
        }
        UiIcon::Check => {
            let p0 = Pos2::new(c.x - s * 0.26, c.y + s * 0.02);
            let p1 = Pos2::new(c.x - s * 0.06, c.y + s * 0.22);
            let p2 = Pos2::new(c.x + s * 0.28, c.y - s * 0.20);
            painter.line_segment([p0, p1], stroke);
            painter.line_segment([p1, p2], stroke);
        }
        UiIcon::Alert => {
            let top = Pos2::new(c.x, c.y - s * 0.30);
            let bl = Pos2::new(c.x - s * 0.32, c.y + s * 0.28);
            let br = Pos2::new(c.x + s * 0.32, c.y + s * 0.28);
            painter.line_segment([top, bl], stroke);
            painter.line_segment([bl, br], stroke);
            painter.line_segment([br, top], stroke);
            painter.line_segment(
                [
                    Pos2::new(c.x, c.y - s * 0.08),
                    Pos2::new(c.x, c.y + s * 0.09),
                ],
                stroke,
            );
            painter.circle_filled(Pos2::new(c.x, c.y + s * 0.19), s * 0.05, color);
        }
        UiIcon::Edit => {
            let p0 = Pos2::new(c.x - s * 0.26, c.y + s * 0.26);
            let p1 = Pos2::new(c.x + s * 0.22, c.y - s * 0.22);
            painter.line_segment([p0, p1], stroke);
            painter.line_segment(
                [
                    Pos2::new(c.x - s * 0.28, c.y + s * 0.30),
                    Pos2::new(c.x + s * 0.26, c.y + s * 0.30),
                ],
                stroke,
            );
        }
        UiIcon::Search => {
            let center = Pos2::new(c.x - s * 0.06, c.y - s * 0.06);
            painter.circle_stroke(center, s * 0.24, stroke);
            painter.line_segment(
                [
                    Pos2::new(center.x + s * 0.17, center.y + s * 0.17),
                    Pos2::new(c.x + s * 0.30, c.y + s * 0.30),
                ],
                stroke,
            );
        }
        UiIcon::ArrowUpRight => {
            let p0 = Pos2::new(c.x - s * 0.22, c.y + s * 0.22);
            let p1 = Pos2::new(c.x + s * 0.22, c.y - s * 0.22);
            painter.line_segment([p0, p1], stroke);
            painter.line_segment([p1, Pos2::new(p1.x - s * 0.22, p1.y)], stroke);
            painter.line_segment([p1, Pos2::new(p1.x, p1.y + s * 0.22)], stroke);
        }
        UiIcon::ArrowDownLeft => {
            let p0 = Pos2::new(c.x + s * 0.22, c.y - s * 0.22);
            let p1 = Pos2::new(c.x - s * 0.22, c.y + s * 0.22);
            painter.line_segment([p0, p1], stroke);
            painter.line_segment([p1, Pos2::new(p1.x + s * 0.22, p1.y)], stroke);
            painter.line_segment([p1, Pos2::new(p1.x, p1.y - s * 0.22)], stroke);
        }
        UiIcon::Info => {
            painter.circle_stroke(c, s * 0.34, stroke);
            painter.circle_filled(Pos2::new(c.x, c.y - s * 0.14), s * 0.055, color);
            painter.line_segment(
                [
                    Pos2::new(c.x, c.y - s * 0.02),
                    Pos2::new(c.x, c.y + s * 0.18),
                ],
                stroke,
            );
        }
        UiIcon::Network => {
            let top = Pos2::new(c.x, c.y - s * 0.24);
            let bl = Pos2::new(c.x - s * 0.26, c.y + s * 0.20);
            let br = Pos2::new(c.x + s * 0.26, c.y + s * 0.20);
            painter.line_segment([top, bl], stroke);
            painter.line_segment([top, br], stroke);
            painter.circle_filled(top, s * 0.09, color);
            painter.circle_filled(bl, s * 0.09, color);
            painter.circle_filled(br, s * 0.09, color);
        }
    }
}

/// Mengalokasikan dan menggambar ikon vektor sebagai widget inline.
pub fn icon_widget(ui: &mut Ui, icon: UiIcon, size: f32, color: Color32) -> Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    paint_icon(ui.painter(), rect, icon, color);
    response
}

/// Memilih ikon vektor sesuai `DeviceType`.
pub fn icon_for_device(device_type: DeviceType) -> UiIcon {
    match device_type {
        DeviceType::Windows => UiIcon::Computer,
        DeviceType::Android => UiIcon::Phone,
        DeviceType::Other => UiIcon::DeviceGeneric,
    }
}

/// Ferrash brand mark with clean Quiet Precision proportions.
pub fn app_logo(ui: &mut Ui, tokens: &ThemeTokens, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let painter = ui.painter();

    painter.rect_filled(rect, CornerRadius::same(RADIUS_MD), tokens.accent);
    painter.rect_stroke(
        rect,
        CornerRadius::same(RADIUS_MD),
        Stroke::new(1.0_f32, with_alpha(Color32::WHITE, if tokens.is_dark { 22 } else { 32 })),
        StrokeKind::Inside,
    );

    let s = rect.width();
    let ox = rect.left();
    let oy = rect.top();
    let white = if tokens.is_dark {
        Color32::from_rgb(15, 20, 30)
    } else {
        Color32::WHITE
    };

    let stem = Rect::from_min_size(
        Pos2::new(ox + s * 0.28, oy + s * 0.22),
        Vec2::new(s * 0.13, s * 0.56),
    );
    let top_bar = Rect::from_min_size(
        Pos2::new(ox + s * 0.28, oy + s * 0.22),
        Vec2::new(s * 0.45, s * 0.13),
    );
    let mid_bar = Rect::from_min_size(
        Pos2::new(ox + s * 0.28, oy + s * 0.44),
        Vec2::new(s * 0.35, s * 0.12),
    );
    let dot = Rect::from_min_size(
        Pos2::new(ox + s * 0.62, oy + s * 0.65),
        Vec2::splat(s * 0.13),
    );

    painter.rect_filled(stem, CornerRadius::same(1), white);
    painter.rect_filled(top_bar, CornerRadius::same(1), white);
    painter.rect_filled(mid_bar, CornerRadius::same(1), white);
    painter.rect_filled(dot, CornerRadius::same(1), white);
}

// 3. LAYOUT CONTAINERS, SELECTIVE LIQUID GLASS, & HEADERS

/// Garis pemisah 1px tipis melintang penuh.
pub fn hairline_divider(ui: &mut Ui, tokens: &ThemeTokens) {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 1.0), Sense::hover());
    ui.painter().line_segment(
        [
            Pos2::new(rect.left(), rect.center().y),
            Pos2::new(rect.right(), rect.center().y),
        ],
        Stroke::new(1.0_f32, with_alpha(tokens.border, 195)),
    );
}

/// Header halaman responsif dengan hirarki tipografi halus (menumpuk vertikal pada jendela sempit).
pub fn page_header(
    ui: &mut Ui,
    tokens: &ThemeTokens,
    title: &str,
    description: &str,
    right_content: impl FnOnce(&mut Ui),
) {
    let avail_w = ui.available_width();
    if avail_w < 540.0 {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 4.0;
            ui.add(
                Label::new(
                    RichText::new(title)
                        .size(FONT_PAGE_TITLE)
                        .strong()
                        .color(tokens.primary_text),
                )
                .wrap(),
            );
            ui.add(
                Label::new(
                    RichText::new(description)
                        .size(FONT_SECONDARY)
                        .color(tokens.secondary_text),
                )
                .wrap(),
            );
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                right_content(ui);
            });
        });
    } else {
        ui.horizontal(|ui| {
            let left_w = (avail_w - 200.0).max(200.0);
            ui.allocate_ui_with_layout(
                Vec2::new(left_w, 0.0),
                Layout::top_down(Align::LEFT),
                |ui| {
                    ui.set_max_width(left_w);
                    ui.spacing_mut().item_spacing.y = 3.0;
                    ui.add(
                        Label::new(
                            RichText::new(title)
                                .size(FONT_PAGE_TITLE)
                                .strong()
                                .color(tokens.primary_text),
                        )
                        .wrap(),
                    );
                    ui.add(
                        Label::new(
                            RichText::new(description)
                                .size(FONT_SECONDARY)
                                .color(tokens.secondary_text),
                        )
                        .wrap(),
                    );
                },
            );

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                right_content(ui);
            });
        });
    }

    ui.add_space(SPACE_MD);
    hairline_divider(ui, tokens);
    ui.add_space(SPACE_MD);
}

/// Header seksi responsif dengan aksi kanan opsional (tidak pernah tumpang tindih pada jendela sempit).
pub fn section_header(
    ui: &mut Ui,
    tokens: &ThemeTokens,
    title: &str,
    subtitle: Option<&str>,
    right_action: impl FnOnce(&mut Ui),
) {
    let avail_w = ui.available_width();
    if avail_w < 540.0 {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 3.0;
            ui.add(
                Label::new(
                    RichText::new(title)
                        .size(FONT_SECTION_TITLE)
                        .strong()
                        .color(tokens.primary_text),
                )
                .wrap(),
            );
            if let Some(sub) = subtitle {
                ui.add(
                    Label::new(
                        RichText::new(sub)
                            .size(FONT_SECONDARY)
                            .color(tokens.secondary_text),
                    )
                    .wrap(),
                );
            }
            ui.horizontal_wrapped(|ui| {
                right_action(ui);
            });
        });
    } else {
        ui.horizontal(|ui| {
            let left_w = (avail_w - 230.0).max(180.0);
            ui.allocate_ui_with_layout(
                Vec2::new(left_w, 0.0),
                Layout::top_down(Align::LEFT),
                |ui| {
                    ui.set_max_width(left_w);
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.add(
                        Label::new(
                            RichText::new(title)
                                .size(FONT_SECTION_TITLE)
                                .strong()
                                .color(tokens.primary_text),
                        )
                        .wrap(),
                    );
                    if let Some(sub) = subtitle {
                        ui.add(
                            Label::new(
                                RichText::new(sub)
                                    .size(FONT_SECONDARY)
                                    .color(tokens.secondary_text),
                            )
                            .wrap(),
                        );
                    }
                },
            );

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                right_action(ui);
            });
        });
    }
}

/// Quiet Precision elevated card surface with crisp 1px border and subtle shadow.
pub fn glass_panel<R>(
    ui: &mut Ui,
    tokens: &ThemeTokens,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> R {
    let resp = Frame::new()
        .fill(tokens.surface)
        .stroke(Stroke::new(1.0_f32, tokens.border))
        .shadow(tokens.soft_shadow)
        .corner_radius(CornerRadius::same(RADIUS_MD))
        .inner_margin(Margin::same(PANEL_PADDING))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui)
        });

    resp.inner
}

/// Clean solid surface container for secondary content and forms.
pub fn surface_panel<R>(
    ui: &mut Ui,
    tokens: &ThemeTokens,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> R {
    let resp = Frame::new()
        .fill(tokens.surface)
        .stroke(Stroke::new(1.0_f32, tokens.border))
        .corner_radius(CornerRadius::same(RADIUS_MD))
        .inner_margin(Margin::same(PANEL_PADDING))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui)
        });

    resp.inner
}

/// Grouped list/table/settings container with zero inner margin so hairline dividers span full width.
pub fn list_container<R>(
    ui: &mut Ui,
    tokens: &ThemeTokens,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> R {
    let resp = Frame::new()
        .fill(tokens.surface)
        .stroke(Stroke::new(1.0_f32, tokens.border))
        .corner_radius(CornerRadius::same(RADIUS_MD))
        .inner_margin(Margin::ZERO)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 0.0;
            add_contents(ui)
        });

    resp.inner
}

// 4. ANIMATED NAVIGATION ITEM (Soft Fluent Sidebar Item)

/// Item navigasi sidebar dengan animasi hover halus & rounded selection indicator.
pub fn nav_item(
    ui: &mut Ui,
    tokens: &ThemeTokens,
    icon: UiIcon,
    label: &str,
    active: bool,
    badge_count: Option<usize>,
) -> Response {
    let desired = Vec2::new(ui.available_width(), NAV_ITEM_HEIGHT);
    let (rect, response) = ui.allocate_exact_size(desired, Sense::click());

    let hover_t = ui.ctx().animate_bool_with_time(
        response.id.with("nav_hover"),
        response.hovered(),
        ANIM_FAST,
    );
    let active_t =
        ui.ctx()
            .animate_bool_with_time(response.id.with("nav_active"), active, ANIM_NORMAL);
    let is_pressed = response.is_pointer_button_down_on();

    let painter = ui.painter();

    // Quiet Precision fill: subtle hover lift, clean accent_soft active state
    let idle_hover = lerp_color(Color32::TRANSPARENT, tokens.hover, hover_t);
    let mut bg_fill = lerp_color(idle_hover, tokens.accent_soft, active_t);
    if is_pressed {
        bg_fill = tokens.active;
    }

    if bg_fill.a() > 0 {
        painter.rect_filled(rect, CornerRadius::same(RADIUS_SM), bg_fill);
    }

    if active_t > 0.05 {
        let rim_alpha = (active_t * if tokens.is_dark { 65.0 } else { 85.0 }) as u8;
        painter.rect_stroke(
            rect,
            CornerRadius::same(RADIUS_SM),
            Stroke::new(1.0_f32, with_alpha(tokens.accent, rim_alpha)),
            StrokeKind::Inside,
        );
    }

    // Rounded vertical selection indicator dengan animasi tumbuh halus
    if active_t > 0.02 {
        let pill_height = 18.0 * active_t;
        let pill = Rect::from_min_size(
            Pos2::new(rect.left() + 3.0, rect.center().y - pill_height * 0.5),
            Vec2::new(3.0, pill_height),
        );
        painter.rect_filled(
            pill,
            CornerRadius::same(2),
            with_alpha(tokens.accent_text, (active_t * 255.0) as u8),
        );
    }

    let icon_color = lerp_color(
        lerp_color(tokens.secondary_text, tokens.primary_text, hover_t * 0.65),
        tokens.accent_text,
        active_t,
    );
    let text_color = lerp_color(
        lerp_color(tokens.secondary_text, tokens.primary_text, hover_t * 0.8),
        tokens.primary_text,
        active_t,
    );

    let icon_rect = Rect::from_center_size(
        Pos2::new(rect.left() + 21.0, rect.center().y),
        Vec2::splat(ICON_MD),
    );
    paint_icon(painter, icon_rect, icon, icon_color);

    painter.text(
        Pos2::new(rect.left() + 40.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        FontId::proportional(FONT_BODY),
        text_color,
    );

    if let Some(count) = badge_count.filter(|c| *c > 0) {
        let count_text = count.to_string();
        let badge_rect = Rect::from_center_size(
            Pos2::new(rect.right() - 18.0, rect.center().y),
            Vec2::new(22.0, 18.0),
        );
        painter.rect_filled(
            badge_rect,
            CornerRadius::same(9),
            with_alpha(tokens.accent, if tokens.is_dark { 56 } else { 32 }),
        );
        painter.text(
            badge_rect.center(),
            Align2::CENTER_CENTER,
            count_text,
            FontId::proportional(FONT_CAPTION),
            tokens.accent_text,
        );
    }

    response.on_hover_cursor(CursorIcon::PointingHand)
}

/// Item navigasi ikon kompak untuk sidebar rail pada jendela sempit (`< 780px`).
pub fn compact_nav_item(
    ui: &mut Ui,
    tokens: &ThemeTokens,
    icon: UiIcon,
    active: bool,
    badge_count: Option<usize>,
) -> Response {
    let desired = Vec2::new(ui.available_width(), NAV_ITEM_HEIGHT + 3.0);
    let (rect, response) = ui.allocate_exact_size(desired, Sense::click());

    let hover_t = ui.ctx().animate_bool_with_time(
        response.id.with("cnav_hover"),
        response.hovered(),
        ANIM_FAST,
    );
    let active_t =
        ui.ctx()
            .animate_bool_with_time(response.id.with("cnav_active"), active, ANIM_NORMAL);
    let painter = ui.painter();

    let idle_hover = lerp_color(
        Color32::TRANSPARENT,
        with_alpha(tokens.hover, if tokens.is_dark { 185 } else { 215 }),
        hover_t,
    );
    let active_surface = tokens.accent_soft;
    let bg_fill = if response.is_pointer_button_down_on() {
        tokens.active
    } else {
        lerp_color(idle_hover, active_surface, active_t)
    };
    if bg_fill.a() > 0 {
        painter.rect_filled(rect, CornerRadius::same(RADIUS_SM), bg_fill);
    }

    if active_t > 0.02 {
        let pill_h = 18.0 * active_t;
        let pill = Rect::from_min_size(
            Pos2::new(rect.left() + 2.0, rect.center().y - pill_h * 0.5),
            Vec2::new(3.0, pill_h),
        );
        painter.rect_filled(
            pill,
            CornerRadius::same(2),
            with_alpha(tokens.accent_text, (active_t * 255.0) as u8),
        );
    }

    let icon_color = lerp_color(
        lerp_color(tokens.secondary_text, tokens.primary_text, hover_t * 0.65),
        tokens.accent_text,
        active_t,
    );
    let icon_rect = Rect::from_center_size(rect.center(), Vec2::splat(ICON_MD + 1.0));
    paint_icon(painter, icon_rect, icon, icon_color);

    if let Some(count) = badge_count.filter(|c| *c > 0) {
        let dot_center = Pos2::new(rect.right() - 10.0, rect.top() + 9.0);
        let badge_fg = if tokens.is_dark {
            Color32::from_rgb(15, 20, 30)
        } else {
            Color32::WHITE
        };
        painter.circle_filled(dot_center, 7.0, tokens.accent);
        painter.text(
            dot_center,
            Align2::CENTER_CENTER,
            count.min(9).to_string(),
            FontId::proportional(9.5),
            badge_fg,
        );
    }

    response.on_hover_cursor(CursorIcon::PointingHand)
}

// 5. ANIMATED BUTTONS (Soft Highlight + Responsive Press Feedback)

/// Helper internal menggambar tombol custom dengan transisi hover/press natural & top highlight.
#[allow(clippy::too_many_arguments)]
fn fluent_button(
    ui: &mut Ui,
    tokens: &ThemeTokens,
    label: &str,
    height: f32,
    font_size: f32,
    base_fill: Color32,
    hover_fill: Color32,
    pressed_fill: Color32,
    base_border: Color32,
    hover_border: Color32,
    text_color: Color32,
    top_highlight: Option<Color32>,
) -> Response {
    let enabled = ui.is_enabled();
    let galley = ui.painter().layout_no_wrap(
        label.to_owned(),
        FontId::proportional(font_size),
        text_color,
    );
    let pad_x = if height <= BUTTON_HEIGHT_SM {
        11.0
    } else {
        14.0
    };
    let desired = Vec2::new((galley.size().x + pad_x * 2.0).max(54.0), height);
    let (rect, response) = ui.allocate_exact_size(desired, Sense::click());

    let hover_t = ui.ctx().animate_bool_with_time(
        response.id.with("btn_hover"),
        enabled && response.hovered(),
        ANIM_FAST,
    );
    let press_t = ui.ctx().animate_bool_with_time(
        response.id.with("btn_press"),
        enabled && response.is_pointer_button_down_on(),
        0.07,
    );

    let fill = if !enabled {
        with_alpha(base_fill, 105)
    } else {
        lerp_color(
            lerp_color(base_fill, hover_fill, hover_t),
            pressed_fill,
            press_t,
        )
    };
    let border = if !enabled {
        with_alpha(base_border, 90)
    } else {
        lerp_color(base_border, hover_border, hover_t)
    };
    let final_text = if enabled {
        text_color
    } else {
        with_alpha(text_color, 130)
    };

    let _ = top_highlight;
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(RADIUS_SM), fill);
    painter.rect_stroke(
        rect,
        CornerRadius::same(RADIUS_SM),
        Stroke::new(1.0_f32, border),
        StrokeKind::Inside,
    );

    if response.has_focus() {
        painter.rect_stroke(
            rect.expand(1.0),
            CornerRadius::same(RADIUS_SM + 1),
            Stroke::new(1.5_f32, tokens.accent_text),
            StrokeKind::Outside,
        );
    }

    // Sedikit pergeseran 0.5px saat ditekan memberi feedback taktil natural
    let text_pos = Pos2::new(
        rect.center().x - galley.size().x * 0.5,
        rect.center().y - galley.size().y * 0.5 + press_t * 0.5,
    );
    let final_galley = ui.painter().layout_no_wrap(
        label.to_owned(),
        FontId::proportional(font_size),
        final_text,
    );
    painter.galley(text_pos, final_galley, final_text);

    if enabled {
        response.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        response
    }
}

/// Primary action button with Quiet Precision accent & high-contrast foreground text.
pub fn primary_button(ui: &mut Ui, tokens: &ThemeTokens, label: &str) -> Response {
    let fg = if tokens.is_dark {
        Color32::from_rgb(15, 20, 30)
    } else {
        Color32::WHITE
    };
    fluent_button(
        ui,
        tokens,
        label,
        BUTTON_HEIGHT,
        FONT_BODY,
        tokens.accent,
        tokens.accent_hover,
        tokens.accent_pressed,
        tokens.accent,
        tokens.accent_hover,
        fg,
        None,
    )
}

/// Tombol sekunder dengan permukaan halus, soft border lift saat hover, dan press feedback.
pub fn secondary_button(ui: &mut Ui, tokens: &ThemeTokens, label: &str) -> Response {
    fluent_button(
        ui,
        tokens,
        label,
        BUTTON_HEIGHT,
        FONT_BODY,
        tokens.surface,
        tokens.hover,
        tokens.active,
        tokens.border,
        lerp_color(tokens.border, tokens.accent_text, 0.35),
        tokens.primary_text,
        Some(with_alpha(
            tokens.highlight_rim,
            if tokens.is_dark { 18 } else { 180 },
        )),
    )
}

/// Tombol sekunder kompak untuk aksi di dalam baris daftar/tabel.
pub fn compact_button(ui: &mut Ui, tokens: &ThemeTokens, label: &str) -> Response {
    fluent_button(
        ui,
        tokens,
        label,
        BUTTON_HEIGHT_SM,
        FONT_SECONDARY,
        tokens.surface,
        tokens.hover,
        tokens.active,
        tokens.border,
        lerp_color(tokens.border, tokens.accent_text, 0.35),
        tokens.primary_text,
        Some(with_alpha(
            tokens.highlight_rim,
            if tokens.is_dark { 14 } else { 160 },
        )),
    )
}

/// Tombol aksi berbahaya (Cancel, Reject, Clear History) dengan transisi hover/press halus.
pub fn danger_button(ui: &mut Ui, tokens: &ThemeTokens, label: &str) -> Response {
    fluent_button(
        ui,
        tokens,
        label,
        BUTTON_HEIGHT,
        FONT_BODY,
        with_alpha(tokens.error, 20),
        with_alpha(tokens.error, 38),
        with_alpha(tokens.error, 56),
        with_alpha(tokens.error, 96),
        with_alpha(tokens.error, 165),
        tokens.error,
        None,
    )
}

/// Tombol ikon kompak dengan hover fade & press feedback responsif.
pub fn icon_button(
    ui: &mut Ui,
    tokens: &ThemeTokens,
    icon: UiIcon,
    tooltip: &str,
    tint: Option<Color32>,
) -> Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(ICON_BUTTON_SIZE), Sense::click());
    let hover_t = ui.ctx().animate_bool_with_time(
        response.id.with("ibtn_hover"),
        response.hovered(),
        ANIM_FAST,
    );
    let painter = ui.painter();

    let bg = if response.is_pointer_button_down_on() {
        tokens.active
    } else {
        lerp_color(Color32::TRANSPARENT, tokens.hover, hover_t)
    };
    if bg.a() > 0 {
        painter.rect_filled(rect, CornerRadius::same(RADIUS_SM), bg);
    }

    if response.has_focus() {
        painter.rect_stroke(
            rect,
            CornerRadius::same(RADIUS_SM),
            Stroke::new(1.5_f32, tokens.accent_text),
            StrokeKind::Inside,
        );
    }

    let color =
        tint.unwrap_or_else(|| lerp_color(tokens.secondary_text, tokens.primary_text, hover_t));
    let icon_rect = Rect::from_center_size(rect.center(), Vec2::splat(ICON_SM));
    paint_icon(painter, icon_rect, icon, color);

    response
        .on_hover_cursor(CursorIcon::PointingHand)
        .on_hover_text(tooltip)
}

/// Quiet Precision animated pill toggle switch (40x22) matching macOS and Android FerrashSwitch.
pub fn toggle_switch(ui: &mut Ui, tokens: &ThemeTokens, checked: &mut bool) -> Response {
    let desired = Vec2::new(40.0, 22.0);
    let (rect, mut response) = ui.allocate_exact_size(desired, Sense::click());

    if response.clicked() {
        *checked = !*checked;
        response.mark_changed();
    }

    let on_t = ui
        .ctx()
        .animate_bool_with_time(response.id.with("toggle_on"), *checked, ANIM_FAST);
    let hover_t = ui.ctx().animate_bool_with_time(
        response.id.with("toggle_hover"),
        response.hovered(),
        ANIM_FAST,
    );

    let off_track = tokens.surface_subtle;
    let on_track = lerp_color(tokens.accent, tokens.accent_hover, hover_t * 0.55);
    let track_fill = lerp_color(off_track, on_track, on_t);

    let off_border = if tokens.is_dark {
        Color32::from_rgb(75, 85, 103)
    } else {
        Color32::from_rgb(192, 199, 212)
    };
    let border_color = lerp_color(
        lerp_color(off_border, tokens.secondary_text, hover_t * 0.35),
        on_track,
        on_t,
    );

    let off_thumb = tokens.secondary_text;
    let on_thumb = if tokens.is_dark {
        Color32::from_rgb(15, 20, 30)
    } else {
        Color32::WHITE
    };
    let thumb_color = lerp_color(off_thumb, on_thumb, on_t);

    let painter = ui.painter();
    let radius = rect.height() * 0.5;
    painter.rect_filled(rect, CornerRadius::same(radius.round() as u8), track_fill);
    painter.rect_stroke(
        rect,
        CornerRadius::same(radius.round() as u8),
        Stroke::new(1.0_f32, border_color),
        StrokeKind::Inside,
    );

    let thumb_radius = 7.5_f32;
    let min_x = rect.left() + radius;
    let max_x = rect.right() - radius;
    let thumb_center = Pos2::new(min_x + (max_x - min_x) * on_t, rect.center().y);
    painter.circle_filled(thumb_center, thumb_radius, thumb_color);

    response.on_hover_cursor(CursorIcon::PointingHand)
}

// 6. STATUS INDICATOR & SMOOTH PROGRESS BAR

/// Indikator status elegan dengan soft halo tipis (selalu tampil `● Label` baik di LTR maupun RTL).
pub fn status_indicator(ui: &mut Ui, tokens: &ThemeTokens, label: &str, dot_color: Color32) {
    let is_rtl = ui.layout().main_dir() == Direction::RightToLeft;
    let draw_dot = |ui: &mut Ui| {
        let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(11.0), Sense::hover());
        let center = dot_rect.center();
        ui.painter().circle_filled(
            center,
            5.2,
            with_alpha(dot_color, if tokens.is_dark { 42 } else { 36 }),
        );
        ui.painter().circle_filled(center, 3.0, dot_color);
    };

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 5.0;
        if is_rtl {
            ui.label(
                RichText::new(label)
                    .size(FONT_SECONDARY)
                    .color(tokens.primary_text),
            );
            draw_dot(ui);
        } else {
            draw_dot(ui);
            ui.label(
                RichText::new(label)
                    .size(FONT_SECONDARY)
                    .color(tokens.primary_text),
            );
        }
    });
}

/// Progress bar modern dengan ujung membulat sempurna, animasi nilai mulus, dan top specular sheen.
pub fn progress_bar(
    ui: &mut Ui,
    tokens: &ThemeTokens,
    id_salt: &str,
    fraction: f32,
    fill_color: Color32,
) {
    let target = fraction.clamp(0.0, 1.0);
    let animated = ui.ctx().animate_value_with_time(
        ui.id().with("smooth_progress").with(id_salt),
        target,
        ANIM_NORMAL,
    );

    let (rect, _) = ui.allocate_exact_size(
        Vec2::new(ui.available_width(), PROGRESS_BAR_HEIGHT),
        Sense::hover(),
    );

    let painter = ui.painter();
    let radius = CornerRadius::same(4);
    painter.rect_filled(rect, radius, tokens.active);

    if animated > 0.002 {
        let filled_w = (rect.width() * animated).max(PROGRESS_BAR_HEIGHT);
        let filled_rect = Rect::from_min_size(
            rect.min,
            Vec2::new(filled_w.min(rect.width()), rect.height()),
        );
        painter.rect_filled(filled_rect, radius, fill_color);

        // Gentle specular highlight pada bagian atas progress bar
        let sheen = Rect::from_min_size(
            filled_rect.min,
            Vec2::new(filled_rect.width(), filled_rect.height() * 0.45),
        );
        painter.rect_filled(sheen, radius, Color32::from_white_alpha(38));
    }
}

// 7. LIST ITEMS (DEVICE LIST ITEM & FILE LIST ITEM)

/// Aksi yang bisa dipicu dari satu baris perangkat.
pub enum DeviceRowAction {
    Select,
    PrimaryAction,
    TrustDevice,
    CopyIp,
}

/// Helper sel tabel berlebar tetap agar header kolom dan isi baris selalu sejajar presisi.
pub fn table_cell(ui: &mut Ui, width: f32, height: f32, add_contents: impl FnOnce(&mut Ui)) {
    ui.allocate_ui_with_layout(
        Vec2::new(width, height),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_min_width(width);
            ui.set_max_width(width);
            add_contents(ui);
        },
    );
}

/// True bila lebar area tidak cukup untuk tabel 4 kolom dan baris harus beralih ke mode kartu 2-baris.
pub fn is_compact_device_layout(avail_width: f32) -> bool {
    avail_width < 600.0
}

/// Menghitung lebar kolom tabel Nearby Devices secara konsisten untuk header & baris
/// dengan reservasi eksplisit untuk status + tombol di sisi kanan agar tidak pernah tumpang tindih.
pub fn device_table_columns(avail_width: f32) -> (f32, f32, f32, bool) {
    let show_type = avail_width >= 740.0;
    let right_reserve = 228.0;
    let icon_and_gaps = if show_type {
        ICON_MD + SPACE_MD * 4.0
    } else {
        ICON_MD + SPACE_MD * 3.0
    };
    let type_w = if show_type { 86.0 } else { 0.0 };
    let ip_w = 134.0;
    let remaining_for_name = avail_width - right_reserve - icon_and_gaps - type_w - ip_w;
    let name_w = remaining_for_name.clamp(110.0, 260.0);
    (name_w, type_w, ip_w, show_type)
}

/// Baris perangkat responsif (tabel pada jendela lebar, kartu 2-baris pada jendela sempit).
#[allow(clippy::too_many_arguments)]
pub fn device_list_item(
    ui: &mut Ui,
    tokens: &ThemeTokens,
    lang: AppLanguage,
    device: &Device,
    is_selected: bool,
    is_trusted: bool,
    action_label: Option<&str>,
) -> Option<DeviceRowAction> {
    let mut result = None;
    let s = tr(lang);

    let interact_id = ui.id().with("device_row_interact").with(&device.id);
    let prev_hover = ui.ctx().memory(|m| {
        m.data
            .get_temp::<bool>(interact_id.with("was_hovered"))
            .unwrap_or(false)
    });
    let hover_t = ui.ctx().animate_bool_with_time(
        interact_id.with("row_hover_anim"),
        prev_hover && !is_selected,
        ANIM_FAST,
    );
    let select_t =
        ui.ctx()
            .animate_bool_with_time(interact_id.with("row_sel_anim"), is_selected, ANIM_NORMAL);

    let hover_bg = lerp_color(
        Color32::TRANSPARENT,
        with_alpha(tokens.hover, if tokens.is_dark { 140 } else { 180 }),
        hover_t,
    );
    let sel_bg = with_alpha(tokens.accent, if tokens.is_dark { 32 } else { 22 });
    let row_bg = lerp_color(hover_bg, sel_bg, select_t);

    let row_resp = Frame::new()
        .fill(row_bg)
        .inner_margin(Margin::symmetric(14, 9))
        .show(ui, |ui| {
            ui.set_min_height(LIST_ROW_HEIGHT - 18.0);
            ui.set_width(ui.available_width());

            let avail_w = ui.available_width();
            let icon_color = lerp_color(tokens.secondary_text, tokens.accent_text, select_t);
            let dot_color = connection_status_color(tokens, device.status);
            let status_text = connection_status_label(lang, device.status);
            let can_trust = !is_trusted
                && device
                    .cert_fingerprint
                    .as_deref()
                    .is_some_and(|fp| fp.len() == 64);

            if is_compact_device_layout(avail_w) {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 5.0;
                    // Baris 1: Ikon + Nama perangkat (truncate) + Status
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = SPACE_SM;
                        icon_widget(ui, icon_for_device(device.device_type), ICON_MD, icon_color);
                        let name_w = (ui.available_width() - 125.0).max(90.0);
                        table_cell(ui, name_w, 20.0, |ui| {
                            ui.add(
                                Label::new(
                                    RichText::new(&device.name)
                                        .size(FONT_BODY)
                                        .strong()
                                        .color(tokens.primary_text),
                                )
                                .truncate(),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let status_resp = ui
                                .horizontal(|ui| {
                                    status_indicator(ui, tokens, status_text, dot_color);
                                })
                                .response;
                            if let Some(err) = device.last_error.as_deref() {
                                status_resp.on_hover_text(err);
                            }
                        });
                    });

                    // Baris 2: Alamat IP + Jenis + lencana Tepercaya di kiri, tombol aksi di kanan
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = SPACE_SM;
                        let meta = if is_trusted {
                            format!(
                                "{}  •  {}  •  {}",
                                device.ip_address,
                                device_type_label(lang, device.device_type),
                                s.btn_trusted_badge
                            )
                        } else {
                            format!(
                                "{}  •  {}",
                                device.ip_address,
                                device_type_label(lang, device.device_type)
                            )
                        };
                        let meta_w = (ui.available_width() - 120.0).max(90.0);
                        table_cell(ui, meta_w, 24.0, |ui| {
                            ui.add(
                                Label::new(
                                    RichText::new(meta)
                                        .size(FONT_SECONDARY)
                                        .color(tokens.secondary_text),
                                )
                                .truncate(),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if let Some(btn_label) = action_label {
                                let is_connecting = device.status == ConnectionStatus::Connecting;
                                ui.add_enabled_ui(!is_connecting, |ui| {
                                    let label = if is_connecting {
                                        s.btn_connecting
                                    } else {
                                        btn_label
                                    };
                                    if compact_button(ui, tokens, label).clicked() {
                                        result = Some(DeviceRowAction::PrimaryAction);
                                    }
                                });
                            } else if is_selected {
                                ui.label(
                                    RichText::new(s.btn_selected)
                                        .size(FONT_SECONDARY)
                                        .strong()
                                        .color(tokens.accent_text),
                                );
                            }
                        });
                    });
                });
            } else {
                let (name_w, type_w, ip_w, show_type_col) = device_table_columns(avail_w);

                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = SPACE_MD;

                    icon_widget(ui, icon_for_device(device.device_type), ICON_MD, icon_color);

                    table_cell(ui, name_w, 22.0, |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        let display_name = if is_trusted {
                            format!("{} ★", device.name)
                        } else {
                            device.name.clone()
                        };
                        let resp = ui.add(
                            Label::new(
                                RichText::new(display_name)
                                    .size(FONT_BODY)
                                    .strong()
                                    .color(tokens.primary_text),
                            )
                            .truncate(),
                        );
                        if is_trusted {
                            resp.on_hover_text(s.btn_trusted_badge);
                        }
                    });

                    if show_type_col {
                        table_cell(ui, type_w, 22.0, |ui| {
                            ui.add(
                                Label::new(
                                    RichText::new(device_type_label(lang, device.device_type))
                                        .size(FONT_SECONDARY)
                                        .color(tokens.secondary_text),
                                )
                                .truncate(),
                            );
                        });
                    }

                    table_cell(ui, ip_w, 22.0, |ui| {
                        ui.add(
                            Label::new(
                                RichText::new(&device.ip_address)
                                    .size(FONT_SECONDARY)
                                    .monospace()
                                    .color(tokens.secondary_text),
                            )
                            .truncate(),
                        );
                    });

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = SPACE_SM;

                        if let Some(btn_label) = action_label {
                            let is_connecting = device.status == ConnectionStatus::Connecting;
                            ui.add_enabled_ui(!is_connecting, |ui| {
                                let label = if is_connecting {
                                    s.btn_connecting
                                } else {
                                    btn_label
                                };
                                if compact_button(ui, tokens, label).clicked() {
                                    result = Some(DeviceRowAction::PrimaryAction);
                                }
                            });
                        } else if is_selected {
                            ui.label(
                                RichText::new(s.btn_selected)
                                    .size(FONT_SECONDARY)
                                    .strong()
                                    .color(tokens.accent_text),
                            );
                        }

                        let status_resp = ui
                            .horizontal(|ui| {
                                status_indicator(ui, tokens, status_text, dot_color);
                            })
                            .response;
                        if let Some(err) = device.last_error.as_deref() {
                            status_resp.on_hover_text(err);
                        }
                    });
                });
            }
            let _ = can_trust;
        })
        .response;

    if select_t > 0.02 {
        let full_h = (row_resp.rect.height() - 14.0).max(12.0);
        let h = full_h * select_t;
        let indicator = Rect::from_min_size(
            Pos2::new(
                row_resp.rect.left() + 3.0,
                row_resp.rect.center().y - h * 0.5,
            ),
            Vec2::new(3.0, h),
        );
        ui.painter().rect_filled(
            indicator,
            CornerRadius::same(2),
            with_alpha(tokens.accent_text, (select_t * 255.0) as u8),
        );
    }

    let interact = ui.interact(row_resp.rect, interact_id, Sense::click());
    ui.ctx().memory_mut(|m| {
        m.data
            .insert_temp(interact_id.with("was_hovered"), interact.hovered())
    });

    if interact.clicked() && result.is_none() {
        result = Some(DeviceRowAction::Select);
    }

    let can_trust_menu = !is_trusted
        && device
            .cert_fingerprint
            .as_deref()
            .is_some_and(|fp| fp.len() == 64);

    interact.context_menu(|ui| {
        if ui.button(s.ctx_select_device).clicked() {
            result = Some(DeviceRowAction::Select);
            ui.close_menu();
        }
        if action_label.is_some() && ui.button(s.ctx_send_to_device).clicked() {
            result = Some(DeviceRowAction::PrimaryAction);
            ui.close_menu();
        }
        if can_trust_menu && ui.button(s.ctx_trust_device).clicked() {
            result = Some(DeviceRowAction::TrustDevice);
            ui.close_menu();
        }
        if ui.button(s.ctx_copy_ip).clicked() {
            ui.ctx().copy_text(device.ip_address.clone());
            result = Some(DeviceRowAction::CopyIp);
            ui.close_menu();
        }
    });

    result
}

/// Baris file terpilih kompak pada halaman Send (mengembalikan `true` jika tombol hapus diklik).
pub fn file_list_item(
    ui: &mut Ui,
    tokens: &ThemeTokens,
    lang: AppLanguage,
    file: &SelectedFile,
) -> bool {
    let mut removed = false;
    let s = tr(lang);

    Frame::new()
        .inner_margin(Margin::symmetric(14, 7))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = SPACE_SM;
                icon_widget(ui, UiIcon::File, ICON_MD, tokens.secondary_text);

                let right_reserved = 120.0;
                let name_w = (ui.available_width() - right_reserved).max(80.0);

                table_cell(ui, name_w, 22.0, |ui| {
                    ui.add(
                        Label::new(
                            RichText::new(&file.name)
                                .size(FONT_BODY)
                                .color(tokens.primary_text),
                        )
                        .truncate(),
                    )
                    .on_hover_text(file.path.display().to_string());
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = SPACE_SM;
                    if icon_button(
                        ui,
                        tokens,
                        UiIcon::Close,
                        s.ctx_remove_file,
                        Some(tokens.secondary_text),
                    )
                    .clicked()
                    {
                        removed = true;
                    }
                    ui.label(
                        RichText::new(format_bytes(file.size_bytes))
                            .size(FONT_SECONDARY)
                            .monospace()
                            .color(tokens.secondary_text),
                    );
                });
            });
        });

    removed
}

// 8. EMPTY STATE, ERROR STATE, & SETTINGS ROW

/// Empty state tenang dengan wadah ikon bulat halus & pesan natural.
pub fn empty_state(ui: &mut Ui, tokens: &ThemeTokens, icon: UiIcon, title: &str, subtitle: &str) {
    Frame::new()
        .inner_margin(Margin::symmetric(20, 18))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.vertical_centered(|ui| {
                ui.spacing_mut().item_spacing.y = SPACE_XS + 1.0;

                // Subtle soft badge di belakang ikon
                let (badge_rect, _) = ui.allocate_exact_size(Vec2::splat(38.0), Sense::hover());
                ui.painter()
                    .rect_filled(badge_rect, CornerRadius::same(10), tokens.surface_subtle);
                ui.painter().rect_stroke(
                    badge_rect,
                    CornerRadius::same(10),
                    Stroke::new(1.0_f32, with_alpha(tokens.border, 170)),
                    StrokeKind::Inside,
                );
                let icon_rect = Rect::from_center_size(badge_rect.center(), Vec2::splat(18.0));
                paint_icon(ui.painter(), icon_rect, icon, tokens.secondary_text);

                ui.add_space(4.0);
                ui.add(
                    Label::new(
                        RichText::new(title)
                            .size(FONT_BODY)
                            .strong()
                            .color(tokens.primary_text),
                    )
                    .wrap(),
                );
                ui.add(
                    Label::new(
                        RichText::new(subtitle)
                            .size(FONT_SECONDARY)
                            .color(tokens.secondary_text),
                    )
                    .wrap(),
                );
            });
        });
}

/// Komponen error state inline yang jelas namun tetap tenang.
pub fn error_state(ui: &mut Ui, tokens: &ThemeTokens, message: &str) {
    Frame::new()
        .fill(with_alpha(tokens.error, 20))
        .stroke(Stroke::new(1.0_f32, with_alpha(tokens.error, 105)))
        .corner_radius(CornerRadius::same(RADIUS_SM))
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = SPACE_SM;
                icon_widget(ui, UiIcon::Alert, ICON_SM, tokens.error);
                ui.add(
                    Label::new(
                        RichText::new(message)
                            .size(FONT_SECONDARY)
                            .color(tokens.primary_text),
                    )
                    .wrap(),
                );
            });
        });
}

/// Baris pengaturan bergaya Windows 11 Settings (responsif: tumpuk vertikal saat jendela sempit).
pub fn settings_row(
    ui: &mut Ui,
    tokens: &ThemeTokens,
    title: &str,
    description: &str,
    control: impl FnOnce(&mut Ui),
) {
    Frame::new()
        .inner_margin(Margin::symmetric(16, 13))
        .show(ui, |ui| {
            ui.set_min_height(SETTINGS_ROW_MIN_HEIGHT - 26.0);
            ui.set_width(ui.available_width());

            let avail_w = ui.available_width();
            let narrow = avail_w < 580.0;
            if narrow {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    ui.add(
                        Label::new(
                            RichText::new(title)
                                .size(FONT_BODY)
                                .color(tokens.primary_text),
                        )
                        .wrap(),
                    );
                    ui.add(
                        Label::new(
                            RichText::new(description)
                                .size(FONT_SECONDARY)
                                .color(tokens.secondary_text),
                        )
                        .wrap(),
                    );
                    ui.add_space(4.0);
                    control(ui);
                });
            } else {
                ui.horizontal(|ui| {
                    let label_w = (avail_w - 235.0).clamp(180.0, avail_w * 0.58);
                    ui.allocate_ui_with_layout(
                        Vec2::new(label_w, 0.0),
                        Layout::top_down(Align::LEFT),
                        |ui| {
                            ui.set_max_width(label_w);
                            ui.spacing_mut().item_spacing.y = 2.0;
                            ui.add(
                                Label::new(
                                    RichText::new(title)
                                        .size(FONT_BODY)
                                        .color(tokens.primary_text),
                                )
                                .wrap(),
                            );
                            ui.add(
                                Label::new(
                                    RichText::new(description)
                                        .size(FONT_SECONDARY)
                                        .color(tokens.secondary_text),
                                )
                                .wrap(),
                            );
                        },
                    );

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        control(ui);
                    });
                });
            }
        });
}

// 9. SEMANTIC COLOR MAPPING HELPERS

pub fn connection_status_color(tokens: &ThemeTokens, status: ConnectionStatus) -> Color32 {
    match status {
        ConnectionStatus::Connected => tokens.success,
        ConnectionStatus::Discovered => tokens.accent_text,
        ConnectionStatus::Connecting => tokens.warning,
        ConnectionStatus::Disconnected => tokens.error,
    }
}

pub fn transfer_status_color(tokens: &ThemeTokens, status: TransferStatus) -> Color32 {
    match status {
        TransferStatus::Completed => tokens.success,
        TransferStatus::Failed => tokens.error,
        TransferStatus::Cancelled => tokens.secondary_text,
        TransferStatus::Waiting
        | TransferStatus::Connecting
        | TransferStatus::Paused
        | TransferStatus::Interrupted => tokens.warning,
        TransferStatus::Transferring | TransferStatus::Resuming | TransferStatus::Verifying => {
            tokens.accent_text
        }
    }
}
