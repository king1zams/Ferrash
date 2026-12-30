//! Sidebar responsif Ferrash — Translucent Soft Fluent NavigationView.
//!
//! - Jendela lebar/sedang (`>= 780px`): sidebar penuh (`222px`) dengan label & status koneksi.
//! - Jendela sempit (`< 780px`): rail ikon kompak (`66px`) dengan tooltip agar area konten tetap lega.

use crate::config::{AppLanguage, APP_NAME, APP_VERSION};
use crate::i18n::tr;
use crate::ui::components::{
    app_logo, compact_nav_item, hairline_divider, nav_item, status_indicator, UiIcon,
};
use crate::ui::theme::{
    with_alpha, ThemeTokens, FONT_BODY, FONT_CAPTION, RADIUS_MD, SIDEBAR_WIDTH, SPACE_MD, SPACE_SM,
    SPACE_XS,
};
use egui::{Context, CornerRadius, Frame, Margin, Pos2, RichText, Sense, Stroke, Vec2};

const COMPACT_SIDEBAR_WIDTH: f32 = 66.0;
const COMPACT_BREAKPOINT: f32 = 780.0;

/// Halaman navigasi utama aplikasi Ferrash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NavPage {
    Overview,
    Send,
    Receive,
    History,
    Settings,
}

/// Informasi ringkas yang ditampilkan di Sidebar.
pub struct SidebarData<'a> {
    pub lang: AppLanguage,
    pub active_page: NavPage,
    pub selected_files_count: usize,
    pub incoming_requests_count: usize,
    pub listener_active: bool,
    pub discovery_enabled: bool,
    pub port: u16,
    pub status_label: &'a str,
}

/// Merender sidebar responsif di sisi kiri jendela dan mengembalikan halaman baru jika diklik.
pub fn render_sidebar(
    ctx: &Context,
    tokens: &ThemeTokens,
    data: &SidebarData<'_>,
) -> Option<NavPage> {
    let mut clicked_page = None;
    let s = tr(data.lang);
    let compact = ctx.screen_rect().width() < COMPACT_BREAKPOINT;
    let panel_width = if compact {
        COMPACT_SIDEBAR_WIDTH
    } else {
        SIDEBAR_WIDTH
    };
    let h_margin = if compact { 8 } else { 11 };

    let panel_resp = egui::SidePanel::left("ferrash_sidebar")
        .resizable(false)
        .exact_width(panel_width)
        .frame(
            Frame::new()
                .fill(tokens.sidebar)
                .stroke(Stroke::NONE)
                .inner_margin(Margin::symmetric(h_margin, 16)),
        )
        .show(ctx, |ui| {
            ui.spacing_mut().item_spacing.y = SPACE_XS;

            // Brand Header
            if compact {
                ui.vertical_centered(|ui| {
                    app_logo(ui, tokens, 30.0);
                });
            } else {
                Frame::new()
                    .inner_margin(Margin::symmetric(6, 4))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 10.0;
                            app_logo(ui, tokens, 29.0);
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 0.0;
                                ui.label(
                                    RichText::new(APP_NAME)
                                        .size(FONT_BODY + 1.5)
                                        .strong()
                                        .color(tokens.primary_text),
                                );
                                ui.label(
                                    RichText::new(format!("v{APP_VERSION}"))
                                        .size(FONT_CAPTION)
                                        .color(tokens.secondary_text),
                                );
                            });
                        });
                    });
            }

            ui.add_space(SPACE_SM);
            hairline_divider(ui, tokens);
            ui.add_space(SPACE_SM);

            // Navigasi Utama
            let items = [
                (NavPage::Overview, UiIcon::Overview, s.nav_home, s.nav_home_hint, None),
                (
                    NavPage::Send,
                    UiIcon::Send,
                    s.nav_send,
                    s.nav_send_hint,
                    Some(data.selected_files_count),
                ),
                (
                    NavPage::Receive,
                    UiIcon::Receive,
                    s.nav_receive,
                    s.nav_receive_hint,
                    Some(data.incoming_requests_count),
                ),
                (NavPage::History, UiIcon::History, s.nav_history, s.nav_history_hint, None),
            ];

            for (page, icon, label, hint, badge) in items {
                let resp = if compact {
                    compact_nav_item(ui, tokens, icon, data.active_page == page, badge)
                } else {
                    nav_item(ui, tokens, icon, label, data.active_page == page, badge)
                };
                if resp.on_hover_text(hint).clicked() {
                    clicked_page = Some(page);
                }
            }

            // Footer di bagian bawah tanpa overlap pada jendela pendek
            let footer_reserved_height = if compact { 92.0 } else { 122.0 };
            let spacer = (ui.available_height() - footer_reserved_height).max(SPACE_MD);
            ui.add_space(spacer);

            hairline_divider(ui, tokens);
            ui.add_space(SPACE_SM);

            let settings_resp = if compact {
                compact_nav_item(
                    ui,
                    tokens,
                    UiIcon::Settings,
                    data.active_page == NavPage::Settings,
                    None,
                )
            } else {
                nav_item(
                    ui,
                    tokens,
                    UiIcon::Settings,
                    s.nav_settings,
                    data.active_page == NavPage::Settings,
                    None,
                )
            };
            if settings_resp.on_hover_text(s.nav_settings_hint).clicked() {
                clicked_page = Some(NavPage::Settings);
            }

            ui.add_space(SPACE_SM);

            let dot_color = if data.listener_active {
                tokens.success
            } else {
                tokens.error
            };
            let sub = if !data.listener_active {
                s.sidebar_check_wifi
            } else if data.discovery_enabled {
                s.sidebar_wifi_active
            } else {
                s.sidebar_discovery_off
            };
            let _ = data.port;

            if compact {
                ui.vertical_centered(|ui| {
                    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(26.0), Sense::hover());
                    ui.painter().circle_filled(
                        rect.center(),
                        7.5,
                        with_alpha(dot_color, if tokens.is_dark { 42 } else { 36 }),
                    );
                    ui.painter().circle_filled(rect.center(), 4.0, dot_color);
                    resp.on_hover_text(format!("{} • {}", data.status_label, sub));
                });
            } else {
                Frame::new()
                    .fill(tokens.surface)
                    .stroke(Stroke::new(1.0_f32, tokens.border))
                    .corner_radius(CornerRadius::same(RADIUS_MD - 2))
                    .inner_margin(Margin::symmetric(10, 8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 3.0;
                            status_indicator(ui, tokens, data.status_label, dot_color);
                            ui.label(
                                RichText::new(sub)
                                    .size(FONT_CAPTION)
                                    .color(tokens.secondary_text),
                            );
                        });
                    });
            }
        });

    let r = panel_resp.response.rect;
    let painter = ctx.layer_painter(panel_resp.response.layer_id);
    painter.line_segment(
        [
            Pos2::new(r.right(), r.top()),
            Pos2::new(r.right(), r.bottom()),
        ],
        Stroke::new(1.0_f32, with_alpha(tokens.border, 210)),
    );
    painter.line_segment(
        [
            Pos2::new(r.right() - 1.0, r.top()),
            Pos2::new(r.right() - 1.0, r.bottom()),
        ],
        Stroke::new(
            1.0_f32,
            with_alpha(tokens.highlight_rim, if tokens.is_dark { 12 } else { 140 }),
        ),
    );

    clicked_page
}
