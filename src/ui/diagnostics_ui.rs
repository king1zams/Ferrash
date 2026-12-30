//! Connection Diagnostics modal UI for Ferrash Windows (Quiet Precision aesthetic).
//!
//! Displays:
//! - 6-stage visual connection pipeline (`Discovery -> Address -> TCP -> TLS -> Handshake -> Ready`)
//! - Actionable failure explanation & suggested recovery step
//! - Safe read-only `Run Diagnostics` checks breakdown
//! - Expandable Technical Details (IP, family, port, stage, machine error code, raw OS error, timestamp)
//! - Retry button ONLY when `diagnostic.is_retryable` is true

use crate::config::AppLanguage;
use crate::network::diagnostics::{ConnectionDiagnostic, DiagnosticStage};
use crate::ui::components::{
    hairline_divider, icon_widget, primary_button, secondary_button, UiIcon,
};
use crate::ui::theme::{
    with_alpha, ThemeTokens, DIALOG_PADDING, FONT_BODY, FONT_CAPTION, FONT_SECONDARY,
    FONT_SECTION_TITLE, ICON_SM, RADIUS_LG, RADIUS_MD, RADIUS_SM, SPACE_MD, SPACE_SM,
};
use egui::{
    Align, Align2, Area, Color32, Context, CornerRadius, Frame, Id, Key, Label, Layout, Margin,
    Order, RichText, Sense, Stroke, Vec2,
};

pub enum DiagnosticsDialogAction {
    RunDiagnostics,
    RetryConnection,
    Close,
}

#[allow(clippy::too_many_arguments)]
pub fn render_connection_diagnostics_dialog(
    ctx: &Context,
    tokens: &ThemeTokens,
    lang: AppLanguage,
    diagnostic: Option<&ConnectionDiagnostic>,
    running: bool,
    target_label: &str,
    show_technical: &mut bool,
) -> Option<DiagnosticsDialogAction> {
    let mut action = None;
    let id_lang = lang == AppLanguage::Indonesian;

    let screen = ctx.screen_rect();
    Area::new(Id::new("diagnostics_modal_scrim"))
        .order(Order::Middle)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            let (rect, _) = ui.allocate_exact_size(screen.size(), Sense::click());
            ui.painter().rect_filled(
                rect,
                CornerRadius::ZERO,
                Color32::from_black_alpha(if tokens.is_dark { 150 } else { 88 }),
            );
        });

    if ctx.input(|i| i.key_pressed(Key::Escape)) {
        return Some(DiagnosticsDialogAction::Close);
    }

    let modal_w = (screen.width() - 48.0).clamp(320.0, 580.0);

    egui::Window::new("connection_diagnostics_modal")
        .title_bar(false)
        .collapsible(false)
        .resizable(false)
        .order(Order::Foreground)
        .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
        .fixed_size(Vec2::new(modal_w, 0.0))
        .frame(
            Frame::new()
                .fill(tokens.elevated)
                .stroke(Stroke::new(1.0_f32, tokens.border))
                .corner_radius(CornerRadius::same(RADIUS_LG))
                .shadow(tokens.dialog_shadow)
                .inner_margin(Margin::same(DIALOG_PADDING)),
        )
        .show(ctx, |ui| {
            ui.set_width(modal_w - (DIALOG_PADDING as f32 * 2.0));
            ui.spacing_mut().item_spacing.y = SPACE_MD;

            // Header
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = SPACE_SM;
                let (icon, color) = match diagnostic {
                    Some(d) if d.is_success() => (UiIcon::Check, tokens.success),
                    Some(_) => (UiIcon::Alert, tokens.error),
                    None => (UiIcon::Info, tokens.accent_text),
                };
                icon_widget(ui, icon, 18.0, color);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.label(
                        RichText::new(if id_lang {
                            "Diagnostik Koneksi"
                        } else {
                            "Connection Diagnostics"
                        })
                        .size(FONT_SECTION_TITLE)
                        .strong()
                        .color(tokens.primary_text),
                    );
                    ui.label(
                        RichText::new(target_label)
                            .size(FONT_SECONDARY)
                            .color(tokens.secondary_text),
                    );
                });
            });

            hairline_divider(ui, tokens);

            let max_body_h = (screen.height() - 185.0).max(200.0);
            egui::ScrollArea::vertical()
                .id_salt("diagnostics_modal_scroll")
                .max_height(max_body_h)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = SPACE_MD;

                    // 6-stage pipeline bar: Discovery -> Address -> TCP -> TLS -> Handshake -> Ready
                    render_stage_pipeline(ui, tokens, lang, diagnostic, running);

            if running {
                Frame::new()
                    .fill(tokens.surface)
                    .stroke(Stroke::new(1.0_f32, tokens.border))
                    .corner_radius(CornerRadius::same(RADIUS_MD))
                    .inner_margin(Margin::same(14))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.add_space(SPACE_SM);
                            ui.label(
                                RichText::new(if id_lang {
                                    "Menjalankan pemeriksaan jaringan baca-saja..."
                                } else {
                                    "Running safe read-only network diagnostics..."
                                })
                                .size(FONT_BODY)
                                .color(tokens.primary_text),
                            );
                        });
                    });
            } else if let Some(diag) = diagnostic {
                let status_color = if diag.is_success() {
                    tokens.success
                } else {
                    tokens.error
                };

                // Failure / Ready summary card
                Frame::new()
                    .fill(with_alpha(status_color, if tokens.is_dark { 22 } else { 14 }))
                    .stroke(Stroke::new(1.0_f32, with_alpha(status_color, 95)))
                    .corner_radius(CornerRadius::same(RADIUS_MD))
                    .inner_margin(Margin::same(14))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 6.0;
                            ui.label(
                                RichText::new(&diag.title)
                                    .size(FONT_BODY + 0.5)
                                    .strong()
                                    .color(tokens.primary_text),
                            );
                            ui.add(
                                Label::new(
                                    RichText::new(&diag.description)
                                        .size(FONT_SECONDARY)
                                        .color(tokens.primary_text),
                                )
                                .wrap(),
                            );
                            ui.add(
                                Label::new(
                                    RichText::new(format!(
                                        "{}: {}",
                                        if id_lang { "Saran" } else { "Suggested action" },
                                        diag.suggested_action
                                    ))
                                    .size(FONT_SECONDARY)
                                    .color(tokens.secondary_text),
                                )
                                .wrap(),
                            );
                        });
                    });

                // Read-only checks breakdown (if Run Diagnostics was executed)
                if !diag.checks.is_empty() {
                    Frame::new()
                        .fill(tokens.surface)
                        .stroke(Stroke::new(1.0_f32, tokens.border))
                        .corner_radius(CornerRadius::same(RADIUS_MD))
                        .inner_margin(Margin::same(12))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 6.0;
                                for check in &diag.checks {
                                    ui.horizontal(|ui| {
                                        let (ic, col) = if check.passed {
                                            (UiIcon::Check, tokens.success)
                                        } else {
                                            (UiIcon::Alert, tokens.error)
                                        };
                                        icon_widget(ui, ic, ICON_SM, col);
                                        ui.label(
                                            RichText::new(&check.label)
                                                .size(FONT_SECONDARY)
                                                .strong()
                                                .color(tokens.primary_text),
                                        );
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            ui.add(
                                                Label::new(
                                                    RichText::new(&check.detail)
                                                        .size(FONT_CAPTION)
                                                        .color(tokens.secondary_text),
                                                )
                                                .truncate(),
                                            );
                                        });
                                    });
                                }
                            });
                        });
                }

                // Expandable Technical Details
                let toggle_text = if *show_technical {
                    if id_lang {
                        "Sembunyikan detail teknis ▲"
                    } else {
                        "Hide technical details ▲"
                    }
                } else if id_lang {
                    "Tampilkan detail teknis ▼"
                } else {
                    "Show technical details ▼"
                };
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new(toggle_text)
                                .size(FONT_SECONDARY)
                                .color(tokens.accent_text),
                        )
                        .frame(false),
                    )
                    .clicked()
                {
                    *show_technical = !*show_technical;
                }

                if *show_technical {
                    Frame::new()
                        .fill(tokens.surface_subtle)
                        .stroke(Stroke::new(1.0_f32, tokens.border))
                        .corner_radius(CornerRadius::same(RADIUS_SM))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 3.0;
                                tech_kv(ui, tokens, "Connection ID", &diag.connection_id);
                                tech_kv(ui, tokens, "Stage", diag.stage.as_code());
                                tech_kv(ui, tokens, "Error Code", diag.error_code.as_str());
                                tech_kv(
                                    ui,
                                    tokens,
                                    "Destination IP",
                                    diag.technical.destination_ip.as_deref().unwrap_or("-"),
                                );
                                tech_kv(
                                    ui,
                                    tokens,
                                    "Address Family",
                                    diag.technical.address_family.as_deref().unwrap_or("-"),
                                );
                                tech_kv(
                                    ui,
                                    tokens,
                                    "Destination Port",
                                    &diag
                                        .technical
                                        .destination_port
                                        .map(|p| p.to_string())
                                        .unwrap_or_else(|| "-".to_string()),
                                );
                                if let Some(local_ip) = diag.technical.local_ip.as_deref() {
                                    let local_str = match diag.technical.local_interface.as_deref() {
                                        Some(iface) => format!("{local_ip} ({iface})"),
                                        None => local_ip.to_string(),
                                    };
                                    tech_kv(ui, tokens, "Local Interface", &local_str);
                                }
                                if !diag.technical.attempted_candidates.is_empty() {
                                    tech_kv(
                                        ui,
                                        tokens,
                                        "Attempted",
                                        &diag.technical.attempted_candidates.join(", "),
                                    );
                                }
                                tech_kv(
                                    ui,
                                    tokens,
                                    "Elapsed",
                                    &format!("{} ms", diag.technical.elapsed_ms),
                                );
                                tech_kv(
                                    ui,
                                    tokens,
                                    "Timestamp (ms)",
                                    &diag.timestamp_ms.to_string(),
                                );
                                if !diag.technical_details.is_empty() {
                                    ui.add_space(4.0);
                                    ui.add(
                                        Label::new(
                                            RichText::new(&diag.technical_details)
                                                .size(FONT_CAPTION)
                                                .monospace()
                                                .color(tokens.secondary_text),
                                        )
                                        .wrap(),
                                    );
                                }
                            });
                        });
                }
            } else {
                ui.add(
                    Label::new(
                        RichText::new(if id_lang {
                            "Tekan 'Jalankan Diagnostik' untuk memeriksa antarmuka jaringan lokal, alamat tujuan, port TCP, TLS 1.3, dan handshake Ferrash secara aman."
                        } else {
                            "Click 'Run Diagnostics' to safely inspect your local network interface, destination address, TCP port reachability, TLS 1.3, and Ferrash handshake."
                        })
                        .size(FONT_SECONDARY)
                        .color(tokens.secondary_text),
                    )
                    .wrap(),
                );
            }
                });

            hairline_divider(ui, tokens);

            // Footer actions
            ui.horizontal(|ui| {
                ui.add_enabled_ui(!running, |ui| {
                    let run_lbl = if id_lang {
                        "Jalankan Diagnostik"
                    } else {
                        "Run Diagnostics"
                    };
                    if primary_button(ui, tokens, run_lbl).clicked() {
                        action = Some(DiagnosticsDialogAction::RunDiagnostics);
                    }

                    if diagnostic.is_some_and(|d| d.is_retryable) {
                        ui.add_space(SPACE_SM);
                        let retry_lbl = if id_lang { "Coba lagi" } else { "Retry" };
                        if secondary_button(ui, tokens, retry_lbl).clicked() {
                            action = Some(DiagnosticsDialogAction::RetryConnection);
                        }
                    }
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let close_lbl = if id_lang { "Tutup" } else { "Close" };
                    if secondary_button(ui, tokens, close_lbl).clicked() {
                        action = Some(DiagnosticsDialogAction::Close);
                    }
                });
            });
        });

    action
}

fn render_stage_pipeline(
    ui: &mut egui::Ui,
    tokens: &ThemeTokens,
    lang: AppLanguage,
    diagnostic: Option<&ConnectionDiagnostic>,
    running: bool,
) {
    let id_lang = lang == AppLanguage::Indonesian;
    let stages = [
        (DiagnosticStage::Discovery, if id_lang { "Penemuan" } else { "Discovery" }),
        (DiagnosticStage::AddressResolution, if id_lang { "Alamat" } else { "Address" }),
        (DiagnosticStage::TcpConnection, "TCP"),
        (DiagnosticStage::TlsHandshake, "TLS"),
        (DiagnosticStage::ApplicationHandshake, "Handshake"),
        (DiagnosticStage::Ready, if id_lang { "Siap" } else { "Ready" }),
    ];

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        ui.spacing_mut().item_spacing.y = 6.0;
        for (idx, (stage, label)) in stages.iter().enumerate() {
            let (dot_color, text_color, bg_color) = if running {
                (tokens.accent_text, tokens.secondary_text, tokens.surface)
            } else if let Some(diag) = diagnostic {
                if diag.is_success() {
                    (tokens.success, tokens.primary_text, with_alpha(tokens.success, 24))
                } else {
                    let failed_idx = diag.stage.step_index();
                    if idx < failed_idx {
                        (tokens.success, tokens.primary_text, with_alpha(tokens.success, 20))
                    } else if idx == failed_idx {
                        (tokens.error, tokens.primary_text, with_alpha(tokens.error, 28))
                    } else {
                        (tokens.muted_text, tokens.muted_text, tokens.surface)
                    }
                }
            } else {
                (tokens.muted_text, tokens.secondary_text, tokens.surface)
            };

            let _ = stage;
            Frame::new()
                .fill(bg_color)
                .stroke(Stroke::new(1.0_f32, with_alpha(dot_color, 90)))
                .corner_radius(CornerRadius::same(RADIUS_SM))
                .inner_margin(Margin::symmetric(8, 4))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 5.0;
                        let (r, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                        ui.painter().circle_filled(r.center(), 3.2, dot_color);
                        ui.label(RichText::new(*label).size(FONT_CAPTION).color(text_color));
                    });
                });

            if idx + 1 < stages.len() {
                ui.label(RichText::new("→").size(FONT_CAPTION).color(tokens.muted_text));
            }
        }
    });
}

fn tech_kv(ui: &mut egui::Ui, tokens: &ThemeTokens, key: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(format!("{key}:"))
                .size(FONT_CAPTION)
                .color(tokens.muted_text),
        );
        ui.add(
            Label::new(
                RichText::new(value)
                    .size(FONT_CAPTION)
                    .monospace()
                    .color(tokens.primary_text),
            )
            .wrap(),
        );
    });
}
