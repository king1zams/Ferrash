//! Halaman Terima (Receive) — Status penerimaan, antrean permintaan masuk, dan progres aktif.
//! Mendukung layout responsif penuh agar path folder dan tombol tidak bertumpuk di jendela sempit.

use crate::config::AppLanguage;
use crate::i18n::{
    fmt_eta_remaining, fmt_incoming_from_row, fmt_incoming_summary, tr,
    transfer_status_for_direction,
};
use crate::models::device::Device;
use crate::models::transfer::{
    format_bytes, format_eta, ActiveTransfer, IncomingTransferRequest, TransferDirection,
};
use crate::ui::components::{
    compact_button, danger_button, empty_state, glass_panel, hairline_divider, icon_widget,
    list_container, page_header, primary_button, progress_bar, secondary_button, section_header,
    status_indicator, table_cell, transfer_status_color, UiIcon,
};
use crate::ui::theme::{
    ThemeTokens, FONT_BODY, FONT_SECONDARY, ICON_MD, SPACE_LG, SPACE_MD, SPACE_SM,
};
use egui::{Align, Frame, Label, Layout, Margin, RichText, Ui, Vec2};
use std::path::Path;

/// Aksi yang dipicu pengguna dari halaman Terima.
pub enum ReceiveAction {
    ToggleReceiveReady,
    ChangeReceiveFolder,
    InspectRequest(String),
    AcceptRequest(String),
    RejectRequest(String),
    CancelTransfer(String),
    DismissTransfer(String),
}

/// Data read-only untuk merender halaman Terima.
pub struct ReceiveViewData<'a> {
    pub lang: AppLanguage,
    pub local_device: &'a Device,
    pub local_short_code: &'a str,
    pub receive_folder: &'a Path,
    pub receive_ready: bool,
    pub auto_accept_enabled: bool,
    pub pending_requests: &'a [IncomingTransferRequest],
    pub active_transfers: &'a [ActiveTransfer],
}

/// Merender halaman Terima secara lengkap dan responsif.
pub fn render_receive(
    ui: &mut Ui,
    tokens: &ThemeTokens,
    data: &ReceiveViewData<'_>,
) -> Option<ReceiveAction> {
    let mut action = None;
    let s = tr(data.lang);

    page_header(ui, tokens, s.receive_title, s.receive_subtitle, |ui| {
        let (dot, label) = if data.receive_ready {
            (tokens.success, s.status_ready)
        } else {
            (tokens.warning, s.status_paused)
        };
        status_indicator(ui, tokens, label, dot);
    });

    // 1. Status Penerima (responsif)
    section_header(ui, tokens, s.receive_status_section, None, |_| {});
    ui.add_space(SPACE_SM);

    glass_panel(ui, tokens, |ui| {
        let narrow = ui.available_width() < 620.0;
        let toggle_label = if data.receive_ready {
            s.btn_pause
        } else {
            s.btn_resume
        };

        let render_info = |ui: &mut Ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = SPACE_MD;
                icon_widget(
                    ui,
                    UiIcon::Receive,
                    20.0,
                    if data.receive_ready {
                        tokens.success
                    } else {
                        tokens.warning
                    },
                );

                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 3.0;
                    ui.label(
                        RichText::new(&data.local_device.name)
                            .size(FONT_BODY + 1.0)
                            .strong()
                            .color(tokens.primary_text),
                    );
                    ui.add(
                        Label::new(
                            RichText::new(format!(
                                "{}  •  {} {}",
                                data.local_device.ip_address,
                                s.receive_verification_code,
                                data.local_short_code
                            ))
                            .size(FONT_SECONDARY)
                            .monospace()
                            .color(tokens.secondary_text),
                        )
                        .wrap(),
                    );
                    ui.add(
                        Label::new(
                            RichText::new(format!(
                                "{} {}",
                                s.receive_save_folder_prefix,
                                data.receive_folder.display()
                            ))
                            .size(FONT_SECONDARY)
                            .color(tokens.secondary_text),
                        )
                        .wrap(),
                    );
                });
            });
        };

        if narrow {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = SPACE_SM;
                render_info(ui);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = SPACE_SM;
                    if secondary_button(ui, tokens, s.btn_change_folder).clicked() {
                        action = Some(ReceiveAction::ChangeReceiveFolder);
                    }
                    if secondary_button(ui, tokens, toggle_label).clicked() {
                        action = Some(ReceiveAction::ToggleReceiveReady);
                    }
                });
            });
        } else {
            ui.horizontal(|ui| {
                let left_w = (ui.available_width() - 220.0).max(200.0);
                ui.allocate_ui_with_layout(
                    Vec2::new(left_w, 0.0),
                    Layout::top_down(Align::LEFT),
                    |ui| {
                        ui.set_max_width(left_w);
                        render_info(ui);
                    },
                );

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = SPACE_SM;
                    if secondary_button(ui, tokens, toggle_label).clicked() {
                        action = Some(ReceiveAction::ToggleReceiveReady);
                    }
                    if secondary_button(ui, tokens, s.btn_change_folder).clicked() {
                        action = Some(ReceiveAction::ChangeReceiveFolder);
                    }
                });
            });
        }
    });

    ui.add_space(SPACE_LG);

    // 2. Permintaan File Masuk
    let req_sub = if data.auto_accept_enabled {
        s.receive_requests_sub_auto
    } else {
        s.receive_requests_sub
    };
    section_header(ui, tokens, s.receive_requests_section, Some(req_sub), |_| {});
    ui.add_space(SPACE_SM);

    list_container(ui, tokens, |ui| {
        if data.pending_requests.is_empty() {
            empty_state(
                ui,
                tokens,
                UiIcon::Receive,
                s.receive_empty_title,
                s.receive_empty_desc,
            );
        } else {
            for (idx, req) in data.pending_requests.iter().enumerate() {
                if idx > 0 {
                    hairline_divider(ui, tokens);
                }

                let first_file = req
                    .files
                    .first()
                    .map(|(n, _)| n.as_str())
                    .unwrap_or("");
                let extra_files = req.files.len().saturating_sub(1);
                let title_text = fmt_incoming_summary(data.lang, first_file, extra_files);
                let meta_text = fmt_incoming_from_row(
                    data.lang,
                    &req.sender_name,
                    &req.sender_fingerprint,
                    req.file_count(),
                    &format_bytes(req.total_bytes()),
                    req.conflicting_files.len(),
                );
                let meta_color = if req.has_conflicts() {
                    tokens.warning
                } else {
                    tokens.secondary_text
                };

                Frame::new()
                    .inner_margin(Margin::symmetric(14, 12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        let narrow = ui.available_width() < 640.0;

                        if narrow {
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 6.0;
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = SPACE_SM;
                                    icon_widget(ui, UiIcon::File, ICON_MD, tokens.accent_text);
                                    ui.add(
                                        Label::new(
                                            RichText::new(&title_text)
                                                .size(FONT_BODY)
                                                .strong()
                                                .color(tokens.primary_text),
                                        )
                                        .truncate(),
                                    );
                                });
                                ui.add(
                                    Label::new(
                                        RichText::new(&meta_text)
                                            .size(FONT_SECONDARY)
                                            .color(meta_color),
                                    )
                                    .wrap(),
                                );
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = SPACE_SM;
                                    if req.has_conflicts() {
                                        if primary_button(ui, tokens, s.btn_review_accept).clicked()
                                        {
                                            action =
                                                Some(ReceiveAction::InspectRequest(req.id.clone()));
                                        }
                                    } else if primary_button(ui, tokens, s.btn_accept).clicked() {
                                        action = Some(ReceiveAction::AcceptRequest(req.id.clone()));
                                    }
                                    if danger_button(ui, tokens, s.btn_decline).clicked() {
                                        action = Some(ReceiveAction::RejectRequest(req.id.clone()));
                                    }
                                    if secondary_button(ui, tokens, s.btn_details).clicked() {
                                        action =
                                            Some(ReceiveAction::InspectRequest(req.id.clone()));
                                    }
                                });
                            });
                        } else {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = SPACE_MD;
                                icon_widget(ui, UiIcon::File, ICON_MD, tokens.accent_text);

                                let left_w = (ui.available_width() - 290.0).max(160.0);
                                ui.allocate_ui_with_layout(
                                    Vec2::new(left_w, 0.0),
                                    Layout::top_down(Align::LEFT),
                                    |ui| {
                                        ui.set_max_width(left_w);
                                        ui.spacing_mut().item_spacing.y = 2.0;
                                        ui.add(
                                            Label::new(
                                                RichText::new(&title_text)
                                                    .size(FONT_BODY)
                                                    .strong()
                                                    .color(tokens.primary_text),
                                            )
                                            .truncate(),
                                        );
                                        ui.add(
                                            Label::new(
                                                RichText::new(&meta_text)
                                                    .size(FONT_SECONDARY)
                                                    .color(meta_color),
                                            )
                                            .wrap(),
                                        );
                                    },
                                );

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.spacing_mut().item_spacing.x = SPACE_SM;
                                    if req.has_conflicts() {
                                        if primary_button(ui, tokens, s.btn_review_accept).clicked()
                                        {
                                            action =
                                                Some(ReceiveAction::InspectRequest(req.id.clone()));
                                        }
                                    } else if primary_button(ui, tokens, s.btn_accept).clicked() {
                                        action = Some(ReceiveAction::AcceptRequest(req.id.clone()));
                                    }
                                    if danger_button(ui, tokens, s.btn_decline).clicked() {
                                        action = Some(ReceiveAction::RejectRequest(req.id.clone()));
                                    }
                                    if secondary_button(ui, tokens, s.btn_details).clicked() {
                                        action =
                                            Some(ReceiveAction::InspectRequest(req.id.clone()));
                                    }
                                });
                            });
                        }
                    });
            }
        }
    });

    // 3. Penerimaan Aktif
    let incoming_active: Vec<&ActiveTransfer> = data
        .active_transfers
        .iter()
        .filter(|t| t.direction == TransferDirection::Received)
        .collect();

    if !incoming_active.is_empty() {
        ui.add_space(SPACE_LG);
        section_header(ui, tokens, s.receive_active_section, None, |_| {});
        ui.add_space(SPACE_SM);

        for transfer in incoming_active {
            glass_panel(ui, tokens, |ui| {
                let narrow = ui.available_width() < 520.0;
                let dot = transfer_status_color(tokens, transfer.status);
                let status_lbl =
                    transfer_status_for_direction(data.lang, transfer.status, transfer.direction);
                let sub = transfer
                    .detail_message
                    .clone()
                    .unwrap_or_else(|| transfer.peer_name.clone());

                if narrow {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 3.0;
                        ui.add(
                            Label::new(
                                RichText::new(&transfer.file_name)
                                    .size(FONT_BODY)
                                    .strong()
                                    .color(tokens.primary_text),
                            )
                            .truncate(),
                        );
                        ui.add(
                            Label::new(
                                RichText::new(&sub)
                                    .size(FONT_SECONDARY)
                                    .color(tokens.secondary_text),
                            )
                            .wrap(),
                        );
                        status_indicator(ui, tokens, status_lbl, dot);
                    });
                } else {
                    ui.horizontal(|ui| {
                        let left_w = (ui.available_width() - 180.0).max(160.0);
                        ui.allocate_ui_with_layout(
                            Vec2::new(left_w, 0.0),
                            Layout::top_down(Align::LEFT),
                            |ui| {
                                ui.set_max_width(left_w);
                                ui.spacing_mut().item_spacing.y = 2.0;
                                ui.add(
                                    Label::new(
                                        RichText::new(&transfer.file_name)
                                            .size(FONT_BODY)
                                            .strong()
                                            .color(tokens.primary_text),
                                    )
                                    .truncate(),
                                );
                                ui.add(
                                    Label::new(
                                        RichText::new(&sub)
                                            .size(FONT_SECONDARY)
                                            .color(tokens.secondary_text),
                                    )
                                    .wrap(),
                                );
                            },
                        );

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            status_indicator(ui, tokens, status_lbl, dot);
                        });
                    });
                }

                ui.add_space(SPACE_MD);
                let fraction = transfer.progress_fraction();
                progress_bar(ui, tokens, &transfer.transfer_id, fraction, dot);

                ui.add_space(SPACE_SM);
                let bytes_text = format!(
                    "{:.0}%  •  {} / {}",
                    fraction * 100.0,
                    format_bytes(transfer.transferred_bytes),
                    format_bytes(transfer.total_bytes)
                );
                let speed_text = if transfer.speed_mb_s > 0.0 {
                    match transfer.eta_seconds {
                        Some(eta) => format!(
                            "{:.1} MB/s  •  {}",
                            transfer.speed_mb_s,
                            fmt_eta_remaining(data.lang, &format_eta(eta))
                        ),
                        None => format!("{:.1} MB/s", transfer.speed_mb_s),
                    }
                } else {
                    String::new()
                };

                if narrow {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 4.0;
                        ui.label(
                            RichText::new(&bytes_text)
                                .size(FONT_SECONDARY)
                                .monospace()
                                .color(tokens.primary_text),
                        );
                        if !speed_text.is_empty() {
                            ui.label(
                                RichText::new(&speed_text)
                                    .size(FONT_SECONDARY)
                                    .monospace()
                                    .color(tokens.secondary_text),
                            );
                        }
                        if transfer.status.is_active() {
                            if danger_button(ui, tokens, s.btn_cancel).clicked() {
                                action = Some(ReceiveAction::CancelTransfer(
                                    transfer.transfer_id.clone(),
                                ));
                            }
                        } else if compact_button(ui, tokens, s.btn_close).clicked() {
                            action = Some(ReceiveAction::DismissTransfer(
                                transfer.transfer_id.clone(),
                            ));
                        }
                    });
                } else {
                    ui.horizontal(|ui| {
                        let left_w = (ui.available_width() - 260.0).max(150.0);
                        table_cell(ui, left_w, 24.0, |ui| {
                            ui.add(
                                Label::new(
                                    RichText::new(&bytes_text)
                                        .size(FONT_SECONDARY)
                                        .monospace()
                                        .color(tokens.primary_text),
                                )
                                .truncate(),
                            );
                        });

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = SPACE_MD;
                            if transfer.status.is_active() {
                                if danger_button(ui, tokens, s.btn_cancel).clicked() {
                                    action = Some(ReceiveAction::CancelTransfer(
                                        transfer.transfer_id.clone(),
                                    ));
                                }
                            } else if compact_button(ui, tokens, s.btn_close).clicked() {
                                action = Some(ReceiveAction::DismissTransfer(
                                    transfer.transfer_id.clone(),
                                ));
                            }

                            if !speed_text.is_empty() {
                                ui.label(
                                    RichText::new(&speed_text)
                                        .size(FONT_SECONDARY)
                                        .monospace()
                                        .color(tokens.secondary_text),
                                );
                            }
                        });
                    });
                }
            });
            ui.add_space(SPACE_SM);
        }
    }

    action
}
