//! Halaman Beranda (Overview) — Ringkasan perangkat ini, perangkat sekitar, dan aktivitas terakhir.
//! Mendukung layout responsif untuk jendela lebar, sedang, maupun sempit tanpa teks bertumpuk.

use crate::config::{AppLanguage, TrustedDevice};
use crate::i18n::{
    device_type_label, fmt_code_badge, fmt_eta_remaining, tr, transfer_status_for_direction,
    transfer_status_label,
};
use crate::models::device::{ConnectionStatus, Device};
use crate::models::transfer::{
    format_bytes, format_eta, ActiveTransfer, TransferDirection, TransferRecord,
};
use crate::ui::components::{
    compact_button, danger_button, device_list_item, device_table_columns, empty_state,
    error_state, glass_panel, hairline_divider, icon_button, icon_widget, is_compact_device_layout,
    list_container, page_header, progress_bar, secondary_button, section_header, status_indicator,
    table_cell, transfer_status_color, DeviceRowAction, UiIcon,
};
use crate::ui::theme::{
    ThemeTokens, FONT_BODY, FONT_CAPTION, FONT_SECONDARY, ICON_MD, SPACE_LG, SPACE_MD, SPACE_SM,
};
use egui::{Align, Frame, Label, Layout, Margin, RichText, Ui, Vec2};

/// Aksi yang dipicu dari halaman Beranda.
pub enum OverviewAction {
    OpenRenameDevice,
    ToggleReceiveReady,
    RefreshDevices,
    OpenManualConnect,
    OpenDiagnostics,
    SelectDevice(String),
    ConnectDevice(String),
    SendToDevice(String),
    TrustDevice(String),
    ResumeTransfer(String),
    RetryTransferFromBeginning(String),
    CancelTransfer(String),
    CopiedToClipboard(String),
    OpenHistory,
}

/// Data read-only untuk merender halaman Beranda.
pub struct OverviewData<'a> {
    pub lang: AppLanguage,
    pub local_device: &'a Device,
    pub local_short_code: &'a str,
    pub receive_ready: bool,
    pub listener_active: bool,
    pub is_scanning: bool,
    pub discovery_status: &'a str,
    pub network_error: Option<&'a str>,
    pub nearby_devices: &'a [Device],
    pub trusted_devices: &'a [TrustedDevice],
    pub selected_device_id: Option<&'a str>,
    pub active_transfers: &'a [ActiveTransfer],
    pub transfer_history: &'a [TransferRecord],
}

/// Merender halaman Beranda secara lengkap dan responsif.
pub fn render_overview(
    ui: &mut Ui,
    tokens: &ThemeTokens,
    data: &OverviewData<'_>,
) -> Option<OverviewAction> {
    let mut action = None;
    let s = tr(data.lang);

    // 1. Page Header
    page_header(ui, tokens, s.home_title, s.home_subtitle, |ui| {
        let (status_color, status_text) = if !data.listener_active {
            (tokens.error, s.status_offline)
        } else if data.receive_ready {
            (tokens.success, s.status_ready)
        } else {
            (tokens.warning, s.status_paused)
        };
        status_indicator(ui, tokens, status_text, status_color);
    });

    // 2. Perangkat ini (Glass panel responsif)
    section_header(ui, tokens, s.home_this_device, None, |_| {});
    ui.add_space(SPACE_SM);

    glass_panel(ui, tokens, |ui| {
        let narrow = ui.available_width() < 640.0;
        let toggle_lbl = if data.receive_ready {
            s.btn_pause_receiving
        } else {
            s.btn_resume_receiving
        };

        if narrow {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = SPACE_SM;
                render_local_device_info(
                    ui,
                    tokens,
                    data.lang,
                    data.local_device,
                    data.local_short_code,
                    data.receive_ready,
                );
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = SPACE_SM;
                    if secondary_button(ui, tokens, s.btn_rename).clicked() {
                        action = Some(OverviewAction::OpenRenameDevice);
                    }
                    if secondary_button(ui, tokens, toggle_lbl).clicked() {
                        action = Some(OverviewAction::ToggleReceiveReady);
                    }
                });
            });
        } else {
            ui.horizontal(|ui| {
                let left_w = (ui.available_width() - 270.0).max(200.0);
                ui.allocate_ui_with_layout(
                    Vec2::new(left_w, 0.0),
                    Layout::top_down(Align::LEFT),
                    |ui| {
                        ui.set_max_width(left_w);
                        render_local_device_info(
                            ui,
                            tokens,
                            data.lang,
                            data.local_device,
                            data.local_short_code,
                            data.receive_ready,
                        );
                    },
                );

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = SPACE_SM;
                    if secondary_button(ui, tokens, s.btn_rename).clicked() {
                        action = Some(OverviewAction::OpenRenameDevice);
                    }
                    if secondary_button(ui, tokens, toggle_lbl).clicked() {
                        action = Some(OverviewAction::ToggleReceiveReady);
                    }
                });
            });
        }
    });

    ui.add_space(SPACE_LG);

    // 3. Perangkat sekitar
    section_header(
        ui,
        tokens,
        s.home_nearby_devices,
        Some(data.discovery_status),
        |ui| {
            ui.spacing_mut().item_spacing.x = SPACE_SM;
            let diag_lbl = match data.lang {
                AppLanguage::Indonesian => "Diagnostik",
                AppLanguage::English => "Diagnostics",
            };
            if compact_button(ui, tokens, diag_lbl).clicked() {
                action = Some(OverviewAction::OpenDiagnostics);
            }
            if compact_button(ui, tokens, s.btn_connect_manually).clicked() {
                action = Some(OverviewAction::OpenManualConnect);
            }
            if icon_button(ui, tokens, UiIcon::Refresh, s.btn_find_devices, None).clicked() {
                action = Some(OverviewAction::RefreshDevices);
            }
            if data.is_scanning {
                ui.add(egui::Spinner::new().size(13.0).color(tokens.accent_text));
            }
        },
    );

    if let Some(err) = data.network_error {
        ui.add_space(SPACE_SM);
        error_state(ui, tokens, err);
    }

    ui.add_space(SPACE_SM);

    list_container(ui, tokens, |ui| {
        if data.nearby_devices.is_empty() {
            empty_state(
                ui,
                tokens,
                UiIcon::Network,
                s.home_no_devices_title,
                s.home_no_devices_desc,
            );
        } else {
            let avail_w = ui.available_width();
            if !is_compact_device_layout(avail_w) {
                render_devices_table_header(ui, tokens, data.lang);
                hairline_divider(ui, tokens);
            }

            for (idx, device) in data.nearby_devices.iter().enumerate() {
                if idx > 0 {
                    hairline_divider(ui, tokens);
                }

                let is_selected = data.selected_device_id == Some(device.id.as_str());
                let is_trusted = data.trusted_devices.iter().any(|t| {
                    t.matches_authenticated(&device.id, device.cert_fingerprint.as_deref())
                });
                let btn_label = match device.status {
                    ConnectionStatus::Connected => s.btn_send,
                    ConnectionStatus::Connecting => s.btn_connecting,
                    ConnectionStatus::Discovered | ConnectionStatus::Disconnected => s.btn_connect,
                };

                if let Some(row_action) = device_list_item(
                    ui,
                    tokens,
                    data.lang,
                    device,
                    is_selected,
                    is_trusted,
                    Some(btn_label),
                ) {
                    match row_action {
                        DeviceRowAction::Select => {
                            action = Some(OverviewAction::SelectDevice(device.id.clone()));
                        }
                        DeviceRowAction::PrimaryAction => {
                            if device.status == ConnectionStatus::Connected {
                                action = Some(OverviewAction::SendToDevice(device.id.clone()));
                            } else {
                                action = Some(OverviewAction::ConnectDevice(device.id.clone()));
                            }
                        }
                        DeviceRowAction::TrustDevice => {
                            action = Some(OverviewAction::TrustDevice(device.id.clone()));
                        }
                        DeviceRowAction::CopyIp => {
                            action = Some(OverviewAction::CopiedToClipboard(
                                device.ip_address.clone(),
                            ));
                        }
                    }
                }
            }
        }
    });

    // 3b. Pengiriman berlangsung & terputus (dapat dilanjutkan)
    let running: Vec<&ActiveTransfer> = data
        .active_transfers
        .iter()
        .filter(|t| t.status.is_active() || t.status.is_interrupted())
        .collect();
    if !running.is_empty() {
        ui.add_space(SPACE_LG);
        section_header(ui, tokens, s.home_active_transfers, None, |_| {});
        ui.add_space(SPACE_SM);

        list_container(ui, tokens, |ui| {
            for (idx, tr_item) in running.iter().enumerate() {
                if idx > 0 {
                    hairline_divider(ui, tokens);
                }
                Frame::new()
                    .inner_margin(Margin::symmetric(14, 10))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        let narrow = ui.available_width() < 520.0;
                        let dot = transfer_status_color(tokens, tr_item.status);
                        let status_lbl = transfer_status_for_direction(
                            data.lang,
                            tr_item.status,
                            tr_item.direction,
                        );

                        if narrow {
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 4.0;
                                ui.add(
                                    Label::new(
                                        RichText::new(format!(
                                            "{}  •  {}",
                                            tr_item.file_name, tr_item.peer_name
                                        ))
                                        .size(FONT_BODY)
                                        .strong()
                                        .color(tokens.primary_text),
                                    )
                                    .truncate(),
                                );
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = SPACE_SM;
                                    status_indicator(ui, tokens, status_lbl, dot);
                                    if tr_item.status.is_interrupted() {
                                        let resume_lbl = if data.lang == AppLanguage::Indonesian { "Lanjutkan" } else { "Resume" };
                                        let retry_lbl = if data.lang == AppLanguage::Indonesian { "Ulangi dari awal" } else { "Retry from beginning" };
                                        if tr_item.can_resume && compact_button(ui, tokens, resume_lbl).clicked() {
                                            action = Some(OverviewAction::ResumeTransfer(tr_item.transfer_id.clone()));
                                        }
                                        if compact_button(ui, tokens, retry_lbl).clicked() {
                                            action = Some(OverviewAction::RetryTransferFromBeginning(tr_item.transfer_id.clone()));
                                        }
                                    }
                                    if danger_button(ui, tokens, s.btn_cancel).clicked() {
                                        action = Some(OverviewAction::CancelTransfer(
                                            tr_item.transfer_id.clone(),
                                        ));
                                    }
                                });
                            });
                        } else {
                            ui.horizontal(|ui| {
                                let left_w = (ui.available_width() - 360.0).max(140.0);
                                table_cell(ui, left_w, 24.0, |ui| {
                                    ui.add(
                                        Label::new(
                                            RichText::new(format!(
                                                "{}  •  {}",
                                                tr_item.file_name, tr_item.peer_name
                                            ))
                                            .size(FONT_BODY)
                                            .strong()
                                            .color(tokens.primary_text),
                                        )
                                        .truncate(),
                                    );
                                });
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.spacing_mut().item_spacing.x = SPACE_SM;
                                    if danger_button(ui, tokens, s.btn_cancel).clicked() {
                                        action = Some(OverviewAction::CancelTransfer(
                                            tr_item.transfer_id.clone(),
                                        ));
                                    }
                                    if tr_item.status.is_interrupted() {
                                        let retry_lbl = if data.lang == AppLanguage::Indonesian { "Ulangi dari awal" } else { "Retry from beginning" };
                                        let resume_lbl = if data.lang == AppLanguage::Indonesian { "Lanjutkan" } else { "Resume" };
                                        if compact_button(ui, tokens, retry_lbl).clicked() {
                                            action = Some(OverviewAction::RetryTransferFromBeginning(tr_item.transfer_id.clone()));
                                        }
                                        if tr_item.can_resume && compact_button(ui, tokens, resume_lbl).clicked() {
                                            action = Some(OverviewAction::ResumeTransfer(tr_item.transfer_id.clone()));
                                        }
                                    }
                                    status_indicator(ui, tokens, status_lbl, dot);
                                });
                            });
                        }

                        ui.add_space(6.0);
                        let frac = tr_item.progress_fraction();
                        progress_bar(
                            ui,
                            tokens,
                            &format!("ov_{}", tr_item.transfer_id),
                            frac,
                            dot,
                        );
                        ui.add_space(4.0);
                        let eta_part = tr_item
                            .eta_seconds
                            .map(|e| {
                                format!("  •  {}", fmt_eta_remaining(data.lang, &format_eta(e)))
                            })
                            .unwrap_or_default();
                        ui.add(
                            Label::new(
                                RichText::new(format!(
                                    "{:.0}%  •  {} / {}  •  {:.1} MB/s{}",
                                    frac * 100.0,
                                    format_bytes(tr_item.transferred_bytes),
                                    format_bytes(tr_item.total_bytes),
                                    tr_item.speed_mb_s,
                                    eta_part
                                ))
                                .size(FONT_SECONDARY)
                                .monospace()
                                .color(tokens.secondary_text),
                            )
                            .wrap(),
                        );
                    });
            }
        });
    }

    ui.add_space(SPACE_LG);

    // 4. Aktivitas terbaru
    section_header(
        ui,
        tokens,
        s.home_recent_activity,
        Some(s.home_recent_subtitle),
        |ui| {
            if compact_button(ui, tokens, s.btn_view_all_history).clicked() {
                action = Some(OverviewAction::OpenHistory);
            }
        },
    );
    ui.add_space(SPACE_SM);

    let last_sent = data
        .transfer_history
        .iter()
        .find(|r| r.direction == TransferDirection::Sent);
    let last_received = data
        .transfer_history
        .iter()
        .find(|r| r.direction == TransferDirection::Received);

    list_container(ui, tokens, |ui| {
        if last_sent.is_none() && last_received.is_none() {
            empty_state(
                ui,
                tokens,
                UiIcon::History,
                s.home_no_activity_title,
                s.home_no_activity_desc,
            );
        } else {
            render_activity_slot(
                ui,
                tokens,
                data.lang,
                UiIcon::ArrowUpRight,
                s.home_last_sent,
                last_sent,
            );
            hairline_divider(ui, tokens);
            render_activity_slot(
                ui,
                tokens,
                data.lang,
                UiIcon::ArrowDownLeft,
                s.home_last_received,
                last_received,
            );
        }
    });

    action
}

/// Informasi perangkat lokal di dalam panel "Perangkat ini" (membungkus rapi saat sempit).
fn render_local_device_info(
    ui: &mut Ui,
    tokens: &ThemeTokens,
    lang: AppLanguage,
    local_device: &Device,
    local_short_code: &str,
    receive_ready: bool,
) {
    let s = tr(lang);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = SPACE_MD;
        icon_widget(ui, UiIcon::Computer, 20.0, tokens.accent_text);

        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 3.0;
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = SPACE_MD;
                ui.label(
                    RichText::new(&local_device.name)
                        .size(FONT_BODY + 1.0)
                        .strong()
                        .color(tokens.primary_text),
                );
                let dot = if receive_ready {
                    tokens.success
                } else {
                    tokens.warning
                };
                let label = if receive_ready {
                    s.status_ready
                } else {
                    s.btn_pause
                };
                status_indicator(ui, tokens, label, dot);
            });

            ui.add(
                Label::new(
                    RichText::new(format!(
                        "{}  •  {}  •  {}",
                        device_type_label(lang, local_device.device_type),
                        local_device.ip_address,
                        fmt_code_badge(lang, local_short_code)
                    ))
                    .size(FONT_SECONDARY)
                    .monospace()
                    .color(tokens.secondary_text),
                )
                .wrap(),
            );
        });
    });
}

/// Header kolom untuk tabel Perangkat sekitar (hanya ditampilkan saat bukan mode kartu kompak).
fn render_devices_table_header(ui: &mut Ui, tokens: &ThemeTokens, lang: AppLanguage) {
    let s = tr(lang);
    Frame::new()
        .fill(tokens.surface_subtle)
        .inner_margin(Margin::symmetric(14, 7))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let (name_w, type_w, ip_w, show_type_col) = device_table_columns(ui.available_width());

            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = SPACE_MD;
                let _ = ui.allocate_exact_size(Vec2::splat(ICON_MD), egui::Sense::hover());

                table_cell(ui, name_w, 16.0, |ui| {
                    ui.label(
                        RichText::new(s.col_device)
                            .size(FONT_CAPTION)
                            .strong()
                            .color(tokens.secondary_text),
                    );
                });

                if show_type_col {
                    table_cell(ui, type_w, 16.0, |ui| {
                        ui.label(
                            RichText::new(s.col_type)
                                .size(FONT_CAPTION)
                                .strong()
                                .color(tokens.secondary_text),
                        );
                    });
                }

                table_cell(ui, ip_w, 16.0, |ui| {
                    ui.label(
                        RichText::new(s.col_address)
                            .size(FONT_CAPTION)
                            .strong()
                            .color(tokens.secondary_text),
                    );
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(s.col_status)
                            .size(FONT_CAPTION)
                            .strong()
                            .color(tokens.secondary_text),
                    );
                });
            });
        });
}

/// Satu baris aktivitas terakhir (responsif 2-baris saat jendela sempit).
fn render_activity_slot(
    ui: &mut Ui,
    tokens: &ThemeTokens,
    lang: AppLanguage,
    icon: UiIcon,
    slot_label: &str,
    record: Option<&TransferRecord>,
) {
    let s = tr(lang);
    Frame::new()
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let compact = ui.available_width() < 560.0;

            if compact {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = SPACE_SM;
                        icon_widget(ui, icon, ICON_MD, tokens.secondary_text);
                        ui.label(
                            RichText::new(slot_label)
                                .size(FONT_SECONDARY)
                                .color(tokens.secondary_text),
                        );
                        if let Some(rec) = record {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let color = transfer_status_color(tokens, rec.status);
                                status_indicator(
                                    ui,
                                    tokens,
                                    transfer_status_label(lang, rec.status),
                                    color,
                                );
                            });
                        }
                    });
                    if let Some(rec) = record {
                        ui.horizontal(|ui| {
                            let name_w = (ui.available_width() - 140.0).max(100.0);
                            table_cell(ui, name_w, 18.0, |ui| {
                                ui.add(
                                    Label::new(
                                        RichText::new(&rec.file_name)
                                            .size(FONT_BODY)
                                            .color(tokens.primary_text),
                                    )
                                    .truncate(),
                                );
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "{}  •  {}",
                                        format_bytes(rec.size_bytes),
                                        rec.timestamp
                                    ))
                                    .size(FONT_SECONDARY)
                                    .color(tokens.secondary_text),
                                );
                            });
                        });
                    } else {
                        ui.label(
                            RichText::new(s.home_none_yet)
                                .size(FONT_SECONDARY)
                                .color(tokens.secondary_text),
                        );
                    }
                });
            } else {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = SPACE_MD;
                    icon_widget(ui, icon, ICON_MD, tokens.secondary_text);

                    table_cell(ui, 118.0, 20.0, |ui| {
                        ui.label(
                            RichText::new(slot_label)
                                .size(FONT_SECONDARY)
                                .color(tokens.secondary_text),
                        );
                    });

                    if let Some(rec) = record {
                        let avail = (ui.available_width() - 250.0).max(100.0);
                        table_cell(ui, avail, 20.0, |ui| {
                            ui.add(
                                Label::new(
                                    RichText::new(&rec.file_name)
                                        .size(FONT_BODY)
                                        .color(tokens.primary_text),
                                )
                                .truncate(),
                            );
                        });

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = SPACE_MD;
                            let color = transfer_status_color(tokens, rec.status);
                            status_indicator(
                                ui,
                                tokens,
                                transfer_status_label(lang, rec.status),
                                color,
                            );

                            ui.label(
                                RichText::new(&rec.timestamp)
                                    .size(FONT_SECONDARY)
                                    .color(tokens.secondary_text),
                            );
                            ui.label(
                                RichText::new(format_bytes(rec.size_bytes))
                                    .size(FONT_SECONDARY)
                                    .monospace()
                                    .color(tokens.secondary_text),
                            );
                        });
                    } else {
                        ui.label(
                            RichText::new(s.home_none_yet)
                                .size(FONT_SECONDARY)
                                .color(tokens.secondary_text),
                        );
                    }
                });
            }
        });
}
