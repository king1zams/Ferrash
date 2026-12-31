//! Halaman Kirim (Send) — Pilih file, perangkat tujuan, dan pantau pengiriman aktif.
//! Mendukung layout responsif penuh agar tidak ada teks/tombol bertumpuk saat jendela diperkecil.

use crate::config::{AppLanguage, TrustedDevice};
use crate::i18n::{
    fmt_eta_remaining, fmt_files_and_size, fmt_ready_to_send, tr, transfer_status_for_direction,
};
use crate::models::device::{ConnectionStatus, Device};
use crate::models::transfer::{
    format_bytes, format_eta, ActiveTransfer, SelectedFile, TransferDirection,
};
use crate::network::protocol_v2::MAX_FILES_PER_TRANSFER_V2;
use crate::ui::components::{
    compact_button, danger_button, device_list_item, empty_state, file_list_item, glass_panel,
    hairline_divider, icon_button, icon_widget, list_container, page_header, primary_button,
    progress_bar, secondary_button, section_header, status_indicator, table_cell,
    transfer_status_color, DeviceRowAction, UiIcon,
};
use crate::ui::theme::{
    with_alpha, ThemeTokens, FONT_BODY, FONT_SECONDARY, ICON_MD, RADIUS_MD, SPACE_LG, SPACE_MD,
    SPACE_SM,
};
use egui::{Align, CornerRadius, Frame, Label, Layout, Margin, RichText, Stroke, Ui, Vec2};

/// Aksi yang dipicu pengguna dari halaman Kirim.
pub enum SendAction {
    BrowseFiles,
    BrowseFolder,
    RemoveFile(usize),
    ClearFiles,
    SelectDevice(String),
    ConnectDevice(String),
    TrustDevice(String),
    RefreshDevices,
    OpenManualConnect,
    CopiedToClipboard(String),
    StartRealTransfer,
    ResumeTransfer(String),
    RetryTransferFromBeginning(String),
    CancelTransfer(String),
    DismissTransfer(String),
}

/// Data read-only untuk merender halaman Kirim.
pub struct SendViewData<'a> {
    pub lang: AppLanguage,
    pub selected_files: &'a [SelectedFile],
    pub nearby_devices: &'a [Device],
    pub trusted_devices: &'a [TrustedDevice],
    pub selected_device_id: Option<&'a str>,
    pub active_transfers: &'a [ActiveTransfer],
    pub is_dragging_files: bool,
}

/// Merender halaman Kirim secara lengkap dan responsif.
pub fn render_send(
    ui: &mut Ui,
    tokens: &ThemeTokens,
    data: &SendViewData<'_>,
) -> Option<SendAction> {
    let mut action = None;
    let s = tr(data.lang);

    let total_size: u64 = data
        .selected_files
        .iter()
        .fold(0u64, |acc, f| acc.saturating_add(f.size_bytes));
    let target_device = data
        .selected_device_id
        .and_then(|id| data.nearby_devices.iter().find(|d| d.id == id));

    page_header(ui, tokens, s.send_title, s.send_subtitle, |ui| {
        if !data.selected_files.is_empty() {
            ui.label(
                RichText::new(fmt_files_and_size(
                    data.lang,
                    data.selected_files.len(),
                    &format_bytes(total_size),
                ))
                .size(FONT_SECONDARY)
                .monospace()
                .color(tokens.secondary_text),
            );
        }
    });

    // 1. Pilih File
    section_header(
        ui,
        tokens,
        s.send_step_files,
        Some(s.send_step_files_sub),
        |ui| {
            ui.spacing_mut().item_spacing.x = SPACE_SM;
            if !data.selected_files.is_empty()
                && compact_button(ui, tokens, s.btn_clear_all).clicked()
            {
                action = Some(SendAction::ClearFiles);
            }
            let folder_label = match data.lang {
                AppLanguage::Indonesian => "Pilih Folder",
                AppLanguage::English => "Choose Folder",
            };
            if secondary_button(ui, tokens, folder_label).clicked() {
                action = Some(SendAction::BrowseFolder);
            }
            if secondary_button(ui, tokens, s.btn_choose_files).clicked() {
                action = Some(SendAction::BrowseFiles);
            }
        },
    );
    ui.add_space(SPACE_SM);

    let drop_fill = if data.is_dragging_files {
        with_alpha(tokens.accent, 28)
    } else {
        tokens.surface
    };
    let drop_stroke = if data.is_dragging_files {
        Stroke::new(1.5_f32, tokens.accent_text)
    } else {
        Stroke::new(1.0_f32, tokens.border)
    };

    Frame::new()
        .fill(drop_fill)
        .stroke(drop_stroke)
        .corner_radius(CornerRadius::same(RADIUS_MD))
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = SPACE_SM;
                let icon_color = if data.is_dragging_files {
                    tokens.accent_text
                } else {
                    tokens.secondary_text
                };
                icon_widget(ui, UiIcon::Folder, ICON_MD, icon_color);
                let hint = if data.is_dragging_files {
                    s.send_drop_active
                } else {
                    s.send_drop_idle
                };
                ui.add(
                    Label::new(RichText::new(hint).size(FONT_SECONDARY).color(
                        if data.is_dragging_files {
                            tokens.primary_text
                        } else {
                            tokens.secondary_text
                        },
                    ))
                    .wrap(),
                );
            });
        });

    ui.add_space(SPACE_SM);

    list_container(ui, tokens, |ui| {
        if data.selected_files.is_empty() {
            empty_state(
                ui,
                tokens,
                UiIcon::File,
                s.send_no_files_title,
                s.send_no_files_desc,
            );
        } else {
            let row_height = 37.0_f32;
            let mut remove_idx = None;
            egui::ScrollArea::vertical()
                .id_salt("send_selected_files_scroll")
                .max_height(210.0)
                .show_rows(
                    ui,
                    row_height,
                    data.selected_files.len(),
                    |ui, row_range| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        for idx in row_range {
                            if idx > 0 {
                                hairline_divider(ui, tokens);
                            }
                            if file_list_item(ui, tokens, data.lang, &data.selected_files[idx]) {
                                remove_idx = Some(idx);
                            }
                        }
                    },
                );
            if let Some(idx) = remove_idx {
                action = Some(SendAction::RemoveFile(idx));
            }
            if data.selected_files.len() > MAX_FILES_PER_TRANSFER_V2 {
                let batches = data.selected_files.len().div_ceil(MAX_FILES_PER_TRANSFER_V2);
                let note = match data.lang {
                    AppLanguage::Indonesian => format!(
                        "Akan dikirim otomatis dalam {batches} batch ({MAX_FILES_PER_TRANSFER_V2} file/batch)."
                    ),
                    AppLanguage::English => format!(
                        "Will be sent automatically in {batches} batches ({MAX_FILES_PER_TRANSFER_V2} files/batch)."
                    ),
                };
                Frame::new()
                    .inner_margin(Margin::symmetric(14, 6))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(note)
                                .size(FONT_SECONDARY)
                                .color(tokens.accent_text),
                        );
                    });
            }
        }
    });

    ui.add_space(SPACE_LG);

    // 2. Perangkat Tujuan
    section_header(
        ui,
        tokens,
        s.send_step_device,
        Some(s.send_step_device_sub),
        |ui| {
            ui.spacing_mut().item_spacing.x = SPACE_SM;
            if compact_button(ui, tokens, s.btn_connect_manually).clicked() {
                action = Some(SendAction::OpenManualConnect);
            }
            if icon_button(ui, tokens, UiIcon::Refresh, s.btn_find_devices, None).clicked() {
                action = Some(SendAction::RefreshDevices);
            }
        },
    );
    ui.add_space(SPACE_SM);

    list_container(ui, tokens, |ui| {
        if data.nearby_devices.is_empty() {
            empty_state(
                ui,
                tokens,
                UiIcon::Network,
                s.send_no_devices_title,
                s.send_no_devices_desc,
            );
        } else {
            for (idx, device) in data.nearby_devices.iter().enumerate() {
                if idx > 0 {
                    hairline_divider(ui, tokens);
                }
                let is_selected = data.selected_device_id == Some(device.id.as_str());
                let is_trusted = data.trusted_devices.iter().any(|t| {
                    t.matches_authenticated(&device.id, device.cert_fingerprint.as_deref())
                });
                let btn = match device.status {
                    ConnectionStatus::Connected => None,
                    ConnectionStatus::Connecting => Some(s.btn_connecting),
                    ConnectionStatus::Discovered | ConnectionStatus::Disconnected => {
                        Some(s.btn_connect)
                    }
                };
                if let Some(row_action) =
                    device_list_item(ui, tokens, data.lang, device, is_selected, is_trusted, btn)
                {
                    match row_action {
                        DeviceRowAction::Select => {
                            action = Some(SendAction::SelectDevice(device.id.clone()));
                        }
                        DeviceRowAction::PrimaryAction => {
                            action = Some(SendAction::ConnectDevice(device.id.clone()));
                        }
                        DeviceRowAction::TrustDevice => {
                            action = Some(SendAction::TrustDevice(device.id.clone()));
                        }
                        DeviceRowAction::CopyIp => {
                            action =
                                Some(SendAction::CopiedToClipboard(device.ip_address.clone()));
                        }
                    }
                }
            }
        }
    });

    ui.add_space(SPACE_LG);

    // 3. Ringkasan & Tombol Kirim (responsif)
    glass_panel(ui, tokens, |ui| {
        let can_send = !data.selected_files.is_empty() && target_device.is_some();
        let summary = match (data.selected_files.len(), target_device) {
            (0, _) => s.send_pick_file_prompt.to_string(),
            (_, None) => s.send_pick_device_prompt.to_string(),
            (count, Some(dev)) => {
                fmt_ready_to_send(data.lang, count, &format_bytes(total_size), &dev.name)
            }
        };

        let narrow = ui.available_width() < 540.0;
        if narrow {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                ui.add(
                    Label::new(
                        RichText::new(&summary)
                            .size(FONT_BODY)
                            .strong()
                            .color(tokens.primary_text),
                    )
                    .wrap(),
                );
                ui.add(
                    Label::new(
                        RichText::new(s.send_ready_hint)
                            .size(FONT_SECONDARY)
                            .color(tokens.secondary_text),
                    )
                    .wrap(),
                );
                ui.add_space(4.0);
                ui.add_enabled_ui(can_send, |ui| {
                    if primary_button(ui, tokens, s.btn_send_files).clicked() {
                        action = Some(SendAction::StartRealTransfer);
                    }
                });
            });
        } else {
            ui.horizontal(|ui| {
                let left_w = (ui.available_width() - 150.0).max(180.0);
                ui.allocate_ui_with_layout(
                    Vec2::new(left_w, 0.0),
                    Layout::top_down(Align::LEFT),
                    |ui| {
                        ui.set_max_width(left_w);
                        ui.spacing_mut().item_spacing.y = 2.0;
                        ui.add(
                            Label::new(
                                RichText::new(&summary)
                                    .size(FONT_BODY)
                                    .strong()
                                    .color(tokens.primary_text),
                            )
                            .wrap(),
                        );
                        ui.add(
                            Label::new(
                                RichText::new(s.send_ready_hint)
                                    .size(FONT_SECONDARY)
                                    .color(tokens.secondary_text),
                            )
                            .wrap(),
                        );
                    },
                );

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.add_enabled_ui(can_send, |ui| {
                        if primary_button(ui, tokens, s.btn_send_files).clicked() {
                            action = Some(SendAction::StartRealTransfer);
                        }
                    });
                });
            });
        }
    });

    // 4. Pengiriman Aktif
    let outgoing: Vec<&ActiveTransfer> = data
        .active_transfers
        .iter()
        .filter(|t| t.direction == TransferDirection::Sent)
        .collect();

    if !outgoing.is_empty() {
        ui.add_space(SPACE_LG);
        section_header(ui, tokens, s.send_step_active, None, |_| {});
        ui.add_space(SPACE_SM);

        for transfer in outgoing {
            if let Some(a) = render_transfer_progress_panel(ui, tokens, data.lang, transfer) {
                action = Some(a);
            }
            ui.add_space(SPACE_SM);
        }
    }

    action
}

/// Panel monitor progress real-time satu transfer (responsif tanpa tumpang tindih).
fn render_transfer_progress_panel(
    ui: &mut Ui,
    tokens: &ThemeTokens,
    lang: AppLanguage,
    transfer: &ActiveTransfer,
) -> Option<SendAction> {
    let mut action = None;
    let s = tr(lang);

    glass_panel(ui, tokens, |ui| {
        let narrow = ui.available_width() < 520.0;
        let dot = transfer_status_color(tokens, transfer.status);
        let status_lbl = transfer_status_for_direction(lang, transfer.status, transfer.direction);
        let file_progress_tag = if transfer.total_files > 1 && transfer.current_file_index > 0 {
            format!(
                "{} ({}/{})",
                transfer.file_name, transfer.current_file_index, transfer.total_files
            )
        } else {
            transfer.file_name.clone()
        };
        let sub = transfer
            .detail_message
            .clone()
            .unwrap_or_else(|| transfer.peer_name.clone());

        if narrow {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 3.0;
                ui.add(
                    Label::new(
                        RichText::new(&file_progress_tag)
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
                                RichText::new(&file_progress_tag)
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
        let speed_eta = match transfer.eta_seconds {
            Some(eta) if transfer.speed_mb_s > 0.0 => format!(
                "{:.1} MB/s  •  {}",
                transfer.speed_mb_s,
                fmt_eta_remaining(lang, &format_eta(eta))
            ),
            _ if transfer.speed_mb_s > 0.0 => format!("{:.1} MB/s", transfer.speed_mb_s),
            _ => String::new(),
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
                if !speed_eta.is_empty() {
                    ui.label(
                        RichText::new(&speed_eta)
                            .size(FONT_SECONDARY)
                            .monospace()
                            .color(tokens.secondary_text),
                    );
                }
                if transfer.status.is_interrupted() {
                    let resume_lbl = if lang == AppLanguage::Indonesian { "Lanjutkan" } else { "Resume" };
                    let retry_lbl = if lang == AppLanguage::Indonesian { "Ulangi dari awal" } else { "Retry from beginning" };
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = SPACE_SM;
                        if transfer.can_resume && primary_button(ui, tokens, resume_lbl).clicked() {
                            action = Some(SendAction::ResumeTransfer(transfer.transfer_id.clone()));
                        }
                        if secondary_button(ui, tokens, retry_lbl).clicked() {
                            action = Some(SendAction::RetryTransferFromBeginning(transfer.transfer_id.clone()));
                        }
                        if danger_button(ui, tokens, s.btn_cancel).clicked() {
                            action = Some(SendAction::CancelTransfer(transfer.transfer_id.clone()));
                        }
                    });
                } else if transfer.status.is_active() {
                    if danger_button(ui, tokens, s.btn_cancel).clicked() {
                        action = Some(SendAction::CancelTransfer(transfer.transfer_id.clone()));
                    }
                } else if compact_button(ui, tokens, s.btn_close).clicked() {
                    action = Some(SendAction::DismissTransfer(transfer.transfer_id.clone()));
                }
            });
        } else {
            ui.horizontal(|ui| {
                let left_w = (ui.available_width() - 360.0).max(150.0);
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
                    ui.spacing_mut().item_spacing.x = SPACE_SM;
                    if transfer.status.is_interrupted() {
                        let retry_lbl = if lang == AppLanguage::Indonesian { "Ulangi dari awal" } else { "Retry from beginning" };
                        let resume_lbl = if lang == AppLanguage::Indonesian { "Lanjutkan" } else { "Resume" };
                        if danger_button(ui, tokens, s.btn_cancel).clicked() {
                            action = Some(SendAction::CancelTransfer(transfer.transfer_id.clone()));
                        }
                        if secondary_button(ui, tokens, retry_lbl).clicked() {
                            action = Some(SendAction::RetryTransferFromBeginning(transfer.transfer_id.clone()));
                        }
                        if transfer.can_resume && primary_button(ui, tokens, resume_lbl).clicked() {
                            action = Some(SendAction::ResumeTransfer(transfer.transfer_id.clone()));
                        }
                    } else if transfer.status.is_active() {
                        if danger_button(ui, tokens, s.btn_cancel).clicked() {
                            action = Some(SendAction::CancelTransfer(transfer.transfer_id.clone()));
                        }
                    } else if compact_button(ui, tokens, s.btn_close).clicked() {
                        action = Some(SendAction::DismissTransfer(transfer.transfer_id.clone()));
                    }

                    if !speed_eta.is_empty() {
                        ui.label(
                            RichText::new(&speed_eta)
                                .size(FONT_SECONDARY)
                                .monospace()
                                .color(tokens.secondary_text),
                        );
                    }
                });
            });
        }
    });

    action
}
