//! Halaman Pengaturan (Settings) bergaya Windows 11 Settings.
//!
//! Kelompok pengaturan:
//! - Umum (Nama perangkat, Startup, Bahasa ID/EN)
//! - Penerimaan Otomatis / Auto Accept (Toggle ON/OFF, Perangkat tepercaya, Tambah/Hapus)
//! - Penyimpanan & pengiriman (Folder simpan, Penanganan duplikat, Batas paralel)
//! - Tampilan (Tema Gelap / Terang / Ikuti sistem)
//! - Jaringan Wi-Fi (Cari otomatis, Sambungkan manual, Port)
//! - Tentang & Riwayat

use crate::config::{
    AppConfig, AppLanguage, FileConflictBehavior, ThemeMode, APP_NAME, APP_VERSION, MIN_USER_PORT,
};
use crate::i18n::{
    conflict_behavior_label, device_type_label, fmt_code_badge, fmt_history_count, fmt_port_hint,
    fmt_version, theme_label, tr,
};
use crate::models::device::Device;
use crate::ui::components::{
    compact_button, danger_button, error_state, hairline_divider, icon_for_device, icon_widget,
    list_container, page_header, secondary_button, section_header, settings_row, toggle_switch,
};
use crate::ui::theme::{ThemeTokens, FONT_BODY, FONT_SECONDARY, ICON_MD, SPACE_LG, SPACE_SM};
use egui::{Align, ComboBox, DragValue, Frame, Label, Layout, Margin, RichText, Ui, Vec2};

/// Aksi yang dipicu pengguna dari halaman Pengaturan.
pub enum SettingsAction {
    ThemeChanged(ThemeMode),
    LanguageChanged(AppLanguage),
    AutoAcceptToggled(bool),
    TrustDevice(String),
    RemoveTrustedDevice(String),
    ShowMyPairingQr,
    OpenPairByCode,
    PickReceiveFolder,
    OpenManualConnect,
    DiscoveryToggled(bool),
    IdentityChanged,
    ConfigChanged,
    AskClearHistory,
    ResetDefaults,
}

/// Merender halaman Pengaturan secara responsif dan terlokalisasi penuh (ID / EN).
#[allow(clippy::too_many_arguments)]
pub fn render_settings(
    ui: &mut Ui,
    tokens: &ThemeTokens,
    config: &mut AppConfig,
    nearby_devices: &[Device],
    port_input: &mut String,
    port_error: &mut Option<String>,
    history_count: usize,
) -> Option<SettingsAction> {
    let mut action = None;
    let lang = config.language;
    let s = tr(lang);

    page_header(ui, tokens, s.settings_title, s.settings_subtitle, |ui| {
        if secondary_button(ui, tokens, s.btn_reset_defaults).clicked() {
            action = Some(SettingsAction::ResetDefaults);
        }
    });

    {
        // 1. UMUM / GENERAL
        section_header(ui, tokens, s.settings_general, None, |_| {});
        ui.add_space(SPACE_SM);

        list_container(ui, tokens, |ui| {
            settings_row(
                ui,
                tokens,
                s.settings_device_name,
                s.settings_device_name_desc,
                |ui| {
                    let w = ui.available_width().min(210.0);
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut config.device_name)
                            .hint_text("Windows-PC")
                            .margin(Margin::symmetric(8, 6))
                            .desired_width(w),
                    );
                    if resp.lost_focus() && !config.device_name.trim().is_empty() {
                        action = Some(SettingsAction::IdentityChanged);
                    }
                },
            );

            hairline_divider(ui, tokens);

            settings_row(
                ui,
                tokens,
                s.settings_language,
                s.settings_language_desc,
                |ui| {
                    let mut chosen = config.language;
                    let w = ui.available_width().min(185.0);
                    ComboBox::from_id_salt("settings_language_combo")
                        .width(w)
                        .selected_text(chosen.label())
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut chosen,
                                AppLanguage::Indonesian,
                                AppLanguage::Indonesian.label(),
                            );
                            ui.selectable_value(
                                &mut chosen,
                                AppLanguage::English,
                                AppLanguage::English.label(),
                            );
                        });
                    if chosen != config.language {
                        config.language = chosen;
                        action = Some(SettingsAction::LanguageChanged(chosen));
                    }
                },
            );

            hairline_divider(ui, tokens);

            settings_row(
                ui,
                tokens,
                s.settings_startup,
                s.settings_startup_desc,
                |ui| {
                    if toggle_switch(ui, tokens, &mut config.launch_on_startup).changed() {
                        action = Some(SettingsAction::ConfigChanged);
                    }
                },
            );
        });

        ui.add_space(SPACE_LG);

        // 2. PENERIMAAN OTOMATIS / AUTO ACCEPT
        section_header(ui, tokens, s.settings_auto_accept, None, |_| {});
        ui.add_space(SPACE_SM);

        list_container(ui, tokens, |ui| {
            settings_row(
                ui,
                tokens,
                s.settings_auto_accept_toggle,
                s.settings_auto_accept_desc,
                |ui| {
                    let prev = config.auto_accept_enabled;
                    if toggle_switch(ui, tokens, &mut config.auto_accept_enabled).changed()
                        && config.auto_accept_enabled != prev
                    {
                        action = Some(SettingsAction::AutoAcceptToggled(
                            config.auto_accept_enabled,
                        ));
                    }
                },
            );

            hairline_divider(ui, tokens);

            // Daftar Perangkat tepercaya
            Frame::new()
                .inner_margin(Margin::symmetric(16, 12))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = SPACE_SM;
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = SPACE_SM;
                            ui.label(
                                RichText::new(s.settings_trusted_devices)
                                    .size(FONT_BODY)
                                    .strong()
                                    .color(tokens.primary_text),
                            );
                            let qr_label = if lang == AppLanguage::Indonesian {
                                "QR Perangkat Ini"
                            } else {
                                "My Pairing QR"
                            };
                            let pair_label = if lang == AppLanguage::Indonesian {
                                "Pasangkan via QR"
                            } else {
                                "Pair via QR"
                            };
                            if compact_button(ui, tokens, qr_label).clicked() {
                                action = Some(SettingsAction::ShowMyPairingQr);
                            }
                            if compact_button(ui, tokens, pair_label).clicked() {
                                action = Some(SettingsAction::OpenPairByCode);
                            }
                        });

                        if config.trusted_devices.is_empty() {
                            ui.add(
                                Label::new(
                                    RichText::new(s.settings_trusted_empty)
                                        .size(FONT_SECONDARY)
                                        .color(tokens.secondary_text),
                                )
                                .wrap(),
                            );
                        } else {
                            let trusted_snapshot = config.trusted_devices.clone();
                            for (idx, td) in trusted_snapshot.iter().enumerate() {
                                if idx > 0 {
                                    hairline_divider(ui, tokens);
                                }
                                let narrow = ui.available_width() < 460.0;
                                let trust_badge = if lang == AppLanguage::Indonesian {
                                    "Dipercaya"
                                } else {
                                    "Trusted"
                                };
                                let meta = format!(
                                    "{}  •  {}  •  {}",
                                    device_type_label(lang, td.device_type),
                                    trust_badge,
                                    fmt_code_badge(lang, &td.short_code())
                                );
                                if narrow {
                                    ui.vertical(|ui| {
                                        ui.spacing_mut().item_spacing.y = 4.0;
                                        ui.horizontal(|ui| {
                                            icon_widget(
                                                ui,
                                                icon_for_device(td.device_type),
                                                ICON_MD,
                                                tokens.accent_text,
                                            );
                                            ui.label(
                                                RichText::new(&td.device_name)
                                                    .size(FONT_BODY)
                                                    .color(tokens.primary_text),
                                            );
                                        });
                                        ui.label(
                                            RichText::new(&meta)
                                                .size(FONT_SECONDARY)
                                                .monospace()
                                                .color(tokens.secondary_text),
                                        );
                                        if danger_button(ui, tokens, s.btn_remove).clicked() {
                                            action = Some(SettingsAction::RemoveTrustedDevice(
                                                td.device_id.clone(),
                                            ));
                                        }
                                    });
                                } else {
                                    ui.horizontal(|ui| {
                                        icon_widget(
                                            ui,
                                            icon_for_device(td.device_type),
                                            ICON_MD,
                                            tokens.accent_text,
                                        );
                                        let left_w = (ui.available_width() - 120.0).max(140.0);
                                        ui.allocate_ui_with_layout(
                                            Vec2::new(left_w, 0.0),
                                            Layout::top_down(Align::LEFT),
                                            |ui| {
                                                ui.set_max_width(left_w);
                                                ui.spacing_mut().item_spacing.y = 2.0;
                                                ui.add(
                                                    Label::new(
                                                        RichText::new(&td.device_name)
                                                            .size(FONT_BODY)
                                                            .color(tokens.primary_text),
                                                    )
                                                    .truncate(),
                                                );
                                                ui.add(
                                                    Label::new(
                                                        RichText::new(&meta)
                                                            .size(FONT_SECONDARY)
                                                            .monospace()
                                                            .color(tokens.secondary_text),
                                                    )
                                                    .truncate(),
                                                );
                                            },
                                        );
                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                if danger_button(ui, tokens, s.btn_remove).clicked()
                                                {
                                                    action =
                                                        Some(SettingsAction::RemoveTrustedDevice(
                                                            td.device_id.clone(),
                                                        ));
                                                }
                                            },
                                        );
                                    });
                                }
                            }
                        }

                        // Perangkat terhubung terverifikasi yang dapat ditambahkan secara eksplisit
                        let trustable: Vec<&Device> = nearby_devices
                            .iter()
                            .filter(|d| {
                                d.cert_fingerprint
                                    .as_deref()
                                    .is_some_and(|fp| fp.len() == 64)
                                    && !config.is_device_trusted(
                                        &d.id,
                                        d.cert_fingerprint.as_deref(),
                                    )
                            })
                            .collect();

                        if !trustable.is_empty() {
                            ui.add_space(4.0);
                            hairline_divider(ui, tokens);
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(s.settings_available_to_trust)
                                    .size(FONT_SECONDARY)
                                    .color(tokens.secondary_text),
                            );
                            for dev in trustable {
                                let code = dev
                                    .cert_fingerprint
                                    .as_deref()
                                    .map(crate::network::tls::format_short_fingerprint)
                                    .unwrap_or_default();
                                let meta = format!(
                                    "{}  •  {}",
                                    device_type_label(lang, dev.device_type),
                                    fmt_code_badge(lang, &code)
                                );
                                ui.horizontal(|ui| {
                                    icon_widget(
                                        ui,
                                        icon_for_device(dev.device_type),
                                        ICON_MD,
                                        tokens.secondary_text,
                                    );
                                    let left_w = (ui.available_width() - 120.0).max(120.0);
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(left_w, 0.0),
                                        Layout::top_down(Align::LEFT),
                                        |ui| {
                                            ui.set_max_width(left_w);
                                            ui.add(
                                                Label::new(
                                                    RichText::new(&dev.name)
                                                        .size(FONT_BODY)
                                                        .color(tokens.primary_text),
                                                )
                                                .truncate(),
                                            );
                                            ui.add(
                                                Label::new(
                                                    RichText::new(&meta)
                                                        .size(FONT_SECONDARY)
                                                        .monospace()
                                                        .color(tokens.secondary_text),
                                                )
                                                .truncate(),
                                            );
                                        },
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if compact_button(ui, tokens, s.btn_trust).clicked() {
                                            action =
                                                Some(SettingsAction::TrustDevice(dev.id.clone()));
                                        }
                                    });
                                });
                            }
                        }
                    });
                });
        });

        ui.add_space(SPACE_LG);

        // 3. PENYIMPANAN & PENGIRIMAN / STORAGE & TRANSFERS
        section_header(ui, tokens, s.settings_transfer_storage, None, |_| {});
        ui.add_space(SPACE_SM);

        list_container(ui, tokens, |ui| {
            let folder_display = config.receive_folder.display().to_string();
            settings_row(
                ui,
                tokens,
                s.settings_save_folder,
                &folder_display,
                |ui| {
                    if secondary_button(ui, tokens, s.btn_change_folder).clicked() {
                        action = Some(SettingsAction::PickReceiveFolder);
                    }
                },
            );

            hairline_divider(ui, tokens);

            settings_row(
                ui,
                tokens,
                s.settings_duplicate_files,
                s.settings_duplicate_files_desc,
                |ui| {
                    let prev = config.conflict_behavior;
                    let w = ui.available_width().min(195.0);
                    ComboBox::from_id_salt("settings_conflict_combo")
                        .width(w)
                        .selected_text(conflict_behavior_label(lang, config.conflict_behavior))
                        .show_ui(ui, |ui| {
                            for option in [
                                FileConflictBehavior::Ask,
                                FileConflictBehavior::Rename,
                                FileConflictBehavior::Replace,
                                FileConflictBehavior::Skip,
                            ] {
                                ui.selectable_value(
                                    &mut config.conflict_behavior,
                                    option,
                                    conflict_behavior_label(lang, option),
                                );
                            }
                        });
                    if config.conflict_behavior != prev {
                        action = Some(SettingsAction::ConfigChanged);
                    }
                },
            );

            hairline_divider(ui, tokens);

            settings_row(
                ui,
                tokens,
                s.settings_max_transfers,
                s.settings_max_transfers_desc,
                |ui| {
                    if ui
                        .add(
                            DragValue::new(&mut config.max_concurrent_transfers)
                                .range(1..=8)
                                .speed(0.1),
                        )
                        .changed()
                    {
                        action = Some(SettingsAction::ConfigChanged);
                    }
                },
            );
        });

        ui.add_space(SPACE_LG);

        // 4. TAMPILAN / APPEARANCE
        section_header(ui, tokens, s.settings_appearance, None, |_| {});
        ui.add_space(SPACE_SM);

        list_container(ui, tokens, |ui| {
            settings_row(ui, tokens, s.settings_theme, s.settings_theme_desc, |ui| {
                let mut chosen = config.theme;
                let w = ui.available_width().min(165.0);
                ComboBox::from_id_salt("settings_theme_combo")
                    .width(w)
                    .selected_text(theme_label(lang, chosen))
                    .show_ui(ui, |ui| {
                        for mode in [ThemeMode::Dark, ThemeMode::Light, ThemeMode::System] {
                            ui.selectable_value(&mut chosen, mode, theme_label(lang, mode));
                        }
                    });
                if chosen != config.theme {
                    action = Some(SettingsAction::ThemeChanged(chosen));
                }
            });
        });

        ui.add_space(SPACE_LG);

        // 5. JARINGAN WI-FI / WI-FI NETWORK
        section_header(ui, tokens, s.settings_network, None, |_| {});
        ui.add_space(SPACE_SM);

        list_container(ui, tokens, |ui| {
            settings_row(
                ui,
                tokens,
                s.settings_auto_discover,
                s.settings_auto_discover_desc,
                |ui| {
                    let prev = config.discovery_enabled;
                    if toggle_switch(ui, tokens, &mut config.discovery_enabled).changed()
                        && config.discovery_enabled != prev
                    {
                        action = Some(SettingsAction::DiscoveryToggled(config.discovery_enabled));
                    }
                },
            );

            hairline_divider(ui, tokens);

            settings_row(
                ui,
                tokens,
                s.settings_manual_connect,
                s.settings_manual_connect_desc,
                |ui| {
                    if secondary_button(ui, tokens, s.btn_enter_address).clicked() {
                        action = Some(SettingsAction::OpenManualConnect);
                    }
                },
            );

            hairline_divider(ui, tokens);

            let port_desc = fmt_port_hint(lang, MIN_USER_PORT);
            settings_row(ui, tokens, s.settings_port, &port_desc, |ui| {
                let w = ui.available_width().min(115.0);
                let resp = ui.add(
                    egui::TextEdit::singleline(port_input)
                        .hint_text("53317")
                        .margin(Margin::symmetric(8, 6))
                        .desired_width(w),
                );
                if resp.changed() {
                    match port_input.trim().parse::<u16>() {
                        Ok(parsed) if AppConfig::is_valid_port(parsed) => {
                            config.port = parsed;
                            *port_error = None;
                            action = Some(SettingsAction::IdentityChanged);
                        }
                        _ => {
                            *port_error = Some(s.banner_port_invalid.to_string());
                        }
                    }
                }
            });

            if let Some(err) = port_error.as_deref() {
                Frame::new()
                    .inner_margin(Margin::symmetric(16, 8))
                    .show(ui, |ui| {
                        error_state(ui, tokens, err);
                    });
            }
        });

        ui.add_space(SPACE_LG);

        // 6. TENTANG & RIWAYAT / ABOUT & HISTORY
        section_header(ui, tokens, s.settings_about, None, |_| {});
        ui.add_space(SPACE_SM);

        list_container(ui, tokens, |ui| {
            settings_row(ui, tokens, APP_NAME, s.settings_about_desc, |ui| {
                ui.label(
                    RichText::new(fmt_version(lang, APP_VERSION))
                        .size(FONT_SECONDARY)
                        .color(tokens.secondary_text),
                );
            });

            hairline_divider(ui, tokens);

            let hist_desc = fmt_history_count(lang, history_count);
            settings_row(ui, tokens, s.settings_history_row, &hist_desc, |ui| {
                ui.add_enabled_ui(history_count > 0, |ui| {
                    if danger_button(ui, tokens, s.btn_clear_history).clicked() {
                        action = Some(SettingsAction::AskClearHistory);
                    }
                });
            });
        });
    }

    action
}
