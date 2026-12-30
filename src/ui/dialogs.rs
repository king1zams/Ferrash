//! Dialog modal floating dengan sentuhan Liquid Glass, responsif, dan terlokalisasi penuh (ID / EN).

use crate::config::AppLanguage;
use crate::i18n::{
    conflict_resolution_label, fmt_conflict_warning, fmt_incoming_dialog_intro, tr,
};
use crate::models::transfer::{format_bytes, IncomingTransferRequest};
use crate::storage::file_manager::ConflictResolution;
use crate::ui::components::{
    danger_button, error_state, hairline_divider, icon_widget, primary_button, secondary_button,
    UiIcon,
};
use crate::ui::theme::{
    lerp_color, with_alpha, ThemeTokens, ANIM_NORMAL, DIALOG_PADDING, FONT_BODY, FONT_SECONDARY,
    FONT_SECTION_TITLE, ICON_SM, RADIUS_LG, RADIUS_SM, SPACE_MD, SPACE_SM,
};
use egui::{
    Align, Align2, Area, Color32, ComboBox, Context, CornerRadius, Frame, Id, Key, Label, Layout,
    Margin, Order, RichText, Sense, Stroke, Vec2,
};
use std::path::Path;

/// Aksi dialog permintaan file masuk.
pub enum IncomingDialogAction {
    Accept {
        conflict_resolution: ConflictResolution,
        trust_sender: bool,
    },
    Reject,
}

/// Aksi dialog koneksi manual IP & Port.
pub enum ManualConnectAction {
    Connect,
    Close,
}

/// Aksi dialog ubah nama perangkat.
pub enum RenameDeviceAction {
    Save,
    Close,
}

/// Aksi dialog konfirmasi umum.
pub enum ConfirmDialogAction {
    Confirm,
    Cancel,
}

fn animate_dialog_open(ctx: &Context, id_salt: &str) -> f32 {
    ctx.animate_value_with_time(Id::new(id_salt).with("fade_in"), 1.0, ANIM_NORMAL)
}

fn draw_modal_backdrop(ctx: &Context, tokens: &ThemeTokens, id_salt: &str, open_t: f32) {
    let screen_rect = ctx.screen_rect();
    let max_alpha = if tokens.is_dark { 145.0 } else { 95.0 };
    let alpha = (max_alpha * open_t).round() as u8;

    Area::new(Id::new(id_salt))
        .order(Order::Middle)
        .fixed_pos(screen_rect.min)
        .show(ctx, |ui| {
            let (rect, _) = ui.allocate_exact_size(screen_rect.size(), Sense::click());
            ui.painter()
                .rect_filled(rect, CornerRadius::ZERO, Color32::from_black_alpha(alpha));
        });
}

fn dialog_frame(tokens: &ThemeTokens, open_t: f32) -> Frame {
    let base_alpha = if tokens.is_dark { 240.0 } else { 246.0 };
    let fill = with_alpha(tokens.surface, (base_alpha * open_t).round() as u8);
    let border = if tokens.is_dark {
        lerp_color(tokens.border, Color32::WHITE, 0.12)
    } else {
        tokens.border
    };

    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(
            1.0_f32,
            with_alpha(border, (255.0 * open_t).round() as u8),
        ))
        .shadow(tokens.dialog_shadow)
        .corner_radius(CornerRadius::same(RADIUS_LG))
        .inner_margin(Margin::same(DIALOG_PADDING))
}

fn safe_dialog_width(ctx: &Context, preferred: f32) -> f32 {
    let screen_w = ctx.screen_rect().width();
    preferred.min((screen_w - 40.0).max(280.0))
}

fn safe_dialog_max_height(ctx: &Context) -> f32 {
    (ctx.screen_rect().height() - 64.0).max(260.0)
}

/// Dialog konfirmasi permintaan file masuk (Accept / Decline + konflik + opsi Percayai perangkat ini).
pub fn render_incoming_transfer_dialog(
    ctx: &Context,
    tokens: &ThemeTokens,
    lang: AppLanguage,
    request: &mut IncomingTransferRequest,
    save_dir: &Path,
) -> Option<IncomingDialogAction> {
    let s = tr(lang);
    let open_t = animate_dialog_open(ctx, "ferrash_incoming_modal");
    draw_modal_backdrop(ctx, tokens, "ferrash_incoming_backdrop", open_t);

    if ctx.input(|i| i.key_pressed(Key::Escape)) {
        return Some(IncomingDialogAction::Reject);
    }

    let mut action = None;
    let dialog_w = safe_dialog_width(ctx, 470.0);
    let max_h = safe_dialog_max_height(ctx);
    let y_offset = (1.0 - open_t) * 6.0;

    let win = egui::Window::new("Incoming Transfer")
        .id(Id::new("ferrash_incoming_modal"))
        .order(Order::Foreground)
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .anchor(Align2::CENTER_CENTER, Vec2::new(0.0, y_offset))
        .auto_sized()
        .min_width(dialog_w)
        .max_width(dialog_w)
        .max_height(max_h)
        .frame(dialog_frame(tokens, open_t))
        .show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("incoming_modal_outer_scroll")
                .auto_shrink([false, true])
                .max_height((max_h - 48.0).max(200.0))
                .show(ui, |ui| {
                    ui.add(
                        Label::new(
                            RichText::new(s.dlg_incoming_title)
                                .size(FONT_SECTION_TITLE + 1.0)
                                .strong()
                                .color(tokens.primary_text),
                        )
                        .wrap(),
                    );
                    ui.add_space(4.0);
                    ui.add(
                        Label::new(
                            RichText::new(fmt_incoming_dialog_intro(
                                lang,
                                &request.sender_name,
                                request.file_count(),
                                &format_bytes(request.total_bytes()),
                            ))
                            .size(FONT_BODY)
                            .color(tokens.secondary_text),
                        )
                        .wrap(),
                    );
                    ui.add_space(3.0);
                    ui.add(
                        Label::new(
                            RichText::new(format!(
                                "{} {}  •  {} {}",
                                s.receive_verification_code,
                                request.sender_fingerprint,
                                s.receive_save_folder_prefix,
                                save_dir.display()
                            ))
                            .size(FONT_SECONDARY)
                            .monospace()
                            .color(tokens.secondary_text),
                        )
                        .wrap(),
                    );

                    ui.add_space(SPACE_MD);

                    Frame::new()
                        .fill(tokens.surface_subtle)
                        .stroke(Stroke::new(1.0_f32, tokens.border))
                        .corner_radius(CornerRadius::same(RADIUS_SM))
                        .inner_margin(Margin::symmetric(12, 9))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            egui::ScrollArea::vertical()
                                .id_salt("incoming_files_scroll")
                                .auto_shrink([false, true])
                                .max_height(135.0)
                                .show(ui, |ui| {
                                    for (name, size) in &request.files {
                                        let is_dup = request.conflicting_files.contains(name);
                                        ui.horizontal(|ui| {
                                            let name_w = (ui.available_width() - 120.0).max(100.0);
                                            ui.allocate_ui_with_layout(
                                                Vec2::new(name_w, 18.0),
                                                Layout::left_to_right(Align::Center),
                                                |ui| {
                                                    ui.add(
                                                        Label::new(
                                                            RichText::new(name)
                                                                .size(FONT_SECONDARY)
                                                                .color(tokens.primary_text),
                                                        )
                                                        .truncate(),
                                                    );
                                                },
                                            );
                                            ui.with_layout(
                                                Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    ui.spacing_mut().item_spacing.x = 6.0;
                                                    ui.label(
                                                        RichText::new(format_bytes(*size))
                                                            .size(FONT_SECONDARY)
                                                            .monospace()
                                                            .color(tokens.secondary_text),
                                                    );
                                                    if is_dup {
                                                        ui.label(
                                                            RichText::new(s.receive_already_exists)
                                                                .size(FONT_SECONDARY - 1.0)
                                                                .strong()
                                                                .color(tokens.warning),
                                                        );
                                                    }
                                                },
                                            );
                                        });
                                    }
                                });
                        });

                    if request.has_conflicts() {
                        ui.add_space(SPACE_SM);
                        Frame::new()
                            .fill(with_alpha(
                                tokens.warning,
                                if tokens.is_dark { 24 } else { 20 },
                            ))
                            .stroke(Stroke::new(1.0_f32, with_alpha(tokens.warning, 120)))
                            .corner_radius(CornerRadius::same(RADIUS_SM))
                            .inner_margin(Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    icon_widget(ui, UiIcon::Alert, ICON_SM, tokens.warning);
                                    ui.add(
                                        Label::new(
                                            RichText::new(fmt_conflict_warning(
                                                lang,
                                                request.conflicting_files.len(),
                                            ))
                                            .size(FONT_SECONDARY)
                                            .color(tokens.primary_text),
                                        )
                                        .wrap(),
                                    );
                                });
                                ui.add_space(6.0);
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        RichText::new(s.dlg_incoming_action_label)
                                            .size(FONT_SECONDARY)
                                            .color(tokens.secondary_text),
                                    );
                                    ComboBox::from_id_salt("incoming_conflict_combo")
                                        .width(185.0)
                                        .selected_text(conflict_resolution_label(
                                            lang,
                                            request.selected_conflict_resolution,
                                        ))
                                        .show_ui(ui, |ui| {
                                            for opt in [
                                                ConflictResolution::Rename,
                                                ConflictResolution::Replace,
                                                ConflictResolution::Cancel,
                                            ] {
                                                ui.selectable_value(
                                                    &mut request.selected_conflict_resolution,
                                                    opt,
                                                    conflict_resolution_label(lang, opt),
                                                );
                                            }
                                        });
                                });
                            });
                    }

                    // Checkbox eksplisit "Percayai perangkat ini" — HANYA bila terautentikasi TLS
                    if request.is_sender_authenticated() {
                        ui.add_space(SPACE_SM);
                        ui.checkbox(&mut request.trust_sender, s.dlg_incoming_trust_checkbox);
                        ui.add(
                            Label::new(
                                RichText::new(s.dlg_incoming_trust_hint)
                                    .size(FONT_SECONDARY - 0.5)
                                    .color(tokens.secondary_text),
                            )
                            .wrap(),
                        );
                    }

                    ui.add_space(SPACE_SM);
                    ui.add(
                        Label::new(
                            RichText::new(s.dlg_incoming_security_note)
                                .size(FONT_SECONDARY)
                                .color(tokens.secondary_text),
                        )
                        .wrap(),
                    );

                    ui.add_space(SPACE_MD);
                    hairline_divider(ui, tokens);
                    ui.add_space(SPACE_MD);

                    let will_cancel = request.has_conflicts()
                        && request.selected_conflict_resolution == ConflictResolution::Cancel;

                    ui.horizontal(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = SPACE_SM;
                            if will_cancel {
                                if danger_button(ui, tokens, s.btn_cancel).clicked() {
                                    action = Some(IncomingDialogAction::Reject);
                                }
                            } else {
                                let accept_label = if request.has_conflicts()
                                    && request.selected_conflict_resolution
                                        == ConflictResolution::Replace
                                {
                                    s.btn_accept_replace
                                } else {
                                    s.btn_accept
                                };
                                if primary_button(ui, tokens, accept_label).clicked() {
                                    action = Some(IncomingDialogAction::Accept {
                                        conflict_resolution: request.selected_conflict_resolution,
                                        trust_sender: request.trust_sender
                                            && request.is_sender_authenticated(),
                                    });
                                }
                            }
                            if danger_button(ui, tokens, s.btn_decline).clicked() {
                                action = Some(IncomingDialogAction::Reject);
                            }
                        });
                    });
                });
        });

    let _ = win;

    action
}

/// Dialog koneksi manual menggunakan IP & Port lokal.
pub fn render_manual_connect_dialog(
    ctx: &Context,
    tokens: &ThemeTokens,
    lang: AppLanguage,
    ip_input: &mut String,
    port_input: &mut String,
    is_connecting: bool,
    error_message: Option<&str>,
) -> Option<ManualConnectAction> {
    let s = tr(lang);
    let open_t = animate_dialog_open(ctx, "ferrash_manual_connect_modal");
    draw_modal_backdrop(ctx, tokens, "ferrash_manual_connect_backdrop", open_t);

    if !is_connecting && ctx.input(|i| i.key_pressed(Key::Escape)) {
        return Some(ManualConnectAction::Close);
    }

    let mut action = None;
    let dialog_w = safe_dialog_width(ctx, 420.0);
    let y_offset = (1.0 - open_t) * 6.0;

    let win = egui::Window::new("Manual Connection")
        .id(Id::new("ferrash_manual_connect_modal"))
        .order(Order::Foreground)
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .anchor(Align2::CENTER_CENTER, Vec2::new(0.0, y_offset))
        .auto_sized()
        .min_width(dialog_w)
        .max_width(dialog_w)
        .frame(dialog_frame(tokens, open_t))
        .show(ctx, |ui| {
            ui.label(
                RichText::new(s.dlg_manual_title)
                    .size(FONT_SECTION_TITLE + 1.0)
                    .strong()
                    .color(tokens.primary_text),
            );
            ui.add_space(2.0);
            ui.add(
                Label::new(
                    RichText::new(s.dlg_manual_desc)
                        .size(FONT_SECONDARY)
                        .color(tokens.secondary_text),
                )
                .wrap(),
            );

            ui.add_space(SPACE_MD);

            ui.add_enabled_ui(!is_connecting, |ui| {
                ui.label(
                    RichText::new(s.dlg_manual_ip_label)
                        .size(FONT_SECONDARY)
                        .color(tokens.primary_text),
                );
                let ip_resp = ui.add(
                    egui::TextEdit::singleline(ip_input)
                        .hint_text("192.168.1.50")
                        .margin(Margin::symmetric(8, 6))
                        .desired_width(ui.available_width()),
                );

                ui.add_space(SPACE_SM);

                ui.label(
                    RichText::new(s.dlg_manual_port_label)
                        .size(FONT_SECONDARY)
                        .color(tokens.primary_text),
                );
                let port_resp = ui.add(
                    egui::TextEdit::singleline(port_input)
                        .hint_text("53317")
                        .margin(Margin::symmetric(8, 6))
                        .desired_width(ui.available_width()),
                );

                if (ip_resp.lost_focus() || port_resp.lost_focus())
                    && ctx.input(|i| i.key_pressed(Key::Enter))
                {
                    action = Some(ManualConnectAction::Connect);
                }
            });

            if is_connecting {
                ui.add_space(SPACE_SM);
                ui.horizontal(|ui| {
                    ui.add(egui::Spinner::new().size(14.0).color(tokens.accent_text));
                    ui.label(
                        RichText::new(s.dlg_manual_connecting)
                            .size(FONT_SECONDARY)
                            .color(tokens.secondary_text),
                    );
                });
            }

            if let Some(err) = error_message {
                ui.add_space(SPACE_SM);
                error_state(ui, tokens, err);
            }

            ui.add_space(SPACE_MD);
            hairline_divider(ui, tokens);
            ui.add_space(SPACE_MD);

            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = SPACE_SM;
                    ui.add_enabled_ui(!is_connecting, |ui| {
                        let btn_label = if is_connecting {
                            s.btn_connecting
                        } else {
                            s.btn_connect
                        };
                        if primary_button(ui, tokens, btn_label).clicked() {
                            action = Some(ManualConnectAction::Connect);
                        }
                        if secondary_button(ui, tokens, s.btn_cancel).clicked() {
                            action = Some(ManualConnectAction::Close);
                        }
                    });
                });
            });
        });

    let _ = win;

    action
}

/// Dialog cepat untuk mengganti nama perangkat langsung dari Beranda.
pub fn render_rename_device_dialog(
    ctx: &Context,
    tokens: &ThemeTokens,
    lang: AppLanguage,
    draft_name: &mut String,
    error_message: Option<&str>,
) -> Option<RenameDeviceAction> {
    let s = tr(lang);
    let open_t = animate_dialog_open(ctx, "ferrash_rename_modal");
    draw_modal_backdrop(ctx, tokens, "ferrash_rename_backdrop", open_t);

    if ctx.input(|i| i.key_pressed(Key::Escape)) {
        return Some(RenameDeviceAction::Close);
    }

    let mut action = None;
    let dialog_w = safe_dialog_width(ctx, 396.0);
    let y_offset = (1.0 - open_t) * 6.0;

    let win = egui::Window::new("Rename Device")
        .id(Id::new("ferrash_rename_modal"))
        .order(Order::Foreground)
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .anchor(Align2::CENTER_CENTER, Vec2::new(0.0, y_offset))
        .auto_sized()
        .min_width(dialog_w)
        .max_width(dialog_w)
        .frame(dialog_frame(tokens, open_t))
        .show(ctx, |ui| {
            ui.label(
                RichText::new(s.dlg_rename_title)
                    .size(FONT_SECTION_TITLE + 1.0)
                    .strong()
                    .color(tokens.primary_text),
            );
            ui.add_space(2.0);
            ui.add(
                Label::new(
                    RichText::new(s.dlg_rename_desc)
                        .size(FONT_SECONDARY)
                        .color(tokens.secondary_text),
                )
                .wrap(),
            );

            ui.add_space(SPACE_MD);

            let input_resp = ui.add(
                egui::TextEdit::singleline(draft_name)
                    .hint_text(s.dlg_rename_hint)
                    .margin(Margin::symmetric(8, 6))
                    .desired_width(ui.available_width()),
            );

            if input_resp.lost_focus() && ctx.input(|i| i.key_pressed(Key::Enter)) {
                action = Some(RenameDeviceAction::Save);
            }

            if let Some(err) = error_message {
                ui.add_space(SPACE_SM);
                error_state(ui, tokens, err);
            }

            ui.add_space(SPACE_MD);
            hairline_divider(ui, tokens);
            ui.add_space(SPACE_MD);

            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = SPACE_SM;
                    if primary_button(ui, tokens, s.btn_save).clicked() {
                        action = Some(RenameDeviceAction::Save);
                    }
                    if secondary_button(ui, tokens, s.btn_cancel).clicked() {
                        action = Some(RenameDeviceAction::Close);
                    }
                });
            });
        });

    let _ = win;

    action
}

/// Dialog konfirmasi umum (misalnya sebelum menghapus seluruh riwayat).
pub fn render_confirm_dialog(
    ctx: &Context,
    tokens: &ThemeTokens,
    lang: AppLanguage,
    title: &str,
    message: &str,
    confirm_label: &str,
) -> Option<ConfirmDialogAction> {
    let s = tr(lang);
    let open_t = animate_dialog_open(ctx, "ferrash_confirm_modal");
    draw_modal_backdrop(ctx, tokens, "ferrash_confirm_backdrop", open_t);

    if ctx.input(|i| i.key_pressed(Key::Escape)) {
        return Some(ConfirmDialogAction::Cancel);
    }

    let mut action = None;
    let dialog_w = safe_dialog_width(ctx, 396.0);
    let y_offset = (1.0 - open_t) * 6.0;

    let win = egui::Window::new(title)
        .id(Id::new("ferrash_confirm_modal"))
        .order(Order::Foreground)
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .anchor(Align2::CENTER_CENTER, Vec2::new(0.0, y_offset))
        .auto_sized()
        .min_width(dialog_w)
        .max_width(dialog_w)
        .frame(dialog_frame(tokens, open_t))
        .show(ctx, |ui| {
            ui.add(
                Label::new(
                    RichText::new(title)
                        .size(FONT_SECTION_TITLE + 1.0)
                        .strong()
                        .color(tokens.primary_text),
                )
                .wrap(),
            );
            ui.add_space(6.0);
            ui.add(
                Label::new(
                    RichText::new(message)
                        .size(FONT_BODY)
                        .color(tokens.secondary_text),
                )
                .wrap(),
            );

            ui.add_space(SPACE_MD);
            hairline_divider(ui, tokens);
            ui.add_space(SPACE_MD);

            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = SPACE_SM;
                    if danger_button(ui, tokens, confirm_label).clicked() {
                        action = Some(ConfirmDialogAction::Confirm);
                    }
                    if secondary_button(ui, tokens, s.btn_cancel).clicked() {
                        action = Some(ConfirmDialogAction::Cancel);
                    }
                });
            });
        });

    let _ = win;

    action
}


/// Hasil interaksi dialog konfirmasi pairing / trust perangkat pertama kali.
pub enum PairingConfirmAction {
    Confirm,
    Cancel,
}

/// Dialog verifikasi fingerprint eksplisit sebelum menambahkan perangkat ke Perangkat tepercaya.
#[allow(clippy::too_many_arguments)]
pub fn render_pairing_confirm_dialog(
    ctx: &Context,
    tokens: &ThemeTokens,
    lang: AppLanguage,
    peer_name: &str,
    peer_type: crate::models::device::DeviceType,
    peer_id: &str,
    peer_fingerprint: &str,
    local_short_code: &str,
) -> Option<PairingConfirmAction> {
    let mut action = None;
    let is_id = lang == AppLanguage::Indonesian;
    let title = if is_id {
        "Verifikasi & Percayai Perangkat"
    } else {
        "Verify & Trust Device"
    };
    let subtitle = if is_id {
        "Pastikan kode verifikasi di bawah cocok dengan yang tampil di perangkat tujuan sebelum mempercayainya."
    } else {
        "Confirm that the verification fingerprint below matches the other device before trusting it."
    };

    let open_t = animate_dialog_open(ctx, "ferrash_pairing_confirm_modal");
    draw_modal_backdrop(ctx, tokens, "ferrash_pairing_confirm_backdrop", open_t);

    if ctx.input(|i| i.key_pressed(Key::Escape)) {
        return Some(PairingConfirmAction::Cancel);
    }

    let dialog_w = safe_dialog_width(ctx, 448.0);
    let y_offset = (1.0 - open_t) * 6.0;
    let peer_short = crate::network::tls::format_short_fingerprint(peer_fingerprint);
    let peer_full = crate::network::tls::format_full_fingerprint(peer_fingerprint);
    let type_label = crate::i18n::device_type_label(lang, peer_type);

    let win = egui::Window::new(title)
        .id(Id::new("ferrash_pairing_confirm_modal"))
        .order(Order::Foreground)
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .anchor(Align2::CENTER_CENTER, Vec2::new(0.0, y_offset))
        .auto_sized()
        .min_width(dialog_w)
        .max_width(dialog_w)
        .frame(dialog_frame(tokens, open_t))
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                icon_widget(
                    ui,
                    crate::ui::components::icon_for_device(peer_type),
                    crate::ui::theme::ICON_LG,
                    tokens.accent_text,
                );
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.label(
                        RichText::new(title)
                            .size(FONT_SECTION_TITLE + 1.0)
                            .strong()
                            .color(tokens.primary_text),
                    );
                    ui.label(
                        RichText::new(format!("{peer_name}  •  {type_label}"))
                            .size(FONT_SECONDARY)
                            .color(tokens.secondary_text),
                    );
                });
            });

            ui.add_space(SPACE_SM);
            ui.add(
                Label::new(
                    RichText::new(subtitle)
                        .size(FONT_SECONDARY)
                        .color(tokens.secondary_text),
                )
                .wrap(),
            );

            ui.add_space(SPACE_MD);
            Frame::new()
                .fill(tokens.surface_subtle)
                .stroke(Stroke::new(1.0_f32, tokens.border))
                .corner_radius(CornerRadius::same(crate::ui::theme::RADIUS_MD))
                .inner_margin(Margin::symmetric(14, 12))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 6.0;
                        ui.label(
                            RichText::new(if is_id {
                                "Kode Verifikasi Perangkat Ini (Lokal)"
                            } else {
                                "Your Device Verification Code"
                            })
                            .size(crate::ui::theme::FONT_CAPTION)
                            .color(tokens.secondary_text),
                        );
                        ui.label(
                            RichText::new(local_short_code)
                                .size(FONT_BODY + 2.0)
                                .monospace()
                                .strong()
                                .color(tokens.accent_text),
                        );

                        hairline_divider(ui, tokens);

                        ui.label(
                            RichText::new(if is_id {
                                "Kode Verifikasi Perangkat Tujuan"
                            } else {
                                "Peer Verification Fingerprint"
                            })
                            .size(crate::ui::theme::FONT_CAPTION)
                            .color(tokens.secondary_text),
                        );
                        ui.label(
                            RichText::new(&peer_short)
                                .size(FONT_SECTION_TITLE + 2.0)
                                .monospace()
                                .strong()
                                .color(tokens.success),
                        );
                        ui.add(
                            Label::new(
                                RichText::new(&peer_full)
                                    .size(crate::ui::theme::FONT_CAPTION)
                                    .monospace()
                                    .color(tokens.primary_text),
                            )
                            .wrap(),
                        );
                        ui.label(
                            RichText::new(format!("ID: {peer_id}"))
                                .size(crate::ui::theme::FONT_CAPTION)
                                .monospace()
                                .color(tokens.secondary_text),
                        );
                    });
                });

            ui.add_space(SPACE_MD);
            hairline_divider(ui, tokens);
            ui.add_space(SPACE_MD);

            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = SPACE_SM;
                    let confirm_text = if is_id {
                        "Verifikasi & Percayai"
                    } else {
                        "Verify & Trust"
                    };
                    if primary_button(ui, tokens, confirm_text).clicked() {
                        action = Some(PairingConfirmAction::Confirm);
                    }
                    if secondary_button(ui, tokens, tr(lang).btn_cancel).clicked() {
                        action = Some(PairingConfirmAction::Cancel);
                    }
                });
            });
        });

    let _ = win;

    action
}

/// Hasil interaksi dialog QR Pairing milik perangkat ini.
pub enum MyQrDialogAction {
    CopyCode(String),
    Close,
}

/// Menampilkan QR Code pairing ISO/IEC 18004 dan fingerprint persisten perangkat lokal.
#[allow(clippy::too_many_arguments)]
pub fn render_my_qr_dialog(
    ctx: &Context,
    tokens: &ThemeTokens,
    lang: AppLanguage,
    device_name: &str,
    local_short_code: &str,
    local_full_fp: &str,
    pairing_uri: &str,
    qr_matrix: Option<&crate::network::pairing::QrMatrix>,
) -> Option<MyQrDialogAction> {
    let mut action = None;
    let is_id = lang == AppLanguage::Indonesian;
    let title = if is_id {
        "QR Pairing Perangkat Ini"
    } else {
        "My Pairing QR Code"
    };
    let subtitle = if is_id {
        "Pindai QR atau salin kode pairing untuk memverifikasi fingerprint secara aman di perangkat lain."
    } else {
        "Scan this QR code or copy the pairing code to verify this device's fingerprint out-of-band."
    };

    let open_t = animate_dialog_open(ctx, "ferrash_my_qr_modal");
    draw_modal_backdrop(ctx, tokens, "ferrash_my_qr_backdrop", open_t);

    if ctx.input(|i| i.key_pressed(Key::Escape)) {
        return Some(MyQrDialogAction::Close);
    }

    let dialog_w = safe_dialog_width(ctx, 430.0);
    let y_offset = (1.0 - open_t) * 6.0;

    let win = egui::Window::new(title)
        .id(Id::new("ferrash_my_qr_modal"))
        .order(Order::Foreground)
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .anchor(Align2::CENTER_CENTER, Vec2::new(0.0, y_offset))
        .auto_sized()
        .min_width(dialog_w)
        .max_width(dialog_w)
        .frame(dialog_frame(tokens, open_t))
        .show(ctx, |ui| {
            ui.label(
                RichText::new(title)
                    .size(FONT_SECTION_TITLE + 1.0)
                    .strong()
                    .color(tokens.primary_text),
            );
            ui.add_space(4.0);
            ui.add(
                Label::new(
                    RichText::new(subtitle)
                        .size(FONT_SECONDARY)
                        .color(tokens.secondary_text),
                )
                .wrap(),
            );
            ui.add_space(SPACE_MD);

            if let Some(matrix) = qr_matrix {
                ui.vertical_centered(|ui| {
                    let qr_px = 220.0_f32;
                    let quiet = 12.0_f32;
                    let box_size = qr_px + quiet * 2.0;
                    let (rect, _) =
                        ui.allocate_exact_size(Vec2::splat(box_size), egui::Sense::hover());
                    let painter = ui.painter_at(rect);
                    painter.rect_filled(rect, CornerRadius::same(12), egui::Color32::WHITE);
                    let cell = qr_px / matrix.size as f32;
                    let ox = rect.min.x + quiet;
                    let oy = rect.min.y + quiet;
                    for y in 0..matrix.size {
                        for x in 0..matrix.size {
                            if matrix.get(x, y) {
                                let mrect = egui::Rect::from_min_size(
                                    egui::pos2(ox + x as f32 * cell, oy + y as f32 * cell),
                                    Vec2::splat(cell.ceil().max(cell)),
                                );
                                painter.rect_filled(
                                    mrect,
                                    0.0,
                                    egui::Color32::from_rgb(18, 20, 26),
                                );
                            }
                        }
                    }
                });
                ui.add_space(SPACE_MD);
            }

            Frame::new()
                .fill(tokens.surface_subtle)
                .stroke(Stroke::new(1.0_f32, tokens.border))
                .corner_radius(CornerRadius::same(crate::ui::theme::RADIUS_MD))
                .inner_margin(Margin::symmetric(12, 10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 4.0;
                        ui.label(
                            RichText::new(format!("{device_name}  •  {local_short_code}"))
                                .size(FONT_BODY)
                                .monospace()
                                .strong()
                                .color(tokens.accent_text),
                        );
                        ui.add(
                            Label::new(
                                RichText::new(local_full_fp)
                                    .size(crate::ui::theme::FONT_CAPTION)
                                    .monospace()
                                    .color(tokens.secondary_text),
                            )
                            .wrap(),
                        );
                    });
                });

            ui.add_space(SPACE_MD);
            hairline_divider(ui, tokens);
            ui.add_space(SPACE_MD);

            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = SPACE_SM;
                    if primary_button(ui, tokens, if is_id { "Tutup" } else { "Close" }).clicked() {
                        action = Some(MyQrDialogAction::Close);
                    }
                    if secondary_button(
                        ui,
                        tokens,
                        if is_id {
                            "Salin Kode Pairing"
                        } else {
                            "Copy Pairing Code"
                        },
                    )
                    .clicked()
                    {
                        ctx.copy_text(pairing_uri.to_string());
                        action = Some(MyQrDialogAction::CopyCode(pairing_uri.to_string()));
                    }
                });
            });
        });

    let _ = win;

    action
}

/// Hasil interaksi dialog Pair via QR / Kode Pairing.
pub enum PairByCodeAction {
    VerifyAndConnect(crate::network::pairing::PairingPayload),
    Cancel,
}

/// Dialog untuk menempelkan hasil scan QR `ferrash://pair?v=1&...`, memverifikasi fingerprint,
/// lalu membuka koneksi TLS 1.3 terpin sebelum perangkat dipercaya.
pub fn render_pair_by_code_dialog(
    ctx: &Context,
    tokens: &ThemeTokens,
    lang: AppLanguage,
    code_input: &mut String,
    error_message: Option<&str>,
) -> Option<PairByCodeAction> {
    let mut action = None;
    let is_id = lang == AppLanguage::Indonesian;
    let title = if is_id {
        "Pasangkan dengan Kode QR"
    } else {
        "Pair via QR / Code"
    };
    let subtitle = if is_id {
        "Tempel kode pairing (ferrash://pair?...) hasil pindai QR dari perangkat lain. Ferrash akan memverifikasi identitas keamanan secara langsung sebelum mempercayainya."
    } else {
        "Paste a scanned pairing URI (ferrash://pair?...) from the other device. Ferrash verifies its security identity live before trusting it."
    };

    let open_t = animate_dialog_open(ctx, "ferrash_pair_code_modal");
    draw_modal_backdrop(ctx, tokens, "ferrash_pair_code_backdrop", open_t);

    if ctx.input(|i| i.key_pressed(Key::Escape)) {
        return Some(PairByCodeAction::Cancel);
    }

    let dialog_w = safe_dialog_width(ctx, 456.0);
    let y_offset = (1.0 - open_t) * 6.0;
    let parsed = if code_input.trim().is_empty() {
        None
    } else {
        Some(crate::network::pairing::PairingPayload::parse_uri(code_input))
    };

    let win = egui::Window::new(title)
        .id(Id::new("ferrash_pair_code_modal"))
        .order(Order::Foreground)
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .anchor(Align2::CENTER_CENTER, Vec2::new(0.0, y_offset))
        .auto_sized()
        .min_width(dialog_w)
        .max_width(dialog_w)
        .frame(dialog_frame(tokens, open_t))
        .show(ctx, |ui| {
            ui.label(
                RichText::new(title)
                    .size(FONT_SECTION_TITLE + 1.0)
                    .strong()
                    .color(tokens.primary_text),
            );
            ui.add_space(4.0);
            ui.add(
                Label::new(
                    RichText::new(subtitle)
                        .size(FONT_SECONDARY)
                        .color(tokens.secondary_text),
                )
                .wrap(),
            );
            ui.add_space(SPACE_MD);

            ui.add(
                egui::TextEdit::multiline(code_input)
                    .desired_width(f32::INFINITY)
                    .desired_rows(3)
                    .hint_text("ferrash://pair?v=1&id=...&fp=...&port=53317&ip=..."),
            );

            ui.add_space(SPACE_SM);
            match &parsed {
                Some(Ok(payload)) => {
                    let short =
                        crate::network::tls::format_short_fingerprint(&payload.cert_fingerprint);
                    let dtype = crate::i18n::device_type_label(lang, payload.device_type);
                    let ip_label = payload.ip.as_deref().unwrap_or("LAN");
                    Frame::new()
                        .fill(tokens.surface_subtle)
                        .stroke(Stroke::new(1.0_f32, tokens.success))
                        .corner_radius(CornerRadius::same(crate::ui::theme::RADIUS_MD))
                        .inner_margin(Margin::symmetric(12, 10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "{}  •  {}  •  {}:{}",
                                        payload.device_name, dtype, ip_label, payload.port
                                    ))
                                    .size(FONT_BODY)
                                    .strong()
                                    .color(tokens.primary_text),
                                );
                                ui.label(
                                    RichText::new(format!("SHA-256: {short}"))
                                        .size(FONT_SECONDARY)
                                        .monospace()
                                        .color(tokens.success),
                                );
                            });
                        });
                }
                Some(Err(err)) => {
                    error_state(ui, tokens, err);
                }
                None => {}
            }

            if let Some(err) = error_message {
                ui.add_space(6.0);
                error_state(ui, tokens, err);
            }

            ui.add_space(SPACE_MD);
            hairline_divider(ui, tokens);
            ui.add_space(SPACE_MD);

            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = SPACE_SM;
                    let valid_payload = parsed.and_then(Result::ok);
                    let btn_label = if is_id {
                        "Verifikasi & Pasangkan"
                    } else {
                        "Verify & Pair"
                    };
                    if ui
                        .add_enabled_ui(valid_payload.is_some(), |ui| {
                            primary_button(ui, tokens, btn_label)
                        })
                        .inner
                        .clicked()
                    {
                        if let Some(payload) = valid_payload {
                            action = Some(PairByCodeAction::VerifyAndConnect(payload));
                        }
                    }
                    if secondary_button(ui, tokens, tr(lang).btn_cancel).clicked() {
                        action = Some(PairByCodeAction::Cancel);
                    }
                });
            });
        });

    let _ = win;

    action
}
