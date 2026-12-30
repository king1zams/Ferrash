//! Halaman Riwayat (History) — Tabel riwayat responsif (6 kolom pada layar lebar, kartu 2-baris pada layar sempit).

use crate::config::AppLanguage;
use crate::i18n::{
    history_filter_label, tr, transfer_direction_label, transfer_status_label,
};
use crate::models::transfer::{format_bytes, HistoryFilter, TransferDirection, TransferRecord};
use crate::ui::components::{
    danger_button, empty_state, hairline_divider, icon_widget, list_container, page_header,
    status_indicator, table_cell, transfer_status_color, UiIcon,
};
use crate::ui::theme::{
    with_alpha, ThemeTokens, BUTTON_HEIGHT_SM, FONT_BODY, FONT_CAPTION, FONT_SECONDARY, ICON_SM,
    RADIUS_SM, SPACE_MD, SPACE_SM,
};
use egui::{
    Align, Color32, CornerRadius, CursorIcon, Frame, Label, Layout, Margin, RichText, Sense,
    Stroke, Ui, Vec2,
};

/// Aksi yang dipicu pengguna dari halaman Riwayat.
pub enum HistoryAction {
    AskClearHistory,
    CopiedToClipboard(String),
}

/// Merender halaman Riwayat dengan filter, pencarian, dan tabel/kartu responsif.
pub fn render_history(
    ui: &mut Ui,
    tokens: &ThemeTokens,
    lang: AppLanguage,
    records: &[TransferRecord],
    active_filter: &mut HistoryFilter,
    search_query: &mut String,
) -> Option<HistoryAction> {
    let mut action = None;
    let s = tr(lang);

    page_header(ui, tokens, s.history_title, s.history_subtitle, |ui| {
        if !records.is_empty() && danger_button(ui, tokens, s.btn_clear_history).clicked() {
            action = Some(HistoryAction::AskClearHistory);
        }
    });

    // Filter bar + Search (tumpuk vertikal pada jendela sempit agar tidak pernah bertabrakan)
    let narrow_bar = ui.available_width() < 580.0;
    let render_filters = |ui: &mut Ui, active_filter: &mut HistoryFilter| {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            ui.spacing_mut().item_spacing.y = 6.0;

            for filter in [
                HistoryFilter::All,
                HistoryFilter::Sent,
                HistoryFilter::Received,
                HistoryFilter::Failed,
            ] {
                let selected = *active_filter == filter;
                let (fill, stroke, text_color) = if selected {
                    (
                        with_alpha(tokens.accent, 34),
                        Stroke::new(1.0_f32, with_alpha(tokens.accent, 140)),
                        tokens.accent_text,
                    )
                } else {
                    (
                        tokens.surface,
                        Stroke::new(1.0_f32, tokens.border),
                        tokens.secondary_text,
                    )
                };

                let btn = egui::Button::new(
                    RichText::new(history_filter_label(lang, filter))
                        .size(FONT_SECONDARY)
                        .color(text_color),
                )
                .fill(fill)
                .stroke(stroke)
                .corner_radius(CornerRadius::same(RADIUS_SM))
                .min_size(Vec2::new(58.0, BUTTON_HEIGHT_SM));

                if ui
                    .add(btn)
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .clicked()
                {
                    *active_filter = filter;
                }
            }
        });
    };

    if narrow_bar {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = SPACE_SM;
            render_filters(ui, active_filter);
            ui.horizontal(|ui| {
                icon_widget(ui, UiIcon::Search, ICON_SM, tokens.secondary_text);
                let search_w = (ui.available_width() - 8.0).max(120.0);
                ui.add(
                    egui::TextEdit::singleline(search_query)
                        .hint_text(RichText::new(s.history_search_hint).color(tokens.muted_text))
                        .margin(Margin::symmetric(8, 5))
                        .desired_width(search_w),
                );
            });
        });
    } else {
        ui.horizontal(|ui| {
            render_filters(ui, active_filter);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let search_w = (ui.available_width() - 28.0).clamp(150.0, 260.0);
                ui.add(
                    egui::TextEdit::singleline(search_query)
                        .hint_text(RichText::new(s.history_search_hint).color(tokens.muted_text))
                        .margin(Margin::symmetric(8, 5))
                        .desired_width(search_w),
                );
                icon_widget(ui, UiIcon::Search, ICON_SM, tokens.secondary_text);
            });
        });
    }

    ui.add_space(SPACE_MD);

    let query_lower = search_query.trim().to_lowercase();
    let filtered: Vec<&TransferRecord> = records
        .iter()
        .filter(|rec| active_filter.matches(rec))
        .filter(|rec| {
            query_lower.is_empty()
                || rec.file_name.to_lowercase().contains(&query_lower)
                || rec.peer_name.to_lowercase().contains(&query_lower)
        })
        .collect();

    list_container(ui, tokens, |ui| {
        if filtered.is_empty() {
            let (title, sub) = if records.is_empty() {
                (s.history_empty_title, s.history_empty_desc)
            } else {
                (s.history_no_match_title, s.history_no_match_desc)
            };
            empty_state(ui, tokens, UiIcon::History, title, sub);
        } else {
            let avail_w = ui.available_width();
            let compact = HistoryColumnWidths::is_compact(avail_w);
            let col = HistoryColumnWidths::compute(avail_w);
            if !compact {
                render_table_header(ui, tokens, lang, &col);
                hairline_divider(ui, tokens);
            }

            for (idx, record) in filtered.iter().enumerate() {
                if idx > 0 {
                    hairline_divider(ui, tokens);
                }
                if let Some(copied) =
                    render_history_row(ui, tokens, lang, record, &col, compact)
                {
                    action = Some(HistoryAction::CopiedToClipboard(copied));
                }
            }
        }
    });

    action
}

/// Lebar kolom responsif untuk tabel History (dijamin total <= avail_width tanpa tumpang tindih).
pub struct HistoryColumnWidths {
    pub file_name: f32,
    pub device: f32,
    pub direction: f32,
    pub size: f32,
    pub date: f32,
    pub show_direction: bool,
    pub show_date: bool,
}

impl HistoryColumnWidths {
    pub fn is_compact(total_width: f32) -> bool {
        total_width < 600.0
    }

    pub fn compute(total_width: f32) -> Self {
        let usable = (total_width - 28.0).max(200.0);
        let show_date = usable >= 740.0;
        let show_direction = usable >= 620.0;
        let status_reserve = 112.0;
        let direction = if show_direction { 84.0 } else { 0.0 };
        let size = 80.0;
        let date = if show_date { 108.0 } else { 0.0 };
        let device = (usable * 0.19).clamp(96.0, 156.0);
        let col_count = 3 + usize::from(show_direction) + usize::from(show_date);
        let gaps = (col_count as f32) * 10.0;
        let file_name =
            (usable - status_reserve - direction - size - date - device - gaps).max(100.0);

        Self {
            file_name,
            device,
            direction,
            size,
            date,
            show_direction,
            show_date,
        }
    }
}

fn render_table_header(
    ui: &mut Ui,
    tokens: &ThemeTokens,
    lang: AppLanguage,
    col: &HistoryColumnWidths,
) {
    let s = tr(lang);
    Frame::new()
        .fill(tokens.surface_subtle)
        .inner_margin(Margin::symmetric(14, 7))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;

                header_cell(ui, tokens, s.col_file_name, col.file_name);
                header_cell(ui, tokens, s.col_device, col.device);
                if col.show_direction {
                    header_cell(ui, tokens, s.col_direction, col.direction);
                }
                header_cell(ui, tokens, s.col_size, col.size);
                if col.show_date {
                    header_cell(ui, tokens, s.col_date, col.date);
                }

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

fn header_cell(ui: &mut Ui, tokens: &ThemeTokens, text: &str, width: f32) {
    table_cell(ui, width, 16.0, |ui| {
        ui.label(
            RichText::new(text)
                .size(FONT_CAPTION)
                .strong()
                .color(tokens.secondary_text),
        );
    });
}

fn render_history_row(
    ui: &mut Ui,
    tokens: &ThemeTokens,
    lang: AppLanguage,
    record: &TransferRecord,
    col: &HistoryColumnWidths,
    compact: bool,
) -> Option<String> {
    let mut copied = None;
    let s = tr(lang);
    let row_id = ui.id().with("history_row").with(&record.id);
    let was_hovered = ui.ctx().memory(|m| {
        m.data
            .get_temp::<bool>(row_id.with("hovered"))
            .unwrap_or(false)
    });
    let hover_t = ui.ctx().animate_bool_with_time(
        row_id.with("hover_anim"),
        was_hovered,
        crate::ui::theme::ANIM_FAST,
    );
    let row_fill = if hover_t > 0.01 {
        with_alpha(tokens.hover, (hover_t * 140.0) as u8)
    } else {
        Color32::TRANSPARENT
    };

    let dot = transfer_status_color(tokens, record.status);
    let dir_icon = match record.direction {
        TransferDirection::Sent => UiIcon::ArrowUpRight,
        TransferDirection::Received => UiIcon::ArrowDownLeft,
    };

    let row_resp = Frame::new()
        .fill(row_fill)
        .inner_margin(Margin::symmetric(14, 9))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            if compact {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = SPACE_SM;
                        icon_widget(ui, dir_icon, ICON_SM, dot);
                        let name_w = (ui.available_width() - 120.0).max(90.0);
                        table_cell(ui, name_w, 20.0, |ui| {
                            ui.add(
                                Label::new(
                                    RichText::new(&record.file_name)
                                        .size(FONT_BODY)
                                        .color(tokens.primary_text),
                                )
                                .truncate(),
                            )
                            .on_hover_text(&record.file_name);
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            status_indicator(
                                ui,
                                tokens,
                                transfer_status_label(lang, record.status),
                                dot,
                            );
                        });
                    });

                    ui.horizontal(|ui| {
                        let meta_w = (ui.available_width() - 90.0).max(90.0);
                        table_cell(ui, meta_w, 18.0, |ui| {
                            ui.add(
                                Label::new(
                                    RichText::new(format!(
                                        "{}  •  {}  •  {}",
                                        transfer_direction_label(lang, record.direction),
                                        record.peer_name,
                                        record.timestamp
                                    ))
                                    .size(FONT_SECONDARY)
                                    .color(tokens.secondary_text),
                                )
                                .truncate(),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new(format_bytes(record.size_bytes))
                                    .size(FONT_SECONDARY)
                                    .monospace()
                                    .color(tokens.secondary_text),
                            );
                        });
                    });
                });
            } else {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 10.0;

                    table_cell(ui, col.file_name, 20.0, |ui| {
                        ui.spacing_mut().item_spacing.x = SPACE_SM;
                        icon_widget(ui, UiIcon::File, ICON_SM, tokens.secondary_text);
                        ui.add(
                            Label::new(
                                RichText::new(&record.file_name)
                                    .size(FONT_BODY)
                                    .color(tokens.primary_text),
                            )
                            .truncate(),
                        )
                        .on_hover_text(&record.file_name);
                    });

                    table_cell(ui, col.device, 20.0, |ui| {
                        ui.add(
                            Label::new(
                                RichText::new(&record.peer_name)
                                    .size(FONT_SECONDARY)
                                    .color(tokens.secondary_text),
                            )
                            .truncate(),
                        );
                    });

                    if col.show_direction {
                        table_cell(ui, col.direction, 20.0, |ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            icon_widget(ui, dir_icon, 12.0, tokens.secondary_text);
                            ui.label(
                                RichText::new(transfer_direction_label(lang, record.direction))
                                    .size(FONT_SECONDARY)
                                    .color(tokens.secondary_text),
                            );
                        });
                    }

                    table_cell(ui, col.size, 20.0, |ui| {
                        ui.label(
                            RichText::new(format_bytes(record.size_bytes))
                                .size(FONT_SECONDARY)
                                .monospace()
                                .color(tokens.secondary_text),
                        );
                    });

                    if col.show_date {
                        table_cell(ui, col.date, 20.0, |ui| {
                            ui.add(
                                Label::new(
                                    RichText::new(&record.timestamp)
                                        .size(FONT_SECONDARY)
                                        .color(tokens.secondary_text),
                                )
                                .truncate(),
                            );
                        });
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        status_indicator(
                            ui,
                            tokens,
                            transfer_status_label(lang, record.status),
                            dot,
                        );
                    });
                });
            }
        })
        .response;

    let interact = ui.interact(row_resp.rect, row_id, Sense::click());
    ui.ctx().memory_mut(|m| {
        m.data
            .insert_temp(row_id.with("hovered"), interact.hovered())
    });

    interact.context_menu(|ui| {
        if ui.button(s.ctx_copy_file_name).clicked() {
            ui.ctx().copy_text(record.file_name.clone());
            copied = Some(record.file_name.clone());
            ui.close_menu();
        }
        if ui.button(s.ctx_copy_device_name).clicked() {
            ui.ctx().copy_text(record.peer_name.clone());
            copied = Some(record.peer_name.clone());
            ui.close_menu();
        }
    });

    copied
}
