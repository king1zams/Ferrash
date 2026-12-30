// Menyembunyikan jendela konsol hitam pada build release di Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use file_transfer::app::FileTransferApp;
use file_transfer::config::APP_NAME;
use file_transfer::ui::theme::build_app_icon;

fn main() -> eframe::Result<()> {
    // Konfigurasi jendela aplikasi Windows native.
    // Ukuran awal 1200x760 nyaman pada layar 1280x800, 1366x768, dan 1920x1080.
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(APP_NAME)
            .with_icon(build_app_icon())
            .with_inner_size([1120.0, 700.0])
            .with_min_inner_size([560.0, 480.0])
            .with_drag_and_drop(true),
        ..Default::default()
    };

    eframe::run_native(
        APP_NAME,
        native_options,
        Box::new(|cc| Ok(Box::new(FileTransferApp::new(cc)))),
    )
}
