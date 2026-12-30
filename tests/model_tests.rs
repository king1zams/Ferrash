use file_transfer::config::{AppConfig, FileConflictBehavior, ThemeMode, APP_NAME, DEFAULT_PORT};
use file_transfer::models::device::{sample_local_device, DeviceType};
use file_transfer::models::transfer::{
    format_bytes, format_eta, sample_incoming_request, sample_transfer_history, ActiveTransfer,
    HistoryFilter, TransferDirection, TransferStatus,
};

#[test]
fn default_config_uses_dark_theme_and_valid_port() {
    let config = AppConfig::default();
    assert_eq!(APP_NAME, "Ferrash");
    assert_eq!(config.theme, ThemeMode::Dark);
    assert_eq!(config.port, DEFAULT_PORT);
    assert_eq!(config.conflict_behavior, FileConflictBehavior::Ask);
    assert!(AppConfig::is_valid_port(config.port));
    assert!(!config.device_name.trim().is_empty());
    assert!(!config.device_id.trim().is_empty());
}

#[test]
fn port_validation_rejects_privileged_ports() {
    assert!(!AppConfig::is_valid_port(0));
    assert!(!AppConfig::is_valid_port(80));
    assert!(!AppConfig::is_valid_port(1023));
    assert!(AppConfig::is_valid_port(1024));
    assert!(AppConfig::is_valid_port(53317));
    assert!(AppConfig::is_valid_port(65535));
}

#[test]
fn format_bytes_outputs_readable_units() {
    assert_eq!(format_bytes(512), "512 B");
    assert_eq!(format_bytes(2048), "2.0 KB");
    assert_eq!(format_bytes(5 * 1024 * 1024), "5.0 MB");
    assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.00 GB");
}

#[test]
fn format_eta_handles_seconds_and_minutes() {
    assert_eq!(format_eta(12), "12s");
    assert_eq!(format_eta(75), "1m 15s");
}

#[test]
fn active_transfer_progress_is_clamped() {
    let transfer = ActiveTransfer {
        transfer_id: "tx-1".to_string(),
        direction: TransferDirection::Sent,
        file_name: "demo.zip".to_string(),
        total_files: 1,
        current_file_index: 1,
        peer_name: "Laptop-Kerja".to_string(),
        total_bytes: 1000,
        transferred_bytes: 500,
        speed_mb_s: 12.5,
        eta_seconds: Some(10),
        status: TransferStatus::Transferring,
        detail_message: None,
        can_resume: false,
    };
    assert!((transfer.progress_fraction() - 0.5).abs() < f32::EPSILON);

    let zero_transfer = ActiveTransfer {
        total_bytes: 0,
        ..transfer
    };
    assert_eq!(zero_transfer.progress_fraction(), 0.0);
}

#[test]
fn history_filter_matches_expected_records() {
    let history = sample_transfer_history();
    assert_eq!(
        history
            .iter()
            .filter(|r| HistoryFilter::All.matches(r))
            .count(),
        3
    );
    assert_eq!(
        history
            .iter()
            .filter(|r| HistoryFilter::Sent.matches(r))
            .count(),
        2
    );
    assert_eq!(
        history
            .iter()
            .filter(|r| HistoryFilter::Received.matches(r))
            .count(),
        1
    );
    assert_eq!(
        history
            .iter()
            .filter(|r| HistoryFilter::Failed.matches(r))
            .count(),
        1
    );
}

#[test]
fn device_type_protocol_roundtrip_works() {
    assert_eq!(
        DeviceType::from_protocol_str("windows"),
        DeviceType::Windows
    );
    assert_eq!(
        DeviceType::from_protocol_str("Android"),
        DeviceType::Android
    );
    assert_eq!(DeviceType::from_protocol_str("linux"), DeviceType::Other);

    let local = sample_local_device("PC-Test", DEFAULT_PORT);
    assert_eq!(local.device_type, DeviceType::Windows);
    assert_eq!(local.endpoint(), format!("192.168.1.10:{DEFAULT_PORT}"));

    let incoming = sample_incoming_request();
    assert!(incoming.file_count() > 0);
    assert!(incoming.total_bytes() > 0);
    assert!(incoming.summary_name().contains("IMG_20261228_0930.jpg"));
}
