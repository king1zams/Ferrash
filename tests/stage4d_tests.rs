//! Pengujian Stage 4D — Auto Accept, Trusted Devices (mTLS), Multi-Language ID/EN, & Responsive UI.

use file_transfer::config::{AppConfig, AppLanguage, TrustedDevice};
use file_transfer::i18n::{friendly_ui_error, tr};
use file_transfer::models::device::DeviceType;
use file_transfer::models::transfer::SelectedFile;
use file_transfer::network::connection::{
    dispatch_incoming_tls_stream_with_peer_fp, LocalIdentity,
};
use file_transfer::network::sender::{run_send_transfer_with_identity, SendTransferRequest};
use file_transfer::network::tls::{compute_cert_fingerprint, TlsIdentity};
use file_transfer::network::transfer::{IncomingApproval, TransferEvent};
use file_transfer::storage::file_manager::ConflictResolution;
use file_transfer::ui::components::{device_table_columns, is_compact_device_layout};
use file_transfer::ui::history::HistoryColumnWidths;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ferrash-s4d-{tag}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn config_defaults_and_persistence_roundtrip() {
    let dir = TempDirGuard::new("cfg");
    let cfg_path = dir.0.join("config.json");

    let mut cfg = AppConfig::default();
    assert!(!cfg.auto_accept_enabled, "Auto Accept MUST be OFF by default");
    assert_eq!(cfg.language, AppLanguage::Indonesian, "Indonesian MUST be default");
    assert!(cfg.trusted_devices.is_empty());

    let fp = "A".repeat(64);
    assert!(cfg.trust_device(TrustedDevice {
        device_id: "android-phone-1".to_string(),
        device_name: "Pixel-Phone".to_string(),
        device_type: DeviceType::Android,
        cert_fingerprint: fp.clone(),
    }));
    cfg.auto_accept_enabled = true;
    cfg.language = AppLanguage::English;
    cfg.device_name = "Workstation-Test".to_string();

    cfg.save_to_path(&cfg_path).expect("save config");
    let loaded = AppConfig::load_from_path(&cfg_path).expect("load config");

    assert_eq!(loaded.device_id, cfg.device_id);
    assert_eq!(loaded.device_name, "Workstation-Test");
    assert_eq!(loaded.language, AppLanguage::English);
    assert!(loaded.auto_accept_enabled);
    assert_eq!(loaded.trusted_devices.len(), 1);
    assert!(loaded.is_trusted_authenticated("android-phone-1", Some(&fp)));
}

#[test]
fn trusted_device_security_rejects_unauthenticated_and_spoofed_identity() {
    let mut cfg = AppConfig::default();
    let real_fp = "0123456789ABCDEF".repeat(4);
    let attacker_fp = "FEDCBA9876543210".repeat(4);

    // Fingerprint tidak valid ditolak
    assert!(!cfg.trust_device(TrustedDevice {
        device_id: "bad-dev".to_string(),
        device_name: "Bad".to_string(),
        device_type: DeviceType::Android,
        cert_fingerprint: "short".to_string(),
    }));

    assert!(cfg.trust_device(TrustedDevice {
        device_id: "trusted-phone".to_string(),
        device_name: "Pixel-Phone".to_string(),
        device_type: DeviceType::Android,
        cert_fingerprint: real_fp.clone(),
    }));

    // 1. Cocok bila device_id + fingerprint TLS terautentikasi cocok (case-insensitive)
    assert!(cfg.is_trusted_authenticated("trusted-phone", Some(&real_fp.to_lowercase())));

    // 2. Ditolak bila tidak ada sertifikat klien TLS (hanya klaim JSON)
    assert!(!cfg.is_trusted_authenticated("trusted-phone", None));

    // 3. Ditolak bila penyerang memalsukan device_id tetapi sertifikat TLS berbeda
    assert!(!cfg.is_trusted_authenticated("trusted-phone", Some(&attacker_fp)));

    // 4. Ditolak bila device_id berbeda
    assert!(!cfg.is_trusted_authenticated("other-device", Some(&real_fp)));

    // 5. Menghapus perangkat tepercaya langsung mencabut kepercayaan
    assert!(cfg.remove_trusted_device("trusted-phone").is_some());
    assert!(!cfg.is_trusted_authenticated("trusted-phone", Some(&real_fp)));
}

#[test]
fn tls_identity_persists_fingerprint_across_restarts() {
    let dir = TempDirGuard::new("tls-persist");
    #[cfg(windows)]
    {
        let first = TlsIdentity::load_or_generate("win-device-1", &dir.0).expect("gen tls");
        let second = TlsIdentity::load_or_generate("win-device-1", &dir.0).expect("reload tls");

        assert_eq!(first.fingerprint_hex, second.fingerprint_hex);
        assert_eq!(first.short_code, second.short_code);
        assert_eq!(first.fingerprint_hex.len(), 64);
    }
    #[cfg(not(windows))]
    {
        // On non-Windows platforms DPAPI is unavailable; identity persistence must fail closed
        // without creating a plaintext private key on disk.
        let err = TlsIdentity::load_or_generate("unix-device-1", &dir.0);
        assert!(
            err.is_err(),
            "non-Windows load_or_generate must fail closed without plaintext fallback"
        );
    }
}

#[tokio::test]
async fn optional_mtls_authenticates_trusted_sender_and_blocks_spoofed_auto_accept() {
    let dir = TempDirGuard::new("mtls-auto");
    let src_file = dir.0.join("dokumen.txt");
    let recv_dir = dir.0.join("recv");
    std::fs::create_dir_all(&recv_dir).expect("mkdir recv");
    std::fs::write(&src_file, b"Halo Ferrash Stage 4D Auto Accept!").expect("write src");

    let receiver_tls = TlsIdentity::generate("win-receiver").expect("recv tls");
    let receiver_fp = receiver_tls.fingerprint_hex.clone();
    let trusted_sender_tls = TlsIdentity::generate("android-trusted").expect("sender tls");
    let attacker_tls = TlsIdentity::generate("android-attacker").expect("attacker tls");

    let mut receiver_cfg = AppConfig {
        auto_accept_enabled: true,
        ..AppConfig::default()
    };
    receiver_cfg.trust_device(TrustedDevice {
        device_id: "android-trusted".to_string(),
        device_name: "Trusted-Phone".to_string(),
        device_type: DeviceType::Android,
        cert_fingerprint: trusted_sender_tls.fingerprint_hex.clone(),
    });

    // Helper menjalankan 1 koneksi receiver dan melaporkan apakah Auto Accept terpicu
    async fn run_one_incoming(
        receiver_tls: TlsIdentity,
        receiver_cfg: AppConfig,
        recv_dir: PathBuf,
        sender_identity: LocalIdentity,
        sender_client_tls: Option<TlsIdentity>,
        src_file: PathBuf,
    ) -> (bool, TransferEvent) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let recv_fp = receiver_tls.fingerprint_hex.clone();

        let (conn_tx, _conn_rx) = mpsc::unbounded_channel();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let cancel_registry = Arc::new(Mutex::new(HashMap::new()));

        let local_recv = LocalIdentity {
            device_id: "win-receiver".to_string(),
            device_name: "PC-Receiver".to_string(),
            device_type: DeviceType::Windows,
            listen_port: port,
            cert_fingerprint: recv_fp.clone(),
            receive_folder: recv_dir.clone(),
            receive_ready: true,
        };

        tokio::spawn(async move {
            if let Ok((tcp, addr)) = listener.accept().await {
                if let Ok(tls_stream) = receiver_tls.acceptor.accept(tcp).await {
                    let auth_fp = tls_stream
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|c| c.first())
                        .map(|cert| compute_cert_fingerprint(cert.as_ref()));
                    dispatch_incoming_tls_stream_with_peer_fp(
                        tls_stream,
                        addr,
                        auth_fp,
                        &local_recv,
                        cancel_registry,
                        conn_tx,
                        tx,
                        None,
                    )
                    .await;
                }
            }
        });

        let (send_tx, _send_rx) = mpsc::unbounded_channel();
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let req = SendTransferRequest {
            transfer_id: format!("tx-{}", Uuid::new_v4()),
            target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            target_port: port,
            target_name: "PC-Receiver".to_string(),
            expected_fingerprint: Some(recv_fp),
            files: vec![SelectedFile::from_path(src_file)],
            local: sender_identity,
        };
        tokio::spawn(async move {
            run_send_transfer_with_identity(req, sender_client_tls, cancel_rx, send_tx, None).await;
        });

        let mut was_auto_accepted = false;
        while let Some(ev) = rx.recv().await {
            match ev {
                TransferEvent::IncomingOffer(handle) => {
                    let trusted = receiver_cfg.auto_accept_enabled
                        && receiver_cfg.is_trusted_authenticated(
                            &handle.request.sender_id,
                            handle.request.authenticated_fingerprint.as_deref(),
                        );
                    was_auto_accepted = trusted;
                    let _ = handle.decision_tx.send(IncomingApproval {
                        accepted: trusted,
                        conflict_resolution: ConflictResolution::Rename,
                        save_dir: recv_dir.clone(),
                        reason: if trusted {
                            None
                        } else {
                            Some("Manual approval required".to_string())
                        },
                    });
                }
                TransferEvent::Progress(_) => continue,
                terminal => return (was_auto_accepted, terminal),
            }
        }
        panic!("Receiver channel closed without terminal event");
    }

    // Kasus 1: Pengirim tepercaya dengan sertifikat klien TLS cocok -> Auto Accept!
    let trusted_local = LocalIdentity {
        device_id: "android-trusted".to_string(),
        device_name: "Trusted-Phone".to_string(),
        device_type: DeviceType::Android,
        listen_port: 53318,
        cert_fingerprint: trusted_sender_tls.fingerprint_hex.clone(),
        receive_folder: dir.0.clone(),
        receive_ready: true,
    };
    let (auto_ok, term_ok) = run_one_incoming(
        receiver_tls.clone(),
        receiver_cfg.clone(),
        recv_dir.clone(),
        trusted_local.clone(),
        Some(trusted_sender_tls.clone()),
        src_file.clone(),
    )
    .await;
    assert!(auto_ok, "Authenticated trusted device MUST auto-accept");
    assert!(matches!(term_ok, TransferEvent::Completed { .. }));

    // Kasus 2: Penyerang memalsukan device_id + JSON fingerprint tetapi pakai sertifikat TLS berbeda -> DIBLOKIR!
    let (auto_spoof, term_spoof) = run_one_incoming(
        receiver_tls.clone(),
        receiver_cfg.clone(),
        recv_dir.clone(),
        trusted_local.clone(),
        Some(attacker_tls),
        src_file.clone(),
    )
    .await;
    assert!(
        !auto_spoof,
        "Spoofed sender with different TLS cert MUST NOT auto-accept"
    );
    assert!(matches!(term_spoof, TransferEvent::Cancelled { .. }));

    // Kasus 3: Klien tanpa sertifikat klien TLS (unauthenticated) -> DIBLOKIR!
    let (auto_none, term_none) = run_one_incoming(
        receiver_tls.clone(),
        receiver_cfg.clone(),
        recv_dir.clone(),
        trusted_local.clone(),
        None,
        src_file.clone(),
    )
    .await;
    assert!(
        !auto_none,
        "Unauthenticated client without TLS cert MUST NOT auto-accept"
    );
    assert!(matches!(term_none, TransferEvent::Cancelled { .. }));

    // Kasus 4: Auto Accept OFF -> pengirim tepercaya sekalipun TIDAK diterima otomatis!
    let mut off_cfg = receiver_cfg;
    off_cfg.auto_accept_enabled = false;
    let (auto_off, _) = run_one_incoming(
        receiver_tls,
        off_cfg,
        recv_dir,
        trusted_local,
        Some(trusted_sender_tls),
        src_file,
    )
    .await;
    assert!(!auto_off, "When Auto Accept is OFF, MUST NOT auto-accept");
    let _ = receiver_fp;
}

#[test]
fn i18n_id_and_en_are_natural_and_free_of_jargon() {
    let id = tr(AppLanguage::Indonesian);
    let en = tr(AppLanguage::English);

    assert_eq!(id.nav_home, "Beranda");
    assert_eq!(en.nav_home, "Home");
    assert_eq!(id.settings_auto_accept, "Penerimaan Otomatis");
    assert_eq!(en.settings_auto_accept, "Auto Accept");
    assert_eq!(id.settings_trusted_devices, "Perangkat tepercaya");
    assert_eq!(en.settings_trusted_devices, "Trusted devices");

    // Pastikan pesan error ramah pengguna pada kedua bahasa bebas jargon teknis
    for raw in [
        "Permission denied",
        "Connection refused",
        "Socket timeout",
        "TLS handshake failed",
        "SHA-256 mismatch",
        "mDNS error",
    ] {
        for lang in [AppLanguage::Indonesian, AppLanguage::English] {
            let msg = friendly_ui_error(lang, raw);
            assert!(!msg.is_empty());
            let lower = msg.to_ascii_lowercase();
            for forbidden in ["tls", "tcp", "udp", "socket", "handshake", "sha-256", "mdns"] {
                assert!(
                    !lower.contains(forbidden),
                    "Error message '{msg}' leaked jargon '{forbidden}'"
                );
            }
        }
    }
}

#[test]
fn responsive_layout_columns_never_overflow_available_width() {
    // Lebar sempit harus masuk mode kartu kompak (< 600px)
    assert!(is_compact_device_layout(480.0));
    assert!(is_compact_device_layout(599.0));
    assert!(!is_compact_device_layout(600.0));

    // Pada mode tabel (>= 600px), kolom kiri + reservasi kanan tidak boleh melebihi avail_width
    for avail in [600.0_f32, 680.0, 740.0, 920.0, 1280.0] {
        let (name_w, type_w, ip_w, show_type) = device_table_columns(avail);
        let used_left = 16.0 + name_w + ip_w + if show_type { type_w + 48.0 } else { 36.0 };
        assert!(
            used_left + 190.0 <= avail + 1.0,
            "Device table columns overflow at width {avail}: left={used_left}"
        );
    }

    assert!(HistoryColumnWidths::is_compact(500.0));
    assert!(!HistoryColumnWidths::is_compact(620.0));
    for avail in [600.0_f32, 680.0, 760.0, 960.0, 1280.0] {
        let col = HistoryColumnWidths::compute(avail);
        let used = col.file_name + col.device + col.direction + col.size + col.date;
        assert!(
            used + 100.0 <= avail,
            "History columns overflow at width {avail}: used={used}"
        );
    }
}
