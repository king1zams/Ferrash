use file_transfer::config::{AppConfig, TrustCheckResult, TrustedDevice, PROTOCOL_VERSION};
use file_transfer::models::device::DeviceType;
use file_transfer::models::transfer::SelectedFile;
use file_transfer::network::connection::{
    connect_and_handshake_with_identity, spawn_tls_listener, CancelRegistry, ConnectionEvent,
    LocalIdentity,
};
use file_transfer::network::pairing::{encode_qr, PairingPayload};
use file_transfer::network::protocol::{write_frame, ProtocolMessage};
use file_transfer::network::sender::{run_send_transfer_with_identity, SendTransferRequest};
use file_transfer::network::tls::{
    build_tls_connector, ferrash_server_name, format_full_fingerprint, format_short_fingerprint,
    IdentityStorageError, TlsIdentity, IDENTITY_KEY_FILE,
};
use file_transfer::network::transfer::{IncomingApproval, TransferEvent};
use file_transfer::storage::file_manager::ConflictResolution;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, TcpListener as StdTcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ferrash-v11-{label}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn free_local_port() -> u16 {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn make_local_identity(
    id: &str,
    name: &str,
    dtype: DeviceType,
    port: u16,
    fp: String,
    dir: PathBuf,
) -> LocalIdentity {
    LocalIdentity {
        device_id: id.to_string(),
        device_name: name.to_string(),
        device_type: dtype,
        listen_port: port,
        cert_fingerprint: fp,
        receive_folder: dir,
        receive_ready: true,
    }
}

async fn wait_listener_started(conn_rx: &mut mpsc::UnboundedReceiver<ConnectionEvent>) -> u16 {
    match tokio::time::timeout(std::time::Duration::from_secs(5), conn_rx.recv())
        .await
        .expect("timed out waiting for TLS listener to start")
        .expect("connection event channel closed unexpectedly")
    {
        ConnectionEvent::ListenerStarted { port } => port,
        other => panic!("expected ConnectionEvent::ListenerStarted, got {other:?}"),
    }
}

#[test]
fn identity_persists_across_restarts_and_never_silently_overwrites_corrupted_storage() {
    let dir = make_temp_dir("identity-persist");

    #[cfg(windows)]
    {
        use file_transfer::network::tls::{IDENTITY_CERT_FILE, IDENTITY_KEY_DPAPI_FILE};

        // 1. First launch generates and persists identity once
        let first = TlsIdentity::load_or_generate("win-persist-1", &dir)
            .expect("first launch must generate persistent TLS identity");
        assert_eq!(first.fingerprint_hex.len(), 64);

        // 2. Restart reloads the exact same certificate & fingerprint
        let second = TlsIdentity::load_or_generate("win-persist-1", &dir)
            .expect("restart must reload existing TLS identity");
        assert_eq!(first.fingerprint_hex, second.fingerprint_hex);
        assert_eq!(first.cert_der, second.cert_der);
        assert_eq!(first.key_der, second.key_der);

        // 3. Corrupted identity file must return Err(Corrupted) and NEVER overwrite existing bytes
        let corrupt_bytes = b"CORRUPTED-CERT-DATA-DO-NOT-OVERWRITE".to_vec();
        std::fs::write(dir.join(IDENTITY_CERT_FILE), &corrupt_bytes).unwrap();
        let err = TlsIdentity::load_or_generate("win-persist-1", &dir)
            .err()
            .expect("corrupted cert must fail instead of silently regenerating");
        assert!(matches!(err, IdentityStorageError::Corrupted(_)));
        assert_eq!(
            std::fs::read(dir.join(IDENTITY_CERT_FILE)).unwrap(),
            corrupt_bytes,
            "corrupted cert file must remain untouched on disk"
        );

        // 4. Partial identity (missing key file) must return Err(PartialIdentity) and not overwrite
        let key_file = if dir.join(IDENTITY_KEY_DPAPI_FILE).exists() {
            dir.join(IDENTITY_KEY_DPAPI_FILE)
        } else {
            dir.join(IDENTITY_KEY_FILE)
        };
        std::fs::remove_file(key_file).unwrap();
        let partial_err = TlsIdentity::load_or_generate("win-persist-1", &dir)
            .err()
            .expect("partial identity must fail");
        assert!(matches!(partial_err, IdentityStorageError::PartialIdentity(_)));

        // 5. Explicit recovery creates backup and generates clean identity
        let recovered = TlsIdentity::reset_and_regenerate("win-persist-1", &dir)
            .expect("explicit reset_and_regenerate should succeed");
        assert_eq!(recovered.fingerprint_hex.len(), 64);
        assert!(dir.join("identity_cert.der.bak").exists());
    }

    #[cfg(not(windows))]
    {
        // On non-Windows platforms DPAPI is unavailable; persistent identity creation must
        // fail closed without writing a plaintext key file.
        let err = TlsIdentity::load_or_generate("unix-persist-1", &dir)
            .err()
            .expect("non-Windows load_or_generate must fail closed");
        assert!(matches!(err, IdentityStorageError::Inaccessible(_)));
        assert!(
            !dir.join(IDENTITY_KEY_FILE).exists(),
            "plaintext private key must never be created on non-Windows"
        );
    }

    // 6. AppConfig::load_or_create_at persists device_id and rejects corrupted config without overwriting
    let cfg_path = dir.join("config.json");
    let created = AppConfig::load_or_create_at(&cfg_path).expect("create config");
    let reloaded = AppConfig::load_or_create_at(&cfg_path).expect("reload config");
    assert_eq!(created.device_id, reloaded.device_id);

    std::fs::write(&cfg_path, "{broken json").unwrap();
    assert!(AppConfig::load_or_create_at(&cfg_path).is_err());
    assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), "{broken json");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn first_time_pairing_via_qr_payload_and_live_tls_pinning() {
    let dir = make_temp_dir("qr-pair");
    let port = free_local_port();
    let server_tls = TlsIdentity::generate("win-server-qr").unwrap();
    let client_tls = TlsIdentity::generate("android-client-qr").unwrap();

    // Server encodes its pairing QR URI
    let payload = PairingPayload {
        device_id: "win-server-qr".to_string(),
        device_name: "Office-Laptop".to_string(),
        device_type: DeviceType::Windows,
        cert_fingerprint: server_tls.fingerprint_hex.clone(),
        ip: Some("127.0.0.1".to_string()),
        port,
    };
    let uri = payload.to_uri();
    let parsed = PairingPayload::parse_uri(&uri).expect("parse pairing URI");
    assert_eq!(parsed, payload);

    // Pure-Rust QR code matrix builds cleanly for the full URI
    let qr = encode_qr(&uri).expect("QR matrix must encode pairing URI");
    assert!(qr.size >= 29);
    assert!(qr.get(0, 0), "top-left finder corner must be dark");

    // Start server listener
    let server_local = make_local_identity(
        "win-server-qr",
        "Office-Laptop",
        DeviceType::Windows,
        port,
        server_tls.fingerprint_hex.clone(),
        dir.join("recv"),
    );
    let (_id_tx, id_rx) = watch::channel(server_local);
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (tx_tx, _tx_rx) = mpsc::unbounded_channel();
    let registry: CancelRegistry = Arc::new(Mutex::new(HashMap::new()));
    let shutdown = spawn_tls_listener(
        &tokio::runtime::Handle::current(),
        port,
        server_tls.clone(),
        id_rx,
        registry,
        conn_tx,
        tx_tx,
        None,
    );
    let _bound = wait_listener_started(&mut conn_rx).await;

    // Client performs first-time pinned TLS 1.3 handshake using QR fingerprint
    let client_local = make_local_identity(
        "android-client-qr",
        "Pixel-Phone",
        DeviceType::Android,
        free_local_port(),
        client_tls.fingerprint_hex.clone(),
        dir.join("cli-recv"),
    );
    let verified = connect_and_handshake_with_identity(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        parsed.port,
        &client_local,
        true,
        Some(parsed.cert_fingerprint.clone()),
        Some(&client_tls),
    )
    .await
    .expect("first-time QR-pinned TLS 1.3 pairing handshake must succeed");

    assert_eq!(verified.id, "win-server-qr");
    assert_eq!(
        verified.cert_fingerprint.as_deref(),
        Some(server_tls.fingerprint_hex.as_str())
    );

    let _ = shutdown.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn reconnect_and_new_transfer_after_restart_verifies_pinned_fingerprint() {
    let dir = make_temp_dir("restart-reconnect");
    #[cfg(windows)]
    let srv_dir = dir.join("srv");
    let cli_dir = dir.join("cli");
    let recv_dir = dir.join("recv");
    std::fs::create_dir_all(&recv_dir).unwrap();

    // Session 1: generate identities & persist trusted device in config
    #[cfg(windows)]
    let (srv_tls_s1, cli_tls_s1) = (
        TlsIdentity::load_or_generate("win-receiver-1", &srv_dir).unwrap(),
        TlsIdentity::load_or_generate("win-sender-1", &cli_dir).unwrap(),
    );
    #[cfg(not(windows))]
    let (srv_tls_s1, cli_tls_s1) = (
        TlsIdentity::generate("win-receiver-1").unwrap(),
        TlsIdentity::generate("win-sender-1").unwrap(),
    );

    let cfg_path = cli_dir.join("config.json");
    let mut sender_cfg = AppConfig::load_or_create_at(&cfg_path).unwrap();
    sender_cfg.device_id = "win-sender-1".to_string();
    assert!(sender_cfg.trust_device(TrustedDevice {
        device_id: "win-receiver-1".to_string(),
        device_name: "Receiver-PC".to_string(),
        device_type: DeviceType::Windows,
        cert_fingerprint: srv_tls_s1.fingerprint_hex.clone(),
    }));
    sender_cfg.save_to_path(&cfg_path).unwrap();

    // Simulate full application restart on BOTH sides
    #[cfg(windows)]
    let (srv_tls_s2, cli_tls_s2) = (
        TlsIdentity::load_or_generate("win-receiver-1", &srv_dir).unwrap(),
        TlsIdentity::load_or_generate("win-sender-1", &cli_dir).unwrap(),
    );
    #[cfg(not(windows))]
    let (srv_tls_s2, cli_tls_s2) = (srv_tls_s1.clone(), cli_tls_s1.clone());
    let reloaded_cfg = AppConfig::load_or_create_at(&cfg_path).unwrap();

    let pinned = reloaded_cfg
        .pinned_fingerprint_for("win-receiver-1")
        .expect("trusted pin must persist after restart");
    assert_eq!(pinned, srv_tls_s2.fingerprint_hex);

    let port = free_local_port();
    let srv_local = make_local_identity(
        "win-receiver-1",
        "Receiver-PC",
        DeviceType::Windows,
        port,
        srv_tls_s2.fingerprint_hex.clone(),
        recv_dir.clone(),
    );
    let (_id_tx, id_rx) = watch::channel(srv_local);
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (srv_tx_tx, mut srv_tx_rx) = mpsc::unbounded_channel();
    let registry: CancelRegistry = Arc::new(Mutex::new(HashMap::new()));
    let shutdown = spawn_tls_listener(
        &tokio::runtime::Handle::current(),
        port,
        srv_tls_s2.clone(),
        id_rx,
        registry,
        conn_tx,
        srv_tx_tx,
        None,
    );
    let _bound = wait_listener_started(&mut conn_rx).await;

    // 1. Reconnect handshake after restart using persisted pin
    let cli_local = make_local_identity(
        "win-sender-1",
        "Sender-PC",
        DeviceType::Windows,
        free_local_port(),
        cli_tls_s2.fingerprint_hex.clone(),
        cli_dir.clone(),
    );
    let reconn = connect_and_handshake_with_identity(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        port,
        &cli_local,
        false,
        Some(pinned.clone()),
        Some(&cli_tls_s2),
    )
    .await
    .expect("reconnection after restart with persisted pin must succeed");
    assert_eq!(reconn.id, "win-receiver-1");

    // 2. New transfer TLS connection also verifies pinned fingerprint and completes cleanly
    let sample_path = dir.join("hello-v11.txt");
    std::fs::write(&sample_path, b"Ferrash v1.1 verified transfer").unwrap();

    let recv_dir_clone = recv_dir.clone();
    let accept_task = tokio::spawn(async move {
        while let Some(ev) = srv_tx_rx.recv().await {
            if let TransferEvent::IncomingOffer(handle) = ev {
                assert_eq!(
                    handle.request.authenticated_fingerprint.as_deref(),
                    Some(cli_tls_s2.fingerprint_hex.as_str())
                );
                let _ = handle.decision_tx.send(IncomingApproval {
                    accepted: true,
                    conflict_resolution: ConflictResolution::Rename,
                    save_dir: recv_dir_clone.clone(),
                    reason: None,
                });
                break;
            }
        }
    });

    let (_cancel_tx, cancel_rx) = watch::channel(false);
    let (send_tx, mut send_rx) = mpsc::unbounded_channel();
    run_send_transfer_with_identity(
        SendTransferRequest {
            transfer_id: "tx-v11-pinned".to_string(),
            target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            target_port: port,
            target_name: "Receiver-PC".to_string(),
            expected_fingerprint: Some(pinned),
            files: vec![SelectedFile::from_path(sample_path)],
            local: cli_local,
        },
        Some(cli_tls_s1),
        cancel_rx,
        send_tx,
        None,
    )
    .await;

    let _ = accept_task.await;
    let mut completed = false;
    while let Ok(ev) = send_rx.try_recv() {
        if matches!(ev, TransferEvent::Completed { .. }) {
            completed = true;
        }
    }
    assert!(completed, "pinned transfer after restart must complete");
    assert_eq!(
        std::fs::read(recv_dir.join("hello-v11.txt")).unwrap(),
        b"Ferrash v1.1 verified transfer"
    );

    let _ = shutdown.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fingerprint_mismatch_rejected_on_handshake_and_transfer() {
    let dir = make_temp_dir("mismatch");
    let port = free_local_port();
    let legit_tls = TlsIdentity::generate("target-device").unwrap();
    let impostor_tls = TlsIdentity::generate("target-device").unwrap();
    assert_ne!(legit_tls.fingerprint_hex, impostor_tls.fingerprint_hex);

    // Impostor listens claiming the same device_id with a different certificate
    let impostor_local = make_local_identity(
        "target-device",
        "Impostor-PC",
        DeviceType::Windows,
        port,
        impostor_tls.fingerprint_hex.clone(),
        dir.clone(),
    );
    let (_id_tx, id_rx) = watch::channel(impostor_local);
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (tx_tx, _tx_rx) = mpsc::unbounded_channel();
    let registry: CancelRegistry = Arc::new(Mutex::new(HashMap::new()));
    let shutdown = spawn_tls_listener(
        &tokio::runtime::Handle::current(),
        port,
        impostor_tls.clone(),
        id_rx,
        registry,
        conn_tx,
        tx_tx,
        None,
    );
    let _bound = wait_listener_started(&mut conn_rx).await;

    let client_tls = TlsIdentity::generate("sender-device").unwrap();
    let client_local = make_local_identity(
        "sender-device",
        "Sender-PC",
        DeviceType::Windows,
        free_local_port(),
        client_tls.fingerprint_hex.clone(),
        dir.clone(),
    );

    // 1. Outgoing handshake MUST reject mismatched certificate
    let hs_err = connect_and_handshake_with_identity(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        port,
        &client_local,
        false,
        Some(legit_tls.fingerprint_hex.clone()),
        Some(&client_tls),
    )
    .await
    .expect_err("handshake must fail when peer certificate fingerprint mismatches pin");
    assert!(
        hs_err.to_lowercase().contains("fingerprint") || hs_err.to_lowercase().contains("tls"),
        "unexpected error: {hs_err}"
    );

    // 2. Outgoing new transfer TLS connection MUST also reject mismatched certificate
    let file_path = dir.join("secret.txt");
    std::fs::write(&file_path, b"do not leak to impostor").unwrap();
    let (_cancel_tx, cancel_rx) = watch::channel(false);
    let (send_tx, mut send_rx) = mpsc::unbounded_channel();
    run_send_transfer_with_identity(
        SendTransferRequest {
            transfer_id: "tx-mismatch".to_string(),
            target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            target_port: port,
            target_name: "Target-PC".to_string(),
            expected_fingerprint: Some(legit_tls.fingerprint_hex.clone()),
            files: vec![SelectedFile::from_path(file_path)],
            local: client_local,
        },
        Some(client_tls),
        cancel_rx,
        send_tx,
        None,
    )
    .await;

    let mut failed_reason = None;
    while let Ok(ev) = send_rx.try_recv() {
        if let TransferEvent::Failed { error, .. } = ev {
            failed_reason = Some(error);
        }
    }
    assert!(
        failed_reason.is_some(),
        "transfer to mismatched certificate must fail before sending TransferOffer"
    );

    // 3. Trust verification helper explicitly reports FingerprintMismatch
    let mut cfg = AppConfig::default();
    assert!(cfg.trust_device(TrustedDevice {
        device_id: "target-device".to_string(),
        device_name: "Legit-PC".to_string(),
        device_type: DeviceType::Windows,
        cert_fingerprint: legit_tls.fingerprint_hex.clone(),
    }));
    assert_eq!(
        cfg.verify_trusted_identity("target-device", Some(&impostor_tls.fingerprint_hex)),
        TrustCheckResult::FingerprintMismatch {
            expected: legit_tls.fingerprint_hex,
            actual: Some(impostor_tls.fingerprint_hex),
        }
    );

    let _ = shutdown.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn trust_revocation_prevents_trusted_transfers_and_clears_pin() {
    let dir = make_temp_dir("revoke");
    let cfg_path = dir.join("config.json");
    let peer_tls = TlsIdentity::generate("android-peer-99").unwrap();

    let mut cfg = AppConfig::load_or_create_at(&cfg_path).unwrap();
    cfg.auto_accept_enabled = true;
    assert!(cfg.trust_device(TrustedDevice {
        device_id: "android-peer-99".to_string(),
        device_name: "Pixel-Phone".to_string(),
        device_type: DeviceType::Android,
        cert_fingerprint: peer_tls.fingerprint_hex.clone(),
    }));
    cfg.save_to_path(&cfg_path).unwrap();

    assert_eq!(
        cfg.verify_trusted_identity("android-peer-99", Some(&peer_tls.fingerprint_hex)),
        TrustCheckResult::Trusted
    );
    assert!(cfg.pinned_fingerprint_for("android-peer-99").is_some());

    // Revoke trust and persist
    let removed = cfg.remove_trusted_device("android-peer-99");
    assert!(removed.is_some());
    cfg.save_to_path(&cfg_path).unwrap();

    // Reload after restart -> revoked device must NOT be trusted or pinned
    let reloaded = AppConfig::load_or_create_at(&cfg_path).unwrap();
    assert_eq!(
        reloaded.verify_trusted_identity("android-peer-99", Some(&peer_tls.fingerprint_hex)),
        TrustCheckResult::Untrusted
    );
    assert!(!reloaded.is_trusted_authenticated("android-peer-99", Some(&peer_tls.fingerprint_hex)));
    assert!(reloaded.pinned_fingerprint_for("android-peer-99").is_none());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn incoming_hello_without_client_cert_never_trusts_spoofed_json_fingerprint() {
    let dir = make_temp_dir("no-spoof-hello");
    let port = free_local_port();
    let srv_tls = TlsIdentity::generate("win-listener").unwrap();
    let srv_local = make_local_identity(
        "win-listener",
        "Host-PC",
        DeviceType::Windows,
        port,
        srv_tls.fingerprint_hex.clone(),
        dir.clone(),
    );

    let (_id_tx, id_rx) = watch::channel(srv_local);
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (tx_tx, _tx_rx) = mpsc::unbounded_channel();
    let registry: CancelRegistry = Arc::new(Mutex::new(HashMap::new()));
    let shutdown = spawn_tls_listener(
        &tokio::runtime::Handle::current(),
        port,
        srv_tls,
        id_rx,
        registry,
        conn_tx,
        tx_tx,
        None,
    );
    let _bound = wait_listener_started(&mut conn_rx).await;

    // Client connects WITHOUT a TLS client cert and sends a fake JSON cert_fingerprint
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (connector, _) = build_tls_connector(None).unwrap();
    let mut tls = connector
        .connect(ferrash_server_name().unwrap(), tcp)
        .await
        .unwrap();
    write_frame(
        &mut tls,
        &ProtocolMessage::Hello {
            device_id: "spoof-peer".to_string(),
            device_name: "Spoofer".to_string(),
            device_type: DeviceType::Android,
            protocol_version: PROTOCOL_VERSION.to_string(),
            listen_port: 53317,
            cert_fingerprint: Some("A".repeat(64)),
            capabilities: vec!["tls_v1".to_string()],
        },
    )
    .await
    .unwrap();

    let mut verified_device = None;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(ConnectionEvent::IncomingPeerVerified { device })) =
            tokio::time::timeout(std::time::Duration::from_millis(200), conn_rx.recv()).await
        {
            verified_device = Some(device);
            break;
        }
    }

    let dev = verified_device.expect("listener should emit IncomingPeerVerified");
    assert_eq!(
        dev.cert_fingerprint, None,
        "unauthenticated JSON cert_fingerprint MUST NOT be treated as verified TLS fingerprint"
    );

    let _ = shutdown.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn windows_android_cross_platform_pairing_and_fingerprint_format_compatibility() {
    let fp = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
    // Android-generated URI format (matching PairingPayload.kt)
    let android_uri = format!(
        "ferrash://pair?v=1&id=android-12ab34cd&name=Pixel%209%20Pro&type=android&fp={fp}&port=53317&ip=192.168.1.42"
    );

    let parsed = PairingPayload::parse_uri(&android_uri)
        .expect("Windows must parse Android-generated pairing URI");
    assert_eq!(parsed.device_id, "android-12ab34cd");
    assert_eq!(parsed.device_name, "Pixel 9 Pro");
    assert_eq!(parsed.device_type, DeviceType::Android);
    assert_eq!(parsed.cert_fingerprint, fp);
    assert_eq!(parsed.port, 53317);
    assert_eq!(parsed.ip.as_deref(), Some("192.168.1.42"));
    assert_eq!(parsed.to_uri(), android_uri);

    // Fingerprint display formats match ProtocolConstants.kt byte-for-byte
    assert_eq!(format_short_fingerprint(fp), "0123-4567");
    assert_eq!(
        format_full_fingerprint(fp),
        "0123 4567 89AB CDEF 0123 4567 89AB CDEF\n0123 4567 89AB CDEF 0123 4567 89AB CDEF"
    );
}
