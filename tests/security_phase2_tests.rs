//! Phase 2 Security Audit Regression Tests (F8–F16).
//!
//! Every test exercises the exact adversarial inputs from the security audit and verifies
//! fail-closed enforcement without breaking valid v1/v2 workflows.

use file_transfer::config::{AppConfig, FileConflictBehavior};
use file_transfer::models::device::DeviceType;
use file_transfer::network::connection::{spawn_dual_protocol_listener, LocalIdentity};
use file_transfer::network::discovery::{
    is_allowed_discovery_ip, DISCOVERY_EVENT_CHANNEL_CAP, MAX_CANDIDATE_IPS_PER_DEVICE,
};
use file_transfer::network::errors::ErrorCode;
use file_transfer::network::pairing::{PairingPayload, MAX_PAIRING_URI_BYTES};
use file_transfer::network::protocol::sanitize_device_name;
use file_transfer::network::protocol_v2::{
    compute_manifest_sha256, read_v2_frame_into, write_v2_json, write_v2_ping_pong, FileEntryV2,
    MsgType, SessionHello, TransferOfferV2, V2FrameBody, ALPN_V2, DEFAULT_CHUNK_BYTES,
    MAX_CHUNK_BYTES, MIN_CHUNK_BYTES, PROTOCOL_V2_MINOR,
};
use file_transfer::network::resume::{
    validate_resume_part_path, CompositeTransferKey, ResumeStore,
};
use file_transfer::network::tls::{
    build_tls_connector_with_alpn, ferrash_server_name, generate_csprng_hex_256, TlsIdentity,
};
use file_transfer::network::transfer::TransferEvent;
use file_transfer::network::v2_engine::{
    CompositeCancelRegistry, ConnectionLimits, ReceivePolicy, MAX_SESSION_PINGS,
};
use file_transfer::storage::file_manager::{
    cleanup_empty_created_dirs, resolve_safe_subdirectory_tracking, validate_file_name,
    validate_manifest_paths_and_collisions, validate_relative_path, ConflictResolution,
};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener as StdTcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ferrash-sec-p2-{label}-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_local_port() -> u16 {
    let listener = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.local_addr().unwrap().port()
}

fn make_local_identity(
    id: &str,
    name: &str,
    port: u16,
    fp: String,
    dir: PathBuf,
) -> LocalIdentity {
    LocalIdentity {
        device_id: id.to_string(),
        device_name: name.to_string(),
        device_type: DeviceType::Windows,
        listen_port: port,
        cert_fingerprint: fp,
        receive_folder: dir,
        receive_ready: true,
    }
}

fn make_policy(receive_dir: PathBuf) -> Arc<ReceivePolicy> {
    let cfg = AppConfig {
        receive_folder: receive_dir,
        receive_ready: true,
        auto_accept_enabled: false,
        conflict_behavior: FileConflictBehavior::Rename,
        ..AppConfig::default()
    };
    Arc::new(ReceivePolicy::from_config(&cfg))
}

#[test]
fn f8_discovery_ip_filter_rejects_public_loopback_and_enforces_caps() {
    assert_eq!(MAX_CANDIDATE_IPS_PER_DEVICE, 4);
    assert_eq!(DISCOVERY_EVENT_CHANNEL_CAP, 128);

    // Rejected non-LAN / loopback / SSRF-prone addresses
    assert!(!is_allowed_discovery_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), &[]));
    assert!(!is_allowed_discovery_ip(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), &[]));
    assert!(!is_allowed_discovery_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), &[]));
    assert!(!is_allowed_discovery_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), &[]));
    assert!(!is_allowed_discovery_ip(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)), &[]));
    assert!(!is_allowed_discovery_ip(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)), &[]));
    assert!(!is_allowed_discovery_ip(IpAddr::V6(Ipv6Addr::LOCALHOST), &[]));
    assert!(!is_allowed_discovery_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED), &[]));
    assert!(!is_allowed_discovery_ip(IpAddr::V6("fe80::1".parse().unwrap()), &[]));
    assert!(!is_allowed_discovery_ip(
        IpAddr::V6("2001:4860:4860::8888".parse().unwrap()),
        &[]
    ));

    // Allowed LAN / CGNAT / ULA addresses
    assert!(is_allowed_discovery_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), &[]));
    assert!(is_allowed_discovery_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), &[]));
    assert!(is_allowed_discovery_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 5, 1)), &[]));
    assert!(is_allowed_discovery_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 1, 2)), &[]));
    assert!(is_allowed_discovery_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 10, 20)), &[]));
    assert!(is_allowed_discovery_ip(IpAddr::V6("fd12:3456:789a::1".parse().unwrap()), &[]));
}

#[tokio::test]
async fn f9_and_f15_v2_rejects_ping_flood_and_non_monotonic_msg_id() {
    let dir = make_temp_dir("f9-f15");
    let srv_tls = TlsIdentity::generate("srv-f9").unwrap();
    let port = free_local_port();
    let (_id_tx, id_rx) = watch::channel(make_local_identity(
        "srv-f9",
        "ServerF9",
        port,
        srv_tls.fingerprint_hex.clone(),
        dir.clone(),
    ));
    let (_pol_tx, pol_rx) = watch::channel(make_policy(dir.clone()));
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (tx_ev_tx, _tx_ev_rx) = mpsc::unbounded_channel();

    let srv = spawn_dual_protocol_listener(
        &tokio::runtime::Handle::current(),
        port,
        srv_tls.clone(),
        id_rx,
        pol_rx,
        ConnectionLimits::new(4),
        Arc::new(Mutex::new(HashMap::new())),
        CompositeCancelRegistry::new(),
        ResumeStore::new(dir.join(".resume")),
        conn_tx,
        tx_ev_tx,
        None,
    );

    let bound = loop {
        match timeout(Duration::from_secs(3), conn_rx.recv()).await.unwrap().unwrap() {
            file_transfer::network::connection::ConnectionEvent::ListenerStarted { port } => break port,
            _ => continue,
        }
    };

    // 1. F9: Excessive PING flood on idle session is bounded and rejected (no infinite pinning).
    {
        let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, bound)).await.unwrap();
        let (connector, _) =
            build_tls_connector_with_alpn(Some(srv_tls.fingerprint_hex.clone()), None, &[ALPN_V2])
                .unwrap();
        let mut tls = connector
            .connect(ferrash_server_name().unwrap(), tcp)
            .await
            .unwrap();
        let hello = SessionHello {
            protocol_minor: PROTOCOL_V2_MINOR,
            device_id: "cli-f9-ping".to_string(),
            device_name: "PingFlooder".to_string(),
            device_type: DeviceType::Windows,
            listen_port: 54001,
            client_nonce: generate_csprng_hex_256(),
            min_chunk_bytes: MIN_CHUNK_BYTES as u32,
            preferred_chunk_bytes: DEFAULT_CHUNK_BYTES as u32,
            max_chunk_bytes: MAX_CHUNK_BYTES as u32,
            capabilities: vec![],
        };
        write_v2_json(&mut tls, MsgType::SessionHello, 0, 0, 1, &hello)
            .await
            .unwrap();
        let mut buf = vec![0u8; MAX_CHUNK_BYTES];
        let ack = read_v2_frame_into(&mut tls, &mut buf, DEFAULT_CHUNK_BYTES)
            .await
            .unwrap();
        assert!(matches!(ack.body, V2FrameBody::SessionAck(a) if a.accepted && a.in_reply_to == 1));

        let mut saw_error = false;
        for i in 0..=(MAX_SESSION_PINGS + 2) {
            let msg_id = (i as u32) + 2;
            if write_v2_ping_pong(&mut tls, false, msg_id, b"ping").await.is_err() {
                saw_error = true;
                break;
            }
            match read_v2_frame_into(&mut tls, &mut buf, DEFAULT_CHUNK_BYTES).await {
                Ok(frame) => match frame.body {
                    V2FrameBody::Pong(_) => continue,
                    V2FrameBody::Error(e) => {
                        assert_eq!(e.error_code, ErrorCode::MalformedFrame.as_u16());
                        saw_error = true;
                        break;
                    }
                    _ => break,
                },
                Err(_) => {
                    saw_error = true;
                    break;
                }
            }
        }
        assert!(saw_error, "PING flood must be terminated after MAX_SESSION_PINGS");
    }

    // 2. F15: Non-monotonic peer msg_id (reusing msg_id = 1 after SESSION_HELLO) is rejected.
    {
        let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, bound)).await.unwrap();
        let (connector, _) =
            build_tls_connector_with_alpn(Some(srv_tls.fingerprint_hex.clone()), None, &[ALPN_V2])
                .unwrap();
        let mut tls = connector
            .connect(ferrash_server_name().unwrap(), tcp)
            .await
            .unwrap();
        let hello = SessionHello {
            protocol_minor: PROTOCOL_V2_MINOR,
            device_id: "cli-f15-mono".to_string(),
            device_name: "MonoTester".to_string(),
            device_type: DeviceType::Windows,
            listen_port: 54002,
            client_nonce: generate_csprng_hex_256(),
            min_chunk_bytes: MIN_CHUNK_BYTES as u32,
            preferred_chunk_bytes: DEFAULT_CHUNK_BYTES as u32,
            max_chunk_bytes: MAX_CHUNK_BYTES as u32,
            capabilities: vec![],
        };
        write_v2_json(&mut tls, MsgType::SessionHello, 0, 0, 1, &hello)
            .await
            .unwrap();
        let mut buf = vec![0u8; MAX_CHUNK_BYTES];
        let _ = read_v2_frame_into(&mut tls, &mut buf, DEFAULT_CHUNK_BYTES)
            .await
            .unwrap();

        // Send PING with non-monotonic msg_id = 1 (same as SESSION_HELLO)
        write_v2_ping_pong(&mut tls, false, 1, b"bad").await.unwrap();
        let reply = read_v2_frame_into(&mut tls, &mut buf, DEFAULT_CHUNK_BYTES)
            .await
            .unwrap();
        match reply.body {
            V2FrameBody::Error(e) => {
                assert_eq!(e.error_code, ErrorCode::MalformedFrame.as_u16());
            }
            other => panic!("expected MalformedFrame Error for non-monotonic msg_id, got {other:?}"),
        }
    }

    let _ = srv.shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn f10_tampered_resume_record_rejected_without_deleting_victim_file() {
    let save_dir = make_temp_dir("f10-save");
    let outside_dir = make_temp_dir("f10-outside");
    let victim_file = outside_dir.join("important_user_doc.txt");
    std::fs::write(&victim_file, b"DO NOT DELETE").unwrap();

    let store = ResumeStore::new(save_dir.join(".resume"));
    let entry = FileEntryV2 {
        index: 0,
        name: "photo.jpg".to_string(),
        size_bytes: 1024,
        relative_path: None,
    };
    let key = CompositeTransferKey::new("A".repeat(64), "tx-f10-tamper");
    let legit_part = save_dir.join(".ferrash-legit.part");
    std::fs::write(&legit_part, vec![1u8; 256]).unwrap();

    let rec = store
        .create_session(
            &key,
            compute_manifest_sha256(std::slice::from_ref(&entry)),
            save_dir.clone(),
            ConflictResolution::Rename,
            std::slice::from_ref(&entry),
            std::slice::from_ref(&legit_part),
        )
        .unwrap();
    assert!(store.load_session(&key).is_some());

    // Tamper the persisted JSON on disk so temp_part_path points to outside victim_file!
    let record_file = store.meta_dir().join(format!("{}.json", key.storage_id()));
    let mut tampered: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&record_file).unwrap()).unwrap();
    tampered["files"][0]["temp_part_path"] =
        serde_json::Value::String(victim_file.to_string_lossy().to_string());
    std::fs::write(&record_file, serde_json::to_vec(&tampered).unwrap()).unwrap();

    // Must fail validation on load and on resume
    assert!(!validate_resume_part_path(&save_dir, &victim_file));
    assert!(
        store.load_session(&key).is_none(),
        "tampered resume record pointing outside save_dir must be rejected"
    );
    let err = store
        .validate_and_hash_partial_in_root(
            &key,
            &rec.resume_token,
            &rec.manifest_sha256,
            0,
            1024,
            false,
            &save_dir,
        )
        .err()
        .expect("tampered resume must fail");
    assert_eq!(err.code, ErrorCode::ResumeTokenInvalid);

    // Discarding or invalidating peer MUST NOT delete the outside victim file!
    store.discard_session(&key, true);
    assert!(
        victim_file.exists(),
        "safe_delete_temp_part must NEVER delete files outside save_dir"
    );
    assert_eq!(std::fs::read(&victim_file).unwrap(), b"DO NOT DELETE");

    let _ = std::fs::remove_dir_all(&save_dir);
    let _ = std::fs::remove_dir_all(&outside_dir);
}

#[tokio::test]
async fn f12_manifest_reserved_names_nbsp_collisions_path_length_subdir_cleanup_and_ui_relpath() {
    // 1. Newly closed reserved names & NBSP variants rejected
    for bad in [
        "CONIN$",
        "CONOUT$",
        "conin$.txt",
        "COM0.txt",
        "LPT0",
        "report\u{00A0}.txt",
        "\u{00A0}leading.txt",
        "name\u{2003}emspace.txt",
    ] {
        assert!(
            validate_file_name(bad).is_err(),
            "expected '{bad}' to be rejected"
        );
    }

    // 2. Existing security battery remains strictly enforced
    for bad in [
        "../escape.txt",
        "file.txt:ads",
        "CON",
        "NUL.txt",
        "COM1.log",
        "LPT9",
        "AUX",
        "PRN.doc",
        "trailing.",
        "trailing ",
        "spoof\u{202E}gpj.exe",
        "zwsp\u{200B}.txt",
    ] {
        assert!(
            validate_file_name(bad).is_err(),
            "regression: '{bad}' must still be rejected"
        );
    }
    assert!(validate_file_name(&"a".repeat(201)).is_err());
    let deep = (0..21).map(|i| format!("d{i}")).collect::<Vec<_>>().join("/");
    assert!(validate_relative_path(&deep).is_err());

    // 3. Overly long relative path (~4,020 chars) rejected before streaming
    let seg = "a".repeat(190);
    let long_rel = (0..20).map(|_| seg.as_str()).collect::<Vec<_>>().join("/");
    assert!(long_rel.len() > 3800);
    assert!(validate_relative_path(&long_rel).is_err());

    let root = make_temp_dir("f12-manifest");
    // 4. Case-only duplicate (File.txt / file.txt) rejected
    assert!(validate_manifest_paths_and_collisions(
        &root,
        &[
            ("File.txt".to_string(), None),
            ("file.txt".to_string(), None),
        ]
    )
    .is_err());

    // 5. NFC / NFD Unicode collision rejected
    assert!(validate_manifest_paths_and_collisions(
        &root,
        &[
            ("caf\u{00E9}.txt".to_string(), None),
            ("cafe\u{0301}.txt".to_string(), None),
        ]
    )
    .is_err());

    // 6. File-vs-directory collision rejected
    assert!(validate_manifest_paths_and_collisions(
        &root,
        &[
            ("docs".to_string(), Some("docs".to_string())),
            ("report.txt".to_string(), Some("docs/report.txt".to_string())),
        ]
    )
    .is_err());

    // 7. Subdirectory creation tracking & empty cleanup on failure
    let mut created = Vec::new();
    let (leaf_dir, _) =
        resolve_safe_subdirectory_tracking(&root, "alpha/beta/gamma/file.txt", &mut created)
            .unwrap();
    assert!(leaf_dir.exists());
    assert_eq!(created.len(), 3);
    cleanup_empty_created_dirs(&created);
    assert!(!root.join("alpha").exists(), "empty created dir tree must be cleaned up");

    // 8. Live v2 approval UI receives relative_path in IncomingTransferRequest.files
    let srv_tls = TlsIdentity::generate("srv-f12").unwrap();
    let port = free_local_port();
    let (_id_tx, id_rx) = watch::channel(make_local_identity(
        "srv-f12",
        "SrvF12",
        port,
        srv_tls.fingerprint_hex.clone(),
        root.clone(),
    ));
    let (_pol_tx, pol_rx) = watch::channel(make_policy(root.clone()));
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (tx_ev_tx, mut tx_ev_rx) = mpsc::unbounded_channel();

    let srv = spawn_dual_protocol_listener(
        &tokio::runtime::Handle::current(),
        port,
        srv_tls.clone(),
        id_rx,
        pol_rx,
        ConnectionLimits::new(4),
        Arc::new(Mutex::new(HashMap::new())),
        CompositeCancelRegistry::new(),
        ResumeStore::new(root.join(".resume")),
        conn_tx,
        tx_ev_tx,
        None,
    );
    let bound = loop {
        match timeout(Duration::from_secs(3), conn_rx.recv()).await.unwrap().unwrap() {
            file_transfer::network::connection::ConnectionEvent::ListenerStarted { port } => break port,
            _ => continue,
        }
    };

    let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, bound)).await.unwrap();
    let (connector, _) =
        build_tls_connector_with_alpn(Some(srv_tls.fingerprint_hex.clone()), None, &[ALPN_V2])
            .unwrap();
    let mut tls = connector
        .connect(ferrash_server_name().unwrap(), tcp)
        .await
        .unwrap();
    let hello = SessionHello {
        protocol_minor: PROTOCOL_V2_MINOR,
        device_id: "cli-f12".to_string(),
        device_name: "CliF12".to_string(),
        device_type: DeviceType::Windows,
        listen_port: 54003,
        client_nonce: generate_csprng_hex_256(),
        min_chunk_bytes: MIN_CHUNK_BYTES as u32,
        preferred_chunk_bytes: DEFAULT_CHUNK_BYTES as u32,
        max_chunk_bytes: MAX_CHUNK_BYTES as u32,
        capabilities: vec![],
    };
    write_v2_json(&mut tls, MsgType::SessionHello, 0, 0, 1, &hello)
        .await
        .unwrap();
    let mut buf = vec![0u8; MAX_CHUNK_BYTES];
    let _ = read_v2_frame_into(&mut tls, &mut buf, DEFAULT_CHUNK_BYTES)
        .await
        .unwrap();

    let files = vec![FileEntryV2 {
        index: 0,
        name: "report.pdf".to_string(),
        size_bytes: 128,
        relative_path: Some("Finance/2026/report.pdf".to_string()),
    }];
    let offer = TransferOfferV2 {
        transfer_id: "tx-f12-ui".to_string(),
        total_files: 1,
        total_bytes: 128,
        hash_alg: "sha256".to_string(),
        manifest_sha256: compute_manifest_sha256(&files),
        manifest_pages: 0,
        files,
    };
    write_v2_json(&mut tls, MsgType::TransferOffer, 0, 1, 2, &offer)
        .await
        .unwrap();

    let offer_handle = loop {
        match timeout(Duration::from_secs(3), tx_ev_rx.recv()).await.unwrap().unwrap() {
            TransferEvent::IncomingOffer(h) => break h,
            _ => continue,
        }
    };
    assert_eq!(offer_handle.request.files[0].0, "Finance/2026/report.pdf");
    drop(offer_handle.decision_tx);

    let _ = srv.shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn f13_and_f14_pairing_hardening_and_device_name_bidi_zero_width_rejection() {
    let valid_fp = "A".repeat(64);

    // F13: Duplicate query parameter rejected
    let dup_uri = format!(
        "ferrash://pair?v=1&id=dev-1&name=Laptop&type=windows&fp={valid_fp}&fp={}&port=53317&ip=192.168.1.10",
        "B".repeat(64)
    );
    assert!(PairingPayload::parse_uri(&dup_uri).is_err());

    // F13: Oversized URI (> MAX_PAIRING_URI_BYTES) rejected
    let oversized = format!(
        "ferrash://pair?v=1&id=dev-1&name={}&type=windows&fp={valid_fp}&port=53317",
        "A".repeat(MAX_PAIRING_URI_BYTES + 10)
    );
    assert!(PairingPayload::parse_uri(&oversized).is_err());

    // F13: Name > 64 chars returns Err cleanly
    let long_name_uri = format!(
        "ferrash://pair?v=1&id=dev-1&name={}&type=windows&fp={valid_fp}&port=53317",
        "X".repeat(65)
    );
    assert!(PairingPayload::parse_uri(&long_name_uri).is_err());

    // F14: Device names with BiDi RLO, ZWSP, BOM, or control chars rejected everywhere
    for bad_name in [
        "safe\u{202E}txt.exe",
        "a\u{200B}b",
        "\u{FEFF}Laptop",
        "line\nbreak",
        "null\0byte",
    ] {
        assert!(
            sanitize_device_name(bad_name).is_err(),
            "device name '{bad_name:?}' must be rejected"
        );
    }

    // F14 via pairing URI percent-encoded RLO / ZWSP
    let rlo_uri = format!(
        "ferrash://pair?v=1&id=dev-1&name=safe%E2%80%AEtxt.exe&type=windows&fp={valid_fp}&port=53317"
    );
    assert!(PairingPayload::parse_uri(&rlo_uri).is_err());
    let zwsp_uri = format!(
        "ferrash://pair?v=1&id=dev-1&name=a%E2%80%8Bb&type=windows&fp={valid_fp}&port=53317"
    );
    assert!(PairingPayload::parse_uri(&zwsp_uri).is_err());
}
