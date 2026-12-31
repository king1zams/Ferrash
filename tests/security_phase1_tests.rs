//! Phase 1 Security Remediation Regression Tests (F1–F6).
//! Each test exercises the exact adversarial attack vector identified in the security audit.

use file_transfer::models::device::DeviceType;
use file_transfer::models::transfer::IncomingTransferRequest;
use file_transfer::network::connection::{spawn_dual_protocol_listener, LocalIdentity};
use file_transfer::network::errors::ErrorCode;
use file_transfer::network::protocol::{
    read_frame, validate_message, ProtocolMessage, TransferFileMeta,
};
use file_transfer::network::protocol_v2::{
    read_v2_frame_into, write_v2_json, FileEntryV2, ManifestPageV2, MsgType, SessionHello,
    TransferOfferV2, V2FrameBody, ALPN_V2, DEFAULT_CHUNK_BYTES, MAX_CHUNK_BYTES, MIN_CHUNK_BYTES,
    PROTOCOL_V2_MINOR, V2_CAPABILITIES,
};
use file_transfer::network::receiver::{
    handle_incoming_transfer_with_policy_and_limits, IncomingOfferPayload,
};
use file_transfer::network::resume::ResumeStore;
use file_transfer::network::tls::{
    build_tls_connector_with_alpn, ferrash_server_name, format_short_fingerprint,
    parse_cert_validity_unix, TlsIdentity,
};
use file_transfer::network::transfer::{IncomingApproval, TransferEvent};
use file_transfer::network::v2_engine::{
    CompositeCancelRegistry, ConnectionLimits, ReceivePolicy, MAX_PENDING_APPROVALS,
};
use file_transfer::storage::file_manager::{
    open_fresh_part_file, safe_commit_part_file, validate_file_name, ConflictResolution,
};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use uuid::Uuid;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ferrash-sec-p1-{tag}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn free_local_port() -> u16 {
    StdTcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Builds a minimal synthetic DER certificate wrapper around arbitrary `(notBefore, notAfter)` TLVs
/// for exercising `parse_cert_validity_unix` with exact adversarial time encodings.
fn build_der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(body);
    out
}

fn build_synthetic_cert_der(nb_tag: u8, nb_bytes: &[u8], na_tag: u8, na_bytes: &[u8]) -> Vec<u8> {
    let serial = build_der_tlv(0x02, &[0x01]);
    let alg = build_der_tlv(0x30, &[]);
    let issuer = build_der_tlv(0x30, &[]);
    let mut val_body = Vec::new();
    val_body.extend_from_slice(&build_der_tlv(nb_tag, nb_bytes));
    val_body.extend_from_slice(&build_der_tlv(na_tag, na_bytes));
    let validity = build_der_tlv(0x30, &val_body);

    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&serial);
    tbs_body.extend_from_slice(&alg);
    tbs_body.extend_from_slice(&issuer);
    tbs_body.extend_from_slice(&validity);
    let tbs = build_der_tlv(0x30, &tbs_body);
    build_der_tlv(0x30, &tbs)
}

#[tokio::test]
async fn f1_v1_offer_total_size_overflow_2x_2pow63_rejected_before_approval() {
    let huge = 1u64 << 63; // 2 * 2^63 wraps to 0 in unchecked u64 sum!
    let offer_msg = ProtocolMessage::TransferOffer {
        transfer_id: "tx-f1-overflow".to_string(),
        sender_id: "attacker-01".to_string(),
        sender_name: "Attacker".to_string(),
        sender_type: DeviceType::Android,
        protocol_version: "1.0".to_string(),
        sender_fingerprint: None,
        files: vec![
            TransferFileMeta {
                name: "a.bin".to_string(),
                size_bytes: huge,
                relative_path: None,
            },
            TransferFileMeta {
                name: "b.bin".to_string(),
                size_bytes: huge,
                relative_path: None,
            },
        ],
    };

    // 1. Protocol message validator must reject before receiver even runs.
    assert!(
        validate_message(&offer_msg).is_err(),
        "2 x 2^63 offer must be rejected by validate_message"
    );

    // 2. Receiver itself must ALSO reject fail-closed before prompting GUI approval.
    let dir = temp_dir("f1");
    let (mut client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let (event_tx, mut event_rx) = mpsc::unbounded_channel();
    let (_cancel_tx, cancel_rx) = watch::channel(false);

    let payload = IncomingOfferPayload {
        transfer_id: "tx-f1-overflow".to_string(),
        sender_id: "attacker-01".to_string(),
        sender_name: "Attacker".to_string(),
        sender_type: DeviceType::Android,
        sender_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40000),
        sender_fingerprint: None,
        authenticated_fingerprint: None,
        files: vec![
            TransferFileMeta {
                name: "a.bin".to_string(),
                size_bytes: huge,
                relative_path: None,
            },
            TransferFileMeta {
                name: "b.bin".to_string(),
                size_bytes: huge,
                relative_path: None,
            },
        ],
    };

    let task = tokio::spawn(handle_incoming_transfer_with_policy_and_limits(
        server_stream,
        payload,
        dir.clone(),
        true,
        None,
        Some(ConnectionLimits::new(3)),
        cancel_rx,
        event_tx,
        None,
    ));

    let decision = timeout(Duration::from_secs(3), read_frame(&mut client_stream))
        .await
        .expect("decision timeout")
        .expect("read decision");
    match decision {
        ProtocolMessage::TransferDecision { accepted, .. } => {
            assert!(!accepted, "Overflow offer must be rejected");
        }
        other => panic!("Expected rejected TransferDecision, got {other:?}"),
    }
    task.await.unwrap();

    // Ensure NO IncomingOffer reached the GUI approval dialog.
    while let Ok(ev) = event_rx.try_recv() {
        assert!(
            !matches!(ev, TransferEvent::IncomingOffer(_)),
            "Overflow offer must NEVER reach GUI approval"
        );
    }

    // 3. Approval dialog helper must saturate instead of wrapping to 0.
    let req = IncomingTransferRequest {
        id: "tx-ui".to_string(),
        sender_id: "s".to_string(),
        sender_name: "S".to_string(),
        sender_type: DeviceType::Windows,
        sender_ip: "127.0.0.1".to_string(),
        sender_fingerprint: "UNVERIFIED".to_string(),
        authenticated_fingerprint: None,
        files: vec![("a.bin".to_string(), huge), ("b.bin".to_string(), huge)],
        conflicting_files: Vec::new(),
        selected_conflict_resolution: ConflictResolution::Rename,
        trust_sender: false,
    };
    assert_eq!(req.total_bytes(), u64::MAX);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn f2_der_time_parser_rejects_multibyte_utctime_generalizedtime_and_invalid_calendar_dates() {
    // Exact audit crash inputs:
    // 1. UTCTime "1ééééé1Z" (13 UTF-8 bytes — panicked at byte slice char boundary in old code)
    let utc_multibyte = "1ééééé1Z".as_bytes();
    assert_eq!(utc_multibyte.len(), 13);
    let cert_utc = build_synthetic_cert_der(0x17, utc_multibyte, 0x17, b"300101000000Z");
    assert!(parse_cert_validity_unix(&cert_utc).is_err());

    // 2. GeneralizedTime 15-byte multibyte UTF-8 (panicked at s[0..4] in old code)
    let gen_multibyte = "20éé01010000Z".as_bytes(); // 2+2+2+8+1 = 15 bytes
    assert_eq!(gen_multibyte.len(), 15);
    let cert_gen = build_synthetic_cert_der(0x18, gen_multibyte, 0x18, b"20300101000000Z");
    assert!(parse_cert_validity_unix(&cert_gen).is_err());

    // 3. Impossible calendar dates, signed years, and leap second 60 must be rejected.
    let bad_times: &[(u8, &[u8])] = &[
        (0x17, b"260231000000Z"), // Feb 31
        (0x17, b"260431000000Z"), // Apr 31
        (0x17, b"250229000000Z"), // Feb 29 on non-leap year 2025
        (0x17, b"+60101000000Z"), // signed year "+6"
        (0x17, b"260101000060Z"), // second 60
        (0x18, b"20260231000000Z"),
        (0x18, b"20260431000000Z"),
        (0x18, b"+0260101000000Z"),
        (0x18, b"20260101000060Z"),
    ];
    for &(tag, bytes) in bad_times {
        let cert = build_synthetic_cert_der(tag, bytes, 0x18, b"20350101000000Z");
        assert!(
            parse_cert_validity_unix(&cert).is_err(),
            "Expected parser to reject invalid time {:?}",
            String::from_utf8_lossy(bytes)
        );
    }

    // 4. Valid leap day (2024-02-29) and genuine generated Ferrash cert must succeed.
    let leap_cert = build_synthetic_cert_der(0x17, b"240229000000Z", 0x18, b"20300101000000Z");
    assert!(parse_cert_validity_unix(&leap_cert).is_ok());

    let real_id = TlsIdentity::generate("f2-valid-cert").unwrap();
    assert!(parse_cert_validity_unix(real_id.cert_der.as_ref()).is_ok());

    // 5. Deterministic fuzz-ish sweep (2,000 mutated byte payloads) must NEVER panic.
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for i in 0..2_000u32 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let len = if i % 2 == 0 { 13 } else { 15 };
        let tag = if len == 13 { 0x17 } else { 0x18 };
        let mut raw = vec![0u8; len];
        for b in &mut raw {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (state >> 56) as u8;
        }
        raw[len - 1] = b'Z';
        let cert = build_synthetic_cert_der(tag, &raw, 0x18, b"20350101000000Z");
        let _ = parse_cert_validity_unix(&cert);
    }
}

#[test]
fn f3_part_file_safety_rejects_reserved_temp_name_existing_file_and_escape() {
    // 1. Manifest filenames matching `.ferrash-*.part` must be rejected (prevents self-collision).
    assert!(validate_file_name(".ferrash-0123456789abcdef-0.part").is_err());
    assert!(validate_file_name(".FERRASH-anything.PART").is_err());
    assert!(validate_file_name("normal-report.part").is_ok());

    // 2. Fresh part open uses O_EXCL / create_new and refuses to truncate an existing file.
    let root = temp_dir("f3-root");
    let outside = temp_dir("f3-outside");
    let existing = root.join(".ferrash-existing.part");
    std::fs::write(&existing, b"precious-user-data").unwrap();
    assert!(
        open_fresh_part_file(&root, &existing).is_err(),
        "open_fresh_part_file must NOT overwrite/truncate pre-existing file"
    );
    assert_eq!(std::fs::read(&existing).unwrap(), b"precious-user-data");

    // 3. Path escaping save_root must be rejected on both open and commit.
    let outside_part = outside.join(".ferrash-escape.part");
    assert!(open_fresh_part_file(&root, &outside_part).is_err());

    let valid_part = root.join(format!(".ferrash-{}.part", Uuid::new_v4()));
    {
        let mut f = open_fresh_part_file(&root, &valid_part).expect("fresh valid part");
        use std::io::Write;
        f.write_all(b"payload").unwrap();
    }
    let outside_dest = outside.join("escaped.txt");
    assert!(
        safe_commit_part_file(&root, &valid_part, &outside_dest, true).is_err(),
        "safe_commit_part_file must block destination outside save_root"
    );
    assert!(!outside_dest.exists());

    // 4. Commit to safe destination inside save_root succeeds cleanly.
    let safe_dest = root.join("ok.txt");
    safe_commit_part_file(&root, &valid_part, &safe_dest, false).expect("safe commit");
    assert_eq!(std::fs::read(&safe_dest).unwrap(), b"payload");

    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&outside);
}

#[tokio::test]
async fn f4_v1_unauthenticated_offer_displays_unverified_not_claimed_fingerprint() {
    let dir = temp_dir("f4");
    let trusted_fp = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90".to_string();

    // Case A: Unauthenticated peer spoofs trusted_fp in JSON `sender_fingerprint` without TLS client cert.
    let (mut cli_a, srv_a) = tokio::io::duplex(64 * 1024);
    let (tx_a, mut rx_a) = mpsc::unbounded_channel();
    let (_ctx_a, crx_a) = watch::channel(false);
    let offer_a = IncomingOfferPayload {
        transfer_id: "tx-f4-spoof".to_string(),
        sender_id: "trusted-peer-01".to_string(),
        sender_name: "Trusted Laptop".to_string(),
        sender_type: DeviceType::Windows,
        sender_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41000),
        sender_fingerprint: Some(trusted_fp.clone()),
        authenticated_fingerprint: None,
        files: vec![TransferFileMeta {
            name: "doc.txt".to_string(),
            size_bytes: 16,
            relative_path: None,
        }],
    };
    let task_a = tokio::spawn(handle_incoming_transfer_with_policy_and_limits(
        srv_a,
        offer_a,
        dir.clone(),
        true,
        None,
        Some(ConnectionLimits::new(3)),
        crx_a,
        tx_a,
        None,
    ));

    let handle_a = match timeout(Duration::from_secs(3), rx_a.recv())
        .await
        .expect("timeout")
        .expect("event")
    {
        TransferEvent::IncomingOffer(h) => h,
        _ => panic!("Expected IncomingOffer for Case A"),
    };
    assert_eq!(
        handle_a.request.sender_fingerprint, "UNVERIFIED",
        "Unauthenticated v1 peer MUST show UNVERIFIED, never claimed JSON fingerprint"
    );
    assert!(handle_a.request.authenticated_fingerprint.is_none());
    let _ = handle_a.decision_tx.send(IncomingApproval {
        accepted: false,
        conflict_resolution: ConflictResolution::Rename,
        save_dir: dir.clone(),
        reason: Some("rejected in test".to_string()),
    });
    let _ = timeout(Duration::from_secs(2), read_frame(&mut cli_a)).await;
    task_a.await.unwrap();

    // Case B: Authenticated peer with mTLS client cert shows its real short fingerprint code.
    let (mut cli_b, srv_b) = tokio::io::duplex(64 * 1024);
    let (tx_b, mut rx_b) = mpsc::unbounded_channel();
    let (_ctx_b, crx_b) = watch::channel(false);
    let offer_b = IncomingOfferPayload {
        transfer_id: "tx-f4-auth".to_string(),
        sender_id: "trusted-peer-01".to_string(),
        sender_name: "Trusted Laptop".to_string(),
        sender_type: DeviceType::Windows,
        sender_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41001),
        sender_fingerprint: None,
        authenticated_fingerprint: Some(trusted_fp.clone()),
        files: vec![TransferFileMeta {
            name: "doc.txt".to_string(),
            size_bytes: 16,
            relative_path: None,
        }],
    };
    let task_b = tokio::spawn(handle_incoming_transfer_with_policy_and_limits(
        srv_b,
        offer_b,
        dir.clone(),
        true,
        None,
        Some(ConnectionLimits::new(3)),
        crx_b,
        tx_b,
        None,
    ));

    let handle_b = match timeout(Duration::from_secs(3), rx_b.recv())
        .await
        .expect("timeout")
        .expect("event")
    {
        TransferEvent::IncomingOffer(h) => h,
        _ => panic!("Expected IncomingOffer for Case A"),
    };
    assert_eq!(
        handle_b.request.sender_fingerprint,
        format_short_fingerprint(&trusted_fp)
    );
    let _ = handle_b.decision_tx.send(IncomingApproval {
        accepted: false,
        conflict_resolution: ConflictResolution::Rename,
        save_dir: dir.clone(),
        reason: Some("rejected in test".to_string()),
    });
    let _ = timeout(Duration::from_secs(2), read_frame(&mut cli_b)).await;
    task_b.await.unwrap();

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn f5_v2_paginated_manifest_entry_amplification_rejected_on_offending_page() {
    let dir = temp_dir("f5");
    let srv_tls = TlsIdentity::generate("f5-srv").unwrap();
    let cli_tls = TlsIdentity::generate("f5-cli").unwrap();
    let port = free_local_port();

    let local_id = LocalIdentity {
        device_id: "f5-srv".to_string(),
        device_name: "F5Server".to_string(),
        device_type: DeviceType::Windows,
        listen_port: port,
        cert_fingerprint: srv_tls.fingerprint_hex.clone(),
        receive_folder: dir.clone(),
        receive_ready: true,
    };
    let (_id_tx, id_rx) = watch::channel(local_id);
    let policy = Arc::new(ReceivePolicy {
        receive_ready: true,
        auto_accept_enabled: false,
        trusted_devices: Vec::new(),
        receive_folder: dir.clone(),
        auto_accept_conflict_resolution: ConflictResolution::Rename,
        max_concurrent_transfers: 3,
    });
    let (_pol_tx, pol_rx) = watch::channel(policy);
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (tx_tx, _tx_rx) = mpsc::unbounded_channel();
    let listener = spawn_dual_protocol_listener(
        &tokio::runtime::Handle::current(),
        port,
        srv_tls.clone(),
        id_rx,
        pol_rx,
        ConnectionLimits::new(3),
        Arc::new(Mutex::new(HashMap::new())),
        CompositeCancelRegistry::new(),
        ResumeStore::new(dir.join("resume")),
        conn_tx,
        tx_tx,
        None,
    );

    // Wait for listener start
    let _ = timeout(Duration::from_secs(3), conn_rx.recv()).await;

    let (connector, _) = build_tls_connector_with_alpn(
        Some(srv_tls.fingerprint_hex.clone()),
        Some(&cli_tls),
        &[ALPN_V2],
    )
    .unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut tls = connector
        .connect(ferrash_server_name().unwrap(), tcp)
        .await
        .unwrap();

    // Handshake
    let hello = SessionHello {
        protocol_minor: PROTOCOL_V2_MINOR,
        device_id: "f5-cli".to_string(),
        device_name: "F5Client".to_string(),
        device_type: DeviceType::Android,
        listen_port: 53317,
        client_nonce: "0".repeat(64),
        min_chunk_bytes: MIN_CHUNK_BYTES as u32,
        preferred_chunk_bytes: DEFAULT_CHUNK_BYTES as u32,
        max_chunk_bytes: MAX_CHUNK_BYTES as u32,
        capabilities: V2_CAPABILITIES.iter().map(|s| (*s).to_string()).collect(),
    };
    write_v2_json(&mut tls, MsgType::SessionHello, 0, 0, 1, &hello)
        .await
        .unwrap();
    let mut buf = vec![0u8; 64 * 1024];
    let ack = read_v2_frame_into(&mut tls, &mut buf, DEFAULT_CHUNK_BYTES)
        .await
        .unwrap();
    assert!(matches!(ack.body, V2FrameBody::SessionAck(_)));

    // Declare total_files=2 across 2 pages, then send 5 entries in page 0 alone (amplification attack!).
    let offer = TransferOfferV2 {
        transfer_id: "tx-f5-amp".to_string(),
        total_files: 2,
        total_bytes: 50,
        hash_alg: "sha256".to_string(),
        manifest_sha256: "a".repeat(64),
        manifest_pages: 2,
        files: Vec::new(),
    };
    write_v2_json(&mut tls, MsgType::TransferOffer, 0, 1, 2, &offer)
        .await
        .unwrap();

    let page0 = ManifestPageV2 {
        transfer_id: "tx-f5-amp".to_string(),
        page_index: 0,
        total_pages: 2,
        files: (0..5u32)
            .map(|i| FileEntryV2 {
                index: i,
                name: format!("f{i}.txt"),
                size_bytes: 10,
                relative_path: None,
            })
            .collect(),
    };
    write_v2_json(&mut tls, MsgType::ManifestPage, 0, 1, 3, &page0)
        .await
        .unwrap();

    // Receiver MUST reject immediately on page 0 without waiting for page 1!
    let resp = timeout(
        Duration::from_secs(3),
        read_v2_frame_into(&mut tls, &mut buf, DEFAULT_CHUNK_BYTES),
    )
    .await
    .expect("receiver did not reject offending page promptly")
    .expect("read error frame");
    match resp.body {
        V2FrameBody::Error(e) => {
            assert_eq!(e.error_code, ErrorCode::MalformedFrame.as_u16());
        }
        other => panic!("Expected MalformedFrame error on offending page, got {other:?}"),
    }

    let _ = listener.shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn f6_v1_enforces_pending_approval_cap_active_transfer_cap_and_disk_reservation() {
    let dir = temp_dir("f6");
    let limits = ConnectionLimits::new(1); // max 1 active transfer

    // 1. Hold the single active transfer permit; incoming auto-accepted v1 transfer must be rejected cleanly.
    let held_active = limits.try_acquire_active_transfer().expect("first permit");
    let (mut cli1, srv1) = tokio::io::duplex(64 * 1024);
    let (tx1, _rx1) = mpsc::unbounded_channel();
    let (_ctx1, crx1) = watch::channel(false);
    let fp = "b".repeat(64);
    let policy = Arc::new(ReceivePolicy {
        receive_ready: true,
        auto_accept_enabled: true,
        trusted_devices: vec![file_transfer::config::TrustedDevice {
            device_id: "peer-f6".to_string(),
            device_name: "Peer".to_string(),
            device_type: DeviceType::Android,
            cert_fingerprint: fp.clone(),
        }],
        receive_folder: dir.clone(),
        auto_accept_conflict_resolution: ConflictResolution::Rename,
        max_concurrent_transfers: 1,
    });
    let offer1 = IncomingOfferPayload {
        transfer_id: "tx-f6-busy".to_string(),
        sender_id: "peer-f6".to_string(),
        sender_name: "Peer".to_string(),
        sender_type: DeviceType::Android,
        sender_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42000),
        sender_fingerprint: None,
        authenticated_fingerprint: Some(fp),
        files: vec![TransferFileMeta {
            name: "a.txt".to_string(),
            size_bytes: 16,
            relative_path: None,
        }],
    };
    let task1 = tokio::spawn(handle_incoming_transfer_with_policy_and_limits(
        srv1,
        offer1,
        dir.clone(),
        true,
        Some(policy),
        Some(limits.clone()),
        crx1,
        tx1,
        None,
    ));
    let dec1 = timeout(Duration::from_secs(3), read_frame(&mut cli1))
        .await
        .expect("timeout")
        .expect("read decision");
    match dec1 {
        ProtocolMessage::TransferDecision { accepted, .. } => {
            assert!(!accepted, "v1 must respect active_transfers permit limit");
        }
        other => panic!("Expected rejected TransferDecision, got {other:?}"),
    }
    task1.await.unwrap();
    drop(held_active);

    // 2. Pending approval cap: saturate MAX_PENDING_APPROVALS, verify next v1 offer is rejected without deadlock.
    let mut held_approvals = Vec::new();
    for _ in 0..MAX_PENDING_APPROVALS {
        held_approvals.push(limits.try_acquire_pending_approval().expect("approval slot"));
    }
    let (mut cli2, srv2) = tokio::io::duplex(64 * 1024);
    let (tx2, mut rx2) = mpsc::unbounded_channel();
    let (_ctx2, crx2) = watch::channel(false);
    let offer2 = IncomingOfferPayload {
        transfer_id: "tx-f6-pend".to_string(),
        sender_id: "untrusted-f6".to_string(),
        sender_name: "Untrusted".to_string(),
        sender_type: DeviceType::Android,
        sender_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42001),
        sender_fingerprint: None,
        authenticated_fingerprint: None,
        files: vec![TransferFileMeta {
            name: "b.txt".to_string(),
            size_bytes: 16,
            relative_path: None,
        }],
    };
    let task2 = tokio::spawn(handle_incoming_transfer_with_policy_and_limits(
        srv2,
        offer2,
        dir.clone(),
        true,
        None,
        Some(limits.clone()),
        crx2,
        tx2,
        None,
    ));
    let dec2 = timeout(Duration::from_secs(3), read_frame(&mut cli2))
        .await
        .expect("timeout")
        .expect("read decision");
    match dec2 {
        ProtocolMessage::TransferDecision { accepted, .. } => {
            assert!(!accepted, "v1 must reject when pending approvals are full");
        }
        other => panic!("Expected rejected TransferDecision, got {other:?}"),
    }
    task2.await.unwrap();
    while let Ok(ev) = rx2.try_recv() {
        assert!(!matches!(ev, TransferEvent::IncomingOffer(_)));
    }
    drop(held_approvals);

    // 3. Concurrent disk space reservation releases on Drop and prevents double-booking.
    let free = file_transfer::storage::win_security::available_disk_space(&dir).unwrap();
    if free > 128 * 1024 * 1024 && free < u64::MAX / 2 {
        let half_plus = (free / 2) + 1;
        let g1 = limits
            .try_reserve_disk_space(&dir, half_plus)
            .expect("first half+1 reservation should fit");
        assert_eq!(limits.current_reserved_disk_bytes(), half_plus);
        assert!(
            limits.try_reserve_disk_space(&dir, half_plus).is_err(),
            "second concurrent reservation must fail instead of overcommitting free space"
        );
        drop(g1);
        assert_eq!(limits.current_reserved_disk_bytes(), 0);
        let g2 = limits
            .try_reserve_disk_space(&dir, half_plus)
            .expect("reservation should succeed again after guard dropped");
        drop(g2);
    }

    let _ = std::fs::remove_dir_all(&dir);
}
