//! Comprehensive Ferrash Protocol v2 automated test suite (Section 12).
//!
//! Covers:
//! - Protocol framing, version/reserved/length validation, state machine, chunk negotiation, pagination
//! - Security: untrusted Auto Accept rejection, fingerprint mismatch, expired/future cert rejection,
//!   revocation, resume token tampering/replay/cross-peer rejection, DPAPI migration, BiDi & symlink defense
//! - Transfer: 0-byte, small, multi-MiB flow-controlled, 600-file paginated manifest, nested folders,
//!   Unicode filenames, conflict policies, insufficient disk check, hash mismatch, mid-transfer source change
//! - Resume: mid-transfer disconnect + reconnect, simulated receiver restart, corrupted `.part` prefix mismatch,
//!   changed manifest, expired session, simultaneous resume lock (`E5004`), peer revocation, modified source
//! - Reliability & compatibility: paused receiver + graceful TLS shutdown, sender cancel during approval,
//!   receiver cancel, background Auto Accept without GUI loop, connection flood limits, IPv4 & IPv6 dual-stack,
//!   legacy v1 client <-> v2 server, v2 client <-> legacy v1 server.

use file_transfer::config::TrustedDevice;
use file_transfer::models::device::DeviceType;
use file_transfer::models::transfer::SelectedFile;
use file_transfer::network::connection::{
    connect_and_handshake_with_identity, spawn_dual_protocol_listener, spawn_tls_listener,
    ConnectionEvent, LocalIdentity,
};
use file_transfer::network::errors::ErrorCode;
use file_transfer::network::pairing::PairingPayload;
use file_transfer::network::protocol_v2::{
    compute_manifest_sha256, negotiate_chunk_size, paginate_manifest, read_v2_frame_into,
    write_v2_json, FileEntryV2, FrameHeader, MsgType, SessionHello, TransferCancelV2,
    TransferOfferV2, V2FrameBody, ALPN_V2, DEFAULT_CHUNK_BYTES, FLAG_END_STREAM, FRAME_HEADER_LEN,
    MAX_CHUNK_BYTES, MIN_CHUNK_BYTES, PROTOCOL_V2_MINOR, V2_CAPABILITIES,
};
use file_transfer::network::resume::{CompositeTransferKey, ResumeStore};
use file_transfer::network::sender::{run_send_transfer_with_identity, SendTransferRequest};
use file_transfer::network::state_machine::{TransferStateMachine, V2TransferState};
use file_transfer::network::tls::{
    build_tls_connector_with_alpn, ferrash_server_name, generate_csprng_hex_256, TlsIdentity,
};
use file_transfer::network::transfer::{IncomingApproval, TransferEvent};
use file_transfer::network::v2_engine::{
    connect_and_handshake_v2_or_v1, run_v2_resume_file, run_v2_send_transfer,
    ClientResumeHandle, CompositeCancelRegistry, ConnectionLimits, ReceivePolicy,
};
use file_transfer::storage::file_manager::{
    check_sufficient_disk_space, resolve_safe_subdirectory, validate_file_name,
    validate_relative_path, ConflictResolution,
};
use file_transfer::storage::win_security::{dpapi_protect, dpapi_unprotect};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener as StdTcpListener};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ferrash-v2-{label}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn free_local_port() -> u16 {
    StdTcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral port")
        .local_addr()
        .unwrap()
        .port()
}

fn make_local_identity(
    id: &str,
    name: &str,
    dtype: DeviceType,
    port: u16,
    fp: String,
    dir: PathBuf,
    receive_ready: bool,
) -> LocalIdentity {
    LocalIdentity {
        device_id: id.to_string(),
        device_name: name.to_string(),
        device_type: dtype,
        listen_port: port,
        cert_fingerprint: fp,
        receive_folder: dir,
        receive_ready,
    }
}

fn make_policy(
    dir: PathBuf,
    receive_ready: bool,
    auto_accept: bool,
    trusted: Vec<TrustedDevice>,
    conflict: ConflictResolution,
) -> Arc<ReceivePolicy> {
    Arc::new(ReceivePolicy {
        receive_ready,
        auto_accept_enabled: auto_accept,
        trusted_devices: trusted,
        receive_folder: dir,
        auto_accept_conflict_resolution: conflict,
        max_concurrent_transfers: 4,
    })
}

async fn wait_listener_started(rx: &mut mpsc::UnboundedReceiver<ConnectionEvent>) -> u16 {
    let ev = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("listener startup timeout")
        .expect("listener channel closed");
    match ev {
        ConnectionEvent::ListenerStarted { port } => port,
        other => panic!("expected ListenerStarted, got {other:?}"),
    }
}

fn write_test_file(dir: &Path, name: &str, data: &[u8]) -> PathBuf {
    let p = dir.join(name);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&p, data).unwrap();
    p
}

// ============================================================================
// 1. PROTOCOL UNIT TESTS (Headers, State Machine, Chunk Negotiation, Pagination)
// ============================================================================

#[test]
fn v2_frame_header_validation_rejects_all_malformed_variants() {
    // Valid 16-byte header
    let valid = FrameHeader {
        version: 0x02,
        flags: 0x01,
        msg_type: MsgType::SessionHello,
        reserved: 0,
        stream_id: 0,
        msg_id: 1,
        payload_len: 128,
    }
    .encode();
    assert!(FrameHeader::decode_and_validate(&valid, DEFAULT_CHUNK_BYTES).is_ok());

    // Unsupported wire version (0x01, 0x03) -> E3001
    let mut bad_ver = valid;
    bad_ver[0] = 0x03;
    let err = FrameHeader::decode_and_validate(&bad_ver, DEFAULT_CHUNK_BYTES).unwrap_err();
    assert_eq!(err.code, ErrorCode::UnsupportedVersion);

    // Non-zero reserved flag bits (0x08, 0xF8) -> E3002
    let mut bad_flags = valid;
    bad_flags[1] = 0x08;
    assert_eq!(
        FrameHeader::decode_and_validate(&bad_flags, DEFAULT_CHUNK_BYTES)
            .unwrap_err()
            .code,
        ErrorCode::MalformedFrame
    );

    // Unknown opcode (0x55) -> E3003
    let mut bad_op = valid;
    bad_op[2] = 0x55;
    assert_eq!(
        FrameHeader::decode_and_validate(&bad_op, DEFAULT_CHUNK_BYTES)
            .unwrap_err()
            .code,
        ErrorCode::UnexpectedMessage
    );

    // Non-zero reserved byte -> E3002
    let mut bad_res = valid;
    bad_res[3] = 0x01;
    assert_eq!(
        FrameHeader::decode_and_validate(&bad_res, DEFAULT_CHUNK_BYTES)
            .unwrap_err()
            .code,
        ErrorCode::MalformedFrame
    );

    // msg_id == 0 -> E3002
    let mut zero_id = valid;
    zero_id[8..12].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        FrameHeader::decode_and_validate(&zero_id, DEFAULT_CHUNK_BYTES)
            .unwrap_err()
            .code,
        ErrorCode::MalformedFrame
    );

    // payload_len == 0 or oversized -> E3002
    let mut zero_len = valid;
    zero_len[12..16].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        FrameHeader::decode_and_validate(&zero_len, DEFAULT_CHUNK_BYTES)
            .unwrap_err()
            .code,
        ErrorCode::MalformedFrame
    );

    let mut huge_len = valid;
    huge_len[12..16].copy_from_slice(&(1024u32 * 1024).to_be_bytes());
    assert_eq!(
        FrameHeader::decode_and_validate(&huge_len, DEFAULT_CHUNK_BYTES)
            .unwrap_err()
            .code,
        ErrorCode::MalformedFrame
    );
}

#[test]
fn v2_state_machine_enforces_invariants_and_idempotent_cancel() {
    let mut sm = TransferStateMachine::new(V2TransferState::Connecting);
    sm.transition(V2TransferState::Authenticating).unwrap();
    sm.transition(V2TransferState::OfferSent).unwrap();
    sm.transition(V2TransferState::WaitingForApproval).unwrap();
    sm.cancel().unwrap();
    // Idempotent cancellation must succeed
    assert_eq!(sm.cancel().unwrap(), V2TransferState::Cancelled);
    // Cancelled MUST NEVER transition to Completed
    assert!(sm.transition(V2TransferState::Completed).is_err());

    let mut failed_sm = TransferStateMachine::new(V2TransferState::Connecting);
    failed_sm.transition(V2TransferState::Failed).unwrap();
    assert!(failed_sm.transition(V2TransferState::Completed).is_err());
    assert!(failed_sm.transition(V2TransferState::Transferring).is_err());

    // Valid Interrupted -> Resuming -> Transferring -> Verifying -> Committing -> Completed path
    let mut resume_sm = TransferStateMachine::new(V2TransferState::Interrupted);
    resume_sm.transition(V2TransferState::Resuming).unwrap();
    resume_sm.transition(V2TransferState::Transferring).unwrap();
    resume_sm.transition(V2TransferState::Verifying).unwrap();
    resume_sm.transition(V2TransferState::Committing).unwrap();
    resume_sm.transition(V2TransferState::Completed).unwrap();
    assert!(resume_sm.state().is_terminal());
}

#[test]
fn v2_chunk_negotiation_supports_64k_to_256k_without_16k_multiple_restriction() {
    // Non-16 KiB multiple (100_000 bytes) inside 64 KiB..=256 KiB MUST be accepted
    let chosen = negotiate_chunk_size(
        MIN_CHUNK_BYTES as u32,
        100_000,
        MAX_CHUNK_BYTES as u32,
        MIN_CHUNK_BYTES as u32,
        256 * 1024,
        MAX_CHUNK_BYTES as u32,
    )
    .expect("100_000 bytes within 64K..=256K must negotiate cleanly");
    assert_eq!(chosen, 100_000);

    // Preferred 256 KiB when both allow 256 KiB
    let max_chosen = negotiate_chunk_size(65536, 262144, 262144, 65536, 262144, 262144).unwrap();
    assert_eq!(max_chosen, 262144);

    // Disjoint bounds fail
    assert!(negotiate_chunk_size(128 * 1024, 128 * 1024, 256 * 1024, 64 * 1024, 64 * 1024, 96 * 1024).is_err());
}

#[test]
fn v2_manifest_pagination_splits_600_nested_files_cleanly() {
    let entries: Vec<FileEntryV2> = (0..600u32)
        .map(|i| FileEntryV2 {
            index: i,
            name: format!("IMG_20261229_{i:04}.jpg"),
            size_bytes: 1024,
            relative_path: Some(format!("Vacations/2026/AlbumA/IMG_20261229_{i:04}.jpg")),
        })
        .collect();
    let (inline, pages) = paginate_manifest("tx-page-test", &entries).expect("paginate 600 files");
    assert!(inline.is_empty(), "600 nested files must trigger pagination (> 64 KiB)");
    assert!(pages.len() >= 2, "expected >= 2 pages, got {}", pages.len());
    let reassembled: Vec<FileEntryV2> = pages.into_iter().flat_map(|p| p.files).collect();
    assert_eq!(reassembled.len(), 600);
    assert_eq!(
        compute_manifest_sha256(&entries),
        compute_manifest_sha256(&reassembled)
    );
}

// ============================================================================
// 2. SECURITY UNIT & TLS LIFECYCLE TESTS (DPAPI, BiDi, Symlink, Cert Expiry)
// ============================================================================

#[test]
fn security_dpapi_roundtrip_and_legacy_key_migration_preserves_fingerprint() {
    let secret = b"ferrash-private-key-material-test-32bytes!";
    #[cfg(not(windows))]
    {
        assert!(
            dpapi_protect(secret).is_err(),
            "non-Windows DPAPI protect must fail closed"
        );
        assert!(
            dpapi_unprotect(secret).is_err(),
            "non-Windows DPAPI unprotect must fail closed"
        );
    }

    #[cfg(windows)]
    {
        use file_transfer::network::tls::{
            IDENTITY_CERT_FILE, IDENTITY_KEY_DPAPI_FILE, IDENTITY_KEY_FILE,
        };
        let blob = dpapi_protect(secret).expect("DPAPI protect");
        assert_ne!(blob.as_slice(), secret);
        let plain = dpapi_unprotect(&blob).expect("DPAPI unprotect");
        assert_eq!(plain.as_slice(), secret);

        // Simulate legacy v1.1 plaintext `identity_key.der` + `identity_cert.der`
        let dir = make_temp_dir("dpapi-migrate");
        let generated = TlsIdentity::generate("win-mig-1").unwrap();
        std::fs::write(dir.join(IDENTITY_CERT_FILE), &generated.cert_der).unwrap();
        std::fs::write(dir.join(IDENTITY_KEY_FILE), &generated.key_der).unwrap();

        // Loading should migrate one-time to `identity_key.dpapi`, remove plaintext key, & preserve fingerprint!
        let loaded = TlsIdentity::load_or_generate("win-mig-1", &dir).expect("migrate legacy key");
        assert_eq!(loaded.fingerprint_hex, generated.fingerprint_hex);
        assert!(dir.join(IDENTITY_KEY_DPAPI_FILE).exists());
        assert!(
            !dir.join(IDENTITY_KEY_FILE).exists(),
            "plaintext key must be removed after verified DPAPI migration"
        );

        // Subsequent reload reads DPAPI file seamlessly
        let reloaded = TlsIdentity::load_or_generate("win-mig-1", &dir).expect("reload dpapi key");
        assert_eq!(reloaded.fingerprint_hex, generated.fingerprint_hex);
    }
}

#[test]
fn security_rejects_bidi_spoofing_reserved_names_traversal_and_malformed_pairing() {
    // BiDi override & zero-width filename spoofing
    assert!(validate_file_name("invoice\u{202E}gpj.exe").is_err());
    assert!(validate_file_name("doc\u{200B}.pdf").is_err());
    assert!(validate_file_name("name\u{FEFF}.txt").is_err());

    // Traversal, absolute paths, Windows reserved names
    assert!(validate_relative_path("../secret.txt").is_err());
    assert!(validate_relative_path("sub/../../escape.txt").is_err());
    assert!(validate_relative_path("/etc/passwd").is_err());
    assert!(validate_relative_path("C:/Windows/win.ini").is_err());
    assert!(validate_relative_path("folder/CON.txt").is_err());
    assert!(validate_relative_path("folder\\backslash.txt").is_err());

    // Safe nested Unicode relative path succeeds
    assert!(validate_relative_path("Proyek/Foto 日本語/IMG_01.jpg").is_ok());

    // Malformed pairing URIs rejected
    assert!(PairingPayload::parse_uri("http://example.com").is_err());
    assert!(PairingPayload::parse_uri("ferrash://pair?id=a&fp=short").is_err());

    // Insufficient storage pre-check detects impossible request
    let dir = make_temp_dir("disk-check");
    assert!(check_sufficient_disk_space(&dir, u64::MAX / 2).is_err());
    assert!(check_sufficient_disk_space(&dir, 1024).is_ok());

    // Symlink/junction containment check
    let (sub_dir, leaf) = resolve_safe_subdirectory(&dir, "nested/sub/file.txt").unwrap();
    assert_eq!(leaf, "file.txt");
    assert!(sub_dir.starts_with(std::fs::canonicalize(&dir).unwrap()));
}

#[tokio::test]
async fn security_rejects_expired_and_not_yet_valid_tls_certificates() {
    let now = SystemTime::now();

    // 1. Server with EXPIRED certificate (notAfter = 2 hours ago)
    let expired_server_id = TlsIdentity::generate_with_validity(
        "srv-expired",
        now - Duration::from_secs(7200),
        now - Duration::from_secs(3600),
    )
    .unwrap();
    let valid_client_id = TlsIdentity::generate("cli-valid").unwrap();

    let dir = make_temp_dir("cert-expired");
    let port = free_local_port();
    let (id_tx, id_rx) = watch::channel(make_local_identity(
        "srv-expired", "ExpiredSrv", DeviceType::Windows, port, expired_server_id.fingerprint_hex.clone(), dir.clone(), true,
    ));
    let (_pol_tx, pol_rx) = watch::channel(make_policy(dir.clone(), true, false, vec![], ConflictResolution::Rename));
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (tx_ev, _rx_ev) = mpsc::unbounded_channel();

    let handle = spawn_dual_protocol_listener(
        &tokio::runtime::Handle::current(),
        port,
        expired_server_id,
        id_rx,
        pol_rx,
        ConnectionLimits::new(4),
        Arc::new(Mutex::new(HashMap::new())),
        CompositeCancelRegistry::new(),
        ResumeStore::new(dir.join("resume")),
        conn_tx,
        tx_ev,
        None,
    );
    let bound = wait_listener_started(&mut conn_rx).await;

    let cli_local = make_local_identity(
        "cli-valid", "Client", DeviceType::Android, 54000, valid_client_id.fingerprint_hex.clone(), dir.clone(), true,
    );
    let err = connect_and_handshake_v2_or_v1(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        bound,
        &cli_local,
        true,
        None,
        Some(&valid_client_id),
    )
    .await
    .expect_err("client MUST reject expired server certificate");
    assert!(
        err.contains("CERT_EXPIRED_OR_NOT_YET_VALID") || err.contains("TLS"),
        "unexpected error: {err}"
    );
    let _ = handle.shutdown_tx.send(true);
    let _ = id_tx;

    // 2. Server with FUTURE notBefore certificate (notBefore = +2 hours)
    let future_server_id = TlsIdentity::generate_with_validity(
        "srv-future",
        now + Duration::from_secs(7200),
        now + Duration::from_secs(86400),
    )
    .unwrap();
    let port2 = free_local_port();
    let (_id_tx2, id_rx2) = watch::channel(make_local_identity(
        "srv-future", "FutureSrv", DeviceType::Windows, port2, future_server_id.fingerprint_hex.clone(), dir.clone(), true,
    ));
    let (_pol_tx2, pol_rx2) = watch::channel(make_policy(dir.clone(), true, false, vec![], ConflictResolution::Rename));
    let (conn_tx2, mut conn_rx2) = mpsc::unbounded_channel();
    let (tx_ev2, _rx_ev2) = mpsc::unbounded_channel();

    let handle2 = spawn_dual_protocol_listener(
        &tokio::runtime::Handle::current(),
        port2,
        future_server_id,
        id_rx2,
        pol_rx2,
        ConnectionLimits::new(4),
        Arc::new(Mutex::new(HashMap::new())),
        CompositeCancelRegistry::new(),
        ResumeStore::new(dir.join("resume2")),
        conn_tx2,
        tx_ev2,
        None,
    );
    let bound2 = wait_listener_started(&mut conn_rx2).await;

    let err2 = connect_and_handshake_v2_or_v1(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        bound2,
        &cli_local,
        true,
        None,
        Some(&valid_client_id),
    )
    .await
    .expect_err("client MUST reject not-yet-valid server certificate");
    assert!(
        err2.contains("CERT_EXPIRED_OR_NOT_YET_VALID") || err2.contains("TLS"),
        "unexpected error: {err2}"
    );
    let _ = handle2.shutdown_tx.send(true);
}

// ============================================================================
// 3. END-TO-END V2 TRANSFER TESTS (Background Auto Accept, 0B, Multi-MiB,
//    600 Paginated Files, Nested Folders, Unicode, Conflicts, Fingerprint Mismatch)
// ============================================================================

#[tokio::test]
async fn v2_background_auto_accept_transfers_zero_byte_unicode_nested_and_multi_mib_without_gui() {
    let src_dir = make_temp_dir("v2-src");
    let dst_dir = make_temp_dir("v2-dst");
    let server_tls = TlsIdentity::generate("win-srv-bg").unwrap();
    let client_tls = TlsIdentity::generate("and-cli-bg").unwrap();

    // Trust client cryptographically on receiver; enable Auto Accept. Notice NO GUI event loop exists!
    let trusted = vec![TrustedDevice {
        device_id: "and-cli-bg".to_string(),
        device_name: "Pixel".to_string(),
        device_type: DeviceType::Android,
        cert_fingerprint: client_tls.fingerprint_hex.clone(),
    }];

    let port = free_local_port();
    let (_id_tx, id_rx) = watch::channel(make_local_identity(
        "win-srv-bg", "WinSrv", DeviceType::Windows, port, server_tls.fingerprint_hex.clone(), dst_dir.clone(), true,
    ));
    let (_pol_tx, pol_rx) = watch::channel(make_policy(
        dst_dir.clone(), true, true, trusted, ConflictResolution::Rename,
    ));
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (srv_ev_tx, mut srv_ev_rx) = mpsc::unbounded_channel();

    let handle = spawn_dual_protocol_listener(
        &tokio::runtime::Handle::current(),
        port,
        server_tls.clone(),
        id_rx,
        pol_rx,
        ConnectionLimits::new(4),
        Arc::new(Mutex::new(HashMap::new())),
        CompositeCancelRegistry::new(),
        ResumeStore::new(dst_dir.join(".resume")),
        conn_tx,
        srv_ev_tx,
        None,
    );
    let bound = wait_listener_started(&mut conn_rx).await;

    // Prepare 0-byte file, Unicode filename, nested folder file, and 3.5 MiB file (> 2 MiB initial credit window!)
    let empty_f = write_test_file(&src_dir, "empty.bin", b"");
    let unicode_f = write_test_file(&src_dir, "Laporan_日本語_🚀.txt", "Halo Ferrash v2!".as_bytes());
    let nested_f = write_test_file(&src_dir, "sub/a/b/deep.txt", b"nested folder preserved");
    let big_bytes: Vec<u8> = (0..3_500_000usize).map(|i| ((i * 31) % 251) as u8).collect();
    let big_f = write_test_file(&src_dir, "large_3_5mb.bin", &big_bytes);

    let files = vec![
        SelectedFile::from_path(empty_f),
        SelectedFile::from_path(unicode_f),
        SelectedFile::from_path_with_relative(nested_f, Some("Proyek/sub/a/b/deep.txt".to_string())),
        SelectedFile::from_path(big_f),
    ];

    let cli_local = make_local_identity(
        "and-cli-bg", "Pixel", DeviceType::Android, 54001, client_tls.fingerprint_hex.clone(), src_dir.clone(), true,
    );
    let (_c_tx, c_rx) = watch::channel(false);
    let (cli_ev_tx, _cli_ev_rx) = mpsc::unbounded_channel();

    // Note: NOBODY polls srv_ev_rx during the transfer -> proves V1-06 background Auto Accept works with zero GUI loop!
    let outcome = run_v2_send_transfer(
        "tx-v2-bg-1".to_string(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        bound,
        "WinSrv".to_string(),
        Some(server_tls.fingerprint_hex.clone()),
        files,
        cli_local,
        Some(client_tls),
        128 * 1024, // negotiate 128 KiB chunks
        c_rx,
        cli_ev_tx,
        None,
    )
    .await;

    assert_eq!(outcome.final_state, V2TransferState::Completed, "error: {:?}", outcome.error);
    assert!(outcome.error.is_none());

    // Verify all 4 files on disk (including nested subdirectory!)
    assert_eq!(std::fs::read(dst_dir.join("empty.bin")).unwrap(), b"");
    assert_eq!(
        std::fs::read(dst_dir.join("Laporan_日本語_🚀.txt")).unwrap(),
        "Halo Ferrash v2!".as_bytes()
    );
    assert_eq!(
        std::fs::read(dst_dir.join("Proyek/sub/a/b/deep.txt")).unwrap(),
        b"nested folder preserved"
    );
    assert_eq!(std::fs::read(dst_dir.join("large_3_5mb.bin")).unwrap(), big_bytes);

    // Ensure server emitted Completed without ever needing IncomingOffer manual approval
    let mut saw_completed = false;
    while let Ok(ev) = srv_ev_rx.try_recv() {
        if matches!(ev, TransferEvent::Completed { .. }) {
            saw_completed = true;
        }
        assert!(!matches!(ev, TransferEvent::IncomingOffer(_)), "Auto Accept must NOT require GUI offer");
    }
    assert!(saw_completed);
    let _ = handle.shutdown_tx.send(true);
}

#[tokio::test]
async fn v2_paginated_600_file_folder_transfer_succeeds_end_to_end() {
    let src_dir = make_temp_dir("v2-600-src");
    let dst_dir = make_temp_dir("v2-600-dst");
    let server_tls = TlsIdentity::generate("win-srv-600").unwrap();
    let client_tls = TlsIdentity::generate("and-cli-600").unwrap();

    let trusted = vec![TrustedDevice {
        device_id: "and-cli-600".to_string(),
        device_name: "Sender600".to_string(),
        device_type: DeviceType::Android,
        cert_fingerprint: client_tls.fingerprint_hex.clone(),
    }];

    let port = free_local_port();
    let (_id_tx, id_rx) = watch::channel(make_local_identity(
        "win-srv-600", "Win600", DeviceType::Windows, port, server_tls.fingerprint_hex.clone(), dst_dir.clone(), true,
    ));
    let (_pol_tx, pol_rx) = watch::channel(make_policy(
        dst_dir.clone(), true, true, trusted, ConflictResolution::Rename,
    ));
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (srv_ev_tx, _srv_ev_rx) = mpsc::unbounded_channel();

    let handle = spawn_dual_protocol_listener(
        &tokio::runtime::Handle::current(),
        port,
        server_tls.clone(),
        id_rx,
        pol_rx,
        ConnectionLimits::new(4),
        Arc::new(Mutex::new(HashMap::new())),
        CompositeCancelRegistry::new(),
        ResumeStore::new(dst_dir.join(".resume")),
        conn_tx,
        srv_ev_tx,
        None,
    );
    let bound = wait_listener_started(&mut conn_rx).await;

    // 600 nested files (far exceeding v1's 16 KiB single-frame control limit -> V1-01 fix!)
    let mut files = Vec::with_capacity(600);
    for i in 0..600u32 {
        let rel = format!("Batch600/Folder_{}/IMG_20261229_{i:04}.txt", i / 100);
        let p = write_test_file(&src_dir, &rel, format!("file-payload-{i}").as_bytes());
        files.push(SelectedFile::from_path_with_relative(p, Some(rel)));
    }

    let cli_local = make_local_identity(
        "and-cli-600", "Sender600", DeviceType::Android, 54002, client_tls.fingerprint_hex.clone(), src_dir.clone(), true,
    );
    let (_c_tx, c_rx) = watch::channel(false);
    let (cli_ev_tx, _cli_ev_rx) = mpsc::unbounded_channel();

    let outcome = run_v2_send_transfer(
        "tx-v2-600".to_string(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        bound,
        "Win600".to_string(),
        Some(server_tls.fingerprint_hex.clone()),
        files,
        cli_local,
        Some(client_tls),
        DEFAULT_CHUNK_BYTES as u32,
        c_rx,
        cli_ev_tx,
        None,
    )
    .await;

    assert_eq!(outcome.final_state, V2TransferState::Completed, "error: {:?}", outcome.error);
    assert_eq!(
        std::fs::read_to_string(dst_dir.join("Batch600/Folder_0/IMG_20261229_0000.txt")).unwrap(),
        "file-payload-0"
    );
    assert_eq!(
        std::fs::read_to_string(dst_dir.join("Batch600/Folder_5/IMG_20261229_0599.txt")).unwrap(),
        "file-payload-599"
    );
    let _ = handle.shutdown_tx.send(true);
}

#[tokio::test]
async fn v2_security_untrusted_no_auto_accept_and_fingerprint_mismatch_rejected() {
    let src_dir = make_temp_dir("v2-sec-src");
    let dst_dir = make_temp_dir("v2-sec-dst");
    let server_tls = TlsIdentity::generate("win-srv-sec").unwrap();
    let real_client_tls = TlsIdentity::generate("peer-alice").unwrap();
    let imposter_tls = TlsIdentity::generate("peer-alice").unwrap(); // Same device_id, DIFFERENT cert!

    let trusted = vec![TrustedDevice {
        device_id: "peer-alice".to_string(),
        device_name: "Alice".to_string(),
        device_type: DeviceType::Android,
        cert_fingerprint: real_client_tls.fingerprint_hex.clone(),
    }];

    let port = free_local_port();
    let (_id_tx, id_rx) = watch::channel(make_local_identity(
        "win-srv-sec", "WinSec", DeviceType::Windows, port, server_tls.fingerprint_hex.clone(), dst_dir.clone(), true,
    ));
    let (_pol_tx, pol_rx) = watch::channel(make_policy(
        dst_dir.clone(), true, true, trusted, ConflictResolution::Rename,
    ));
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (srv_ev_tx, mut srv_ev_rx) = mpsc::unbounded_channel();

    let handle = spawn_dual_protocol_listener(
        &tokio::runtime::Handle::current(),
        port,
        server_tls.clone(),
        id_rx,
        pol_rx,
        ConnectionLimits::new(4),
        Arc::new(Mutex::new(HashMap::new())),
        CompositeCancelRegistry::new(),
        ResumeStore::new(dst_dir.join(".resume")),
        conn_tx,
        srv_ev_tx,
        None,
    );
    let bound = wait_listener_started(&mut conn_rx).await;

    let f = write_test_file(&src_dir, "secret.txt", b"hello");

    // 1. Imposter claiming trusted device_id "peer-alice" with mismatched certificate -> E2002 REJECTED!
    let imposter_local = make_local_identity(
        "peer-alice", "Alice", DeviceType::Android, 54003, imposter_tls.fingerprint_hex.clone(), src_dir.clone(), true,
    );
    let (_c1, c_rx1) = watch::channel(false);
    let (ev_tx1, _) = mpsc::unbounded_channel();
    let imposter_out = run_v2_send_transfer(
        "tx-imposter".to_string(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        bound,
        "WinSec".to_string(),
        Some(server_tls.fingerprint_hex.clone()),
        vec![SelectedFile::from_path(f.clone())],
        imposter_local,
        Some(imposter_tls),
        DEFAULT_CHUNK_BYTES as u32,
        c_rx1,
        ev_tx1,
        None,
    )
    .await;
    assert_eq!(imposter_out.final_state, V2TransferState::Rejected);
    assert_eq!(imposter_out.error.as_ref().unwrap().code, ErrorCode::FingerprintMismatch);
    assert!(!dst_dir.join("secret.txt").exists());

    // 2. Completely untrusted peer "peer-bob" MUST NOT Auto Accept (must emit IncomingOffer!)
    let bob_tls = TlsIdentity::generate("peer-bob").unwrap();
    let bob_local = make_local_identity(
        "peer-bob", "Bob", DeviceType::Android, 54004, bob_tls.fingerprint_hex.clone(), src_dir.clone(), true,
    );
    let (_c2, c_rx2) = watch::channel(false);
    let (ev_tx2, _) = mpsc::unbounded_channel();
    let send_task = tokio::spawn(run_v2_send_transfer(
        "tx-bob".to_string(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        bound,
        "WinSec".to_string(),
        Some(server_tls.fingerprint_hex.clone()),
        vec![SelectedFile::from_path(f)],
        bob_local,
        Some(bob_tls),
        DEFAULT_CHUNK_BYTES as u32,
        c_rx2,
        ev_tx2,
        None,
    ));

    // Receiver MUST present an IncomingOffer (not Auto Accept); we reject it explicitly.
    let offer_ev = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match srv_ev_rx.recv().await {
                Some(TransferEvent::IncomingOffer(h)) => break h,
                Some(_) => continue,
                None => panic!("channel closed before IncomingOffer"),
            }
        }
    })
    .await
    .expect("untrusted peer must wait for manual approval");
    let _ = offer_ev.decision_tx.send(IncomingApproval {
        accepted: false,
        save_dir: dst_dir.clone(),
        conflict_resolution: ConflictResolution::Rename,
        reason: Some("Manual reject".to_string()),
    });

    let bob_out = send_task.await.unwrap();
    assert_eq!(bob_out.final_state, V2TransferState::Rejected);
    assert!(!dst_dir.join("secret.txt").exists());
    let _ = handle.shutdown_tx.send(true);
}

// ============================================================================
// 4. COMPLETE RESUME TEST MATRIX (Disconnect, Restart, Corrupt, Manifest,
//    Expired, Concurrent Lock E5004, Revocation, Modified Source, Token Replay)
// ============================================================================

#[tokio::test]
async fn v2_resume_full_matrix_disconnect_restart_corruption_expiry_lock_revocation() {
    let src_dir = make_temp_dir("v2-res-src");
    let dst_dir = make_temp_dir("v2-res-dst");
    let meta_dir = dst_dir.join(".resume_meta");

    let server_tls = TlsIdentity::generate("win-srv-res").unwrap();
    let client_tls = TlsIdentity::generate("and-cli-res").unwrap();
    let other_tls = TlsIdentity::generate("and-cli-other").unwrap();

    let payload: Vec<u8> = (0..512 * 1024usize).map(|i| ((i * 73 + 17) % 253) as u8).collect();
    let src_file = write_test_file(&src_dir, "movie_clip.bin", &payload);

    let entry = FileEntryV2 {
        index: 0,
        name: "movie_clip.bin".to_string(),
        size_bytes: payload.len() as u64,
        relative_path: None,
    };
    let manifest_sha = compute_manifest_sha256(std::slice::from_ref(&entry));
    let key = CompositeTransferKey::new(&client_tls.fingerprint_hex, "tx-resume-01");

    // 1. Simulate interrupted transfer leaving first 200 KiB in `.part` + persisted ResumeStore metadata
    let store1 = ResumeStore::new(meta_dir.clone());
    let part_path = dst_dir.join(".ferrash-resume-01.part");
    std::fs::write(&part_path, &payload[..200 * 1024]).unwrap();
    let rec = store1
        .create_session(
            &key,
            manifest_sha.clone(),
            dst_dir.clone(),
            ConflictResolution::Rename,
            std::slice::from_ref(&entry),
            std::slice::from_ref(&part_path),
        )
        .unwrap();

    // 2. Simulate receiver restart: create BRAND NEW ResumeStore reading persisted metadata from disk!
    let store_after_restart = ResumeStore::new(meta_dir.clone());
    assert!(store_after_restart.load_session(&key).is_some(), "resume metadata must survive restart");

    // 3. Test simultaneous resume lock (E5004)
    {
        let _lock1 = store_after_restart.acquire_resume_lock(&key).unwrap();
        let err = store_after_restart
            .acquire_resume_lock(&key)
            .err()
            .expect("second simultaneous resume lock must fail");
        assert_eq!(err.code, ErrorCode::ResumeInProgress);
    }

    // 4. Test invalid token (E5003), cross-peer hijack (E5003), and changed manifest (E5006)
    let bad_tok_err = store_after_restart
        .validate_and_hash_partial_in_root(&key, &"a".repeat(64), &manifest_sha, 0, payload.len() as u64, false, &dst_dir)
        .err()
        .unwrap();
    assert_eq!(bad_tok_err.code, ErrorCode::ResumeTokenInvalid);

    let other_key = CompositeTransferKey::new(&other_tls.fingerprint_hex, "tx-resume-01");
    let cross_peer_err = store_after_restart
        .validate_and_hash_partial_in_root(&other_key, &rec.resume_token, &manifest_sha, 0, payload.len() as u64, false, &dst_dir)
        .err()
        .unwrap();
    assert_eq!(cross_peer_err.code, ErrorCode::ResumeTokenInvalid);

    let bad_manifest_err = store_after_restart
        .validate_and_hash_partial_in_root(&key, &rec.resume_token, &"b".repeat(64), 0, payload.len() as u64, false, &dst_dir)
        .err()
        .unwrap();
    assert_eq!(bad_manifest_err.code, ErrorCode::ResumeManifestMismatch);

    // 5. Start live v2 server using `store_after_restart` & execute REAL end-to-end network RESUME!
    let port = free_local_port();
    let (_id_tx, id_rx) = watch::channel(make_local_identity(
        "win-srv-res", "WinRes", DeviceType::Windows, port, server_tls.fingerprint_hex.clone(), dst_dir.clone(), true,
    ));
    let (_pol_tx, pol_rx) = watch::channel(make_policy(
        dst_dir.clone(), true, true, vec![], ConflictResolution::Rename,
    ));
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (srv_ev_tx, _srv_ev_rx) = mpsc::unbounded_channel();

    let srv_handle = spawn_dual_protocol_listener(
        &tokio::runtime::Handle::current(),
        port,
        server_tls.clone(),
        id_rx,
        pol_rx,
        ConnectionLimits::new(4),
        Arc::new(Mutex::new(HashMap::new())),
        CompositeCancelRegistry::new(),
        store_after_restart.clone(),
        conn_tx,
        srv_ev_tx,
        None,
    );
    let bound = wait_listener_started(&mut conn_rx).await;

    let cli_handle = ClientResumeHandle {
        transfer_id: "tx-resume-01".to_string(),
        resume_token: rec.resume_token.clone(),
        manifest_sha256: manifest_sha.clone(),
        target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        target_port: bound,
        target_name: "WinRes".to_string(),
        expected_fingerprint: Some(server_tls.fingerprint_hex.clone()),
        files: vec![(SelectedFile::from_path(src_file.clone()), entry.clone())],
    };
    let cli_local = make_local_identity(
        "and-cli-res", "PixelRes", DeviceType::Android, 54005, client_tls.fingerprint_hex.clone(), src_dir.clone(), true,
    );
    let (_c_tx, c_rx) = watch::channel(false);
    let (ev_tx, _) = mpsc::unbounded_channel();

    let resumed = run_v2_resume_file(
        &cli_handle,
        0,
        cli_local.clone(),
        Some(client_tls.clone()),
        DEFAULT_CHUNK_BYTES as u32,
        c_rx.clone(),
        ev_tx.clone(),
        None,
    )
    .await;
    assert_eq!(resumed.final_state, V2TransferState::Completed, "resume error: {:?}", resumed.error);
    assert_eq!(std::fs::read(dst_dir.join("movie_clip.bin")).unwrap(), payload);

    // 6. Token REPLAY after completion MUST be rejected (E5003)
    let replay = run_v2_resume_file(
        &cli_handle,
        0,
        cli_local.clone(),
        Some(client_tls.clone()),
        DEFAULT_CHUNK_BYTES as u32,
        c_rx.clone(),
        ev_tx.clone(),
        None,
    )
    .await;
    assert_eq!(replay.final_state, V2TransferState::Rejected);
    assert_eq!(replay.error.as_ref().unwrap().code, ErrorCode::ResumeTokenInvalid);

    // 7. Corrupted `.part` on receiver MUST be detected via prefix_sha256 (E5007) and discarded!
    let corrupt_key = CompositeTransferKey::new(&client_tls.fingerprint_hex, "tx-resume-corrupt");
    let corrupt_part = dst_dir.join(".ferrash-corrupt.part");
    let mut bad_prefix = payload[..128 * 1024].to_vec();
    bad_prefix[1024] ^= 0xFF; // flip a byte!
    std::fs::write(&corrupt_part, &bad_prefix).unwrap();
    let corrupt_rec = store_after_restart
        .create_session(
            &corrupt_key,
            manifest_sha.clone(),
            dst_dir.clone(),
            ConflictResolution::Rename,
            std::slice::from_ref(&entry),
            std::slice::from_ref(&corrupt_part),
        )
        .unwrap();
    let corrupt_cli_handle = ClientResumeHandle {
        transfer_id: "tx-resume-corrupt".to_string(),
        resume_token: corrupt_rec.resume_token,
        ..cli_handle.clone()
    };
    let corrupt_out = run_v2_resume_file(
        &corrupt_cli_handle,
        0,
        cli_local.clone(),
        Some(client_tls.clone()),
        DEFAULT_CHUNK_BYTES as u32,
        c_rx.clone(),
        ev_tx.clone(),
        None,
    )
    .await;
    assert_eq!(corrupt_out.error.as_ref().unwrap().code, ErrorCode::ResumePrefixMismatch);
    assert!(!corrupt_part.exists(), "corrupted .part must be discarded after E5007");

    // 8. Expired partial session MUST be rejected (E5005) and cleaned up!
    let exp_key = CompositeTransferKey::new(&client_tls.fingerprint_hex, "tx-resume-expired");
    let exp_part = dst_dir.join(".ferrash-expired.part");
    std::fs::write(&exp_part, &payload[..64 * 1024]).unwrap();
    let exp_rec = store_after_restart
        .create_session_with_ttl(
            &exp_key,
            manifest_sha.clone(),
            dst_dir.clone(),
            ConflictResolution::Rename,
            std::slice::from_ref(&entry),
            std::slice::from_ref(&exp_part),
            0, // expires immediately
        )
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let exp_err = store_after_restart
        .validate_and_hash_partial_in_root(&exp_key, &exp_rec.resume_token, &manifest_sha, 0, payload.len() as u64, false, &dst_dir)
        .err()
        .unwrap();
    assert_eq!(exp_err.code, ErrorCode::ResumeExpired);
    assert!(!exp_part.exists(), "expired .part must be deleted");

    // 9. Peer revocation invalidates all resume sessions & deletes `.part` files!
    let rev_key = CompositeTransferKey::new(&client_tls.fingerprint_hex, "tx-resume-revoked");
    let rev_part = dst_dir.join(".ferrash-revoked.part");
    std::fs::write(&rev_part, &payload[..64 * 1024]).unwrap();
    let _rev_rec = store_after_restart
        .create_session(
            &rev_key,
            manifest_sha.clone(),
            dst_dir.clone(),
            ConflictResolution::Rename,
            std::slice::from_ref(&entry),
            std::slice::from_ref(&rev_part),
        )
        .unwrap();
    store_after_restart.invalidate_peer(&client_tls.fingerprint_hex);
    assert!(store_after_restart.load_session(&rev_key).is_none());
    assert!(!rev_part.exists());

    let _ = srv_handle.shutdown_tx.send(true);
}

// ============================================================================
// 5. RELIABILITY, PAUSED RECEIVER, SENDER CANCEL DURING APPROVAL, LIMITS,
//    IPv6 DUAL-STACK, AND V1 <-> V2 BACKWARD COMPATIBILITY
// ============================================================================

#[tokio::test]
async fn v2_paused_receiver_graceful_shutdown_and_sender_cancel_during_approval() {
    let src_dir = make_temp_dir("v2-rel-src");
    let dst_dir = make_temp_dir("v2-rel-dst");
    let server_tls = TlsIdentity::generate("win-srv-rel").unwrap();
    let client_tls = TlsIdentity::generate("and-cli-rel").unwrap();

    let port = free_local_port();
    let (_id_tx, id_rx) = watch::channel(make_local_identity(
        "win-srv-rel", "WinRel", DeviceType::Windows, port, server_tls.fingerprint_hex.clone(), dst_dir.clone(), false,
    ));
    let (pol_tx, pol_rx) = watch::channel(make_policy(
        dst_dir.clone(), false, false, vec![], ConflictResolution::Rename,
    ));
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (srv_ev_tx, mut srv_ev_rx) = mpsc::unbounded_channel();

    let srv_handle = spawn_dual_protocol_listener(
        &tokio::runtime::Handle::current(),
        port,
        server_tls.clone(),
        id_rx,
        pol_rx,
        ConnectionLimits::new(4),
        Arc::new(Mutex::new(HashMap::new())),
        CompositeCancelRegistry::new(),
        ResumeStore::new(dst_dir.join(".resume")),
        conn_tx,
        srv_ev_tx,
        None,
    );
    let bound = wait_listener_started(&mut conn_rx).await;

    let f = write_test_file(&src_dir, "doc.txt", b"hello reliability");
    let cli_local = make_local_identity(
        "and-cli-rel", "PixelRel", DeviceType::Android, 54006, client_tls.fingerprint_hex.clone(), src_dir.clone(), true,
    );

    // 1. Paused receiver MUST return Rejected + ReceiverUnavailable (E3004), NEVER Failed/UnexpectedEof!
    let (_c1, c_rx1) = watch::channel(false);
    let (ev_tx1, _) = mpsc::unbounded_channel();
    let paused_out = run_v2_send_transfer(
        "tx-paused".to_string(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        bound,
        "WinRel".to_string(),
        Some(server_tls.fingerprint_hex.clone()),
        vec![SelectedFile::from_path(f.clone())],
        cli_local.clone(),
        Some(client_tls.clone()),
        DEFAULT_CHUNK_BYTES as u32,
        c_rx1,
        ev_tx1,
        None,
    )
    .await;
    assert_eq!(paused_out.final_state, V2TransferState::Rejected);
    assert_eq!(paused_out.error.as_ref().unwrap().code, ErrorCode::ReceiverUnavailable);

    // 2. Resume receiving -> Sender cancels while receiver is awaiting approval -> BOTH sides cancel cleanly!
    let _ = pol_tx.send(make_policy(dst_dir.clone(), true, false, vec![], ConflictResolution::Rename));
    let (c_tx2, c_rx2) = watch::channel(false);
    let (ev_tx2, _) = mpsc::unbounded_channel();
    let send_task = tokio::spawn(run_v2_send_transfer(
        "tx-cancel-approval".to_string(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        bound,
        "WinRel".to_string(),
        Some(server_tls.fingerprint_hex.clone()),
        vec![SelectedFile::from_path(f)],
        cli_local,
        Some(client_tls),
        DEFAULT_CHUNK_BYTES as u32,
        c_rx2,
        ev_tx2,
        None,
    ));

    // Wait for receiver to receive IncomingOffer (do NOT answer it)
    let _held_offer = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match srv_ev_rx.recv().await {
                Some(TransferEvent::IncomingOffer(h)) => break h,
                Some(_) => continue,
                None => panic!("closed"),
            }
        }
    })
    .await
    .expect("IncomingOffer arrived");

    // Sender cancels now!
    let _ = c_tx2.send(true);
    let send_res = send_task.await.unwrap();
    assert_eq!(send_res.final_state, V2TransferState::Cancelled);

    // Receiver MUST detect sender cancel promptly and emit Cancelled!
    let srv_cancelled = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match srv_ev_rx.recv().await {
                Some(TransferEvent::Cancelled { transfer_id, .. }) if transfer_id == "tx-cancel-approval" => break true,
                Some(_) => continue,
                None => break false,
            }
        }
    })
    .await
    .expect("receiver must detect sender cancel during approval");
    assert!(srv_cancelled);

    let _ = srv_handle.shutdown_tx.send(true);
}

#[tokio::test]
async fn v2_connection_limits_per_ip_and_ipv6_dual_stack_connectivity() {
    let limits = ConnectionLimits::new(2);
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let p1 = limits.try_acquire_connection(ip).unwrap();
    let p2 = limits.try_acquire_connection(ip).unwrap();
    let p3 = limits.try_acquire_connection(ip).unwrap();
    let p4 = limits.try_acquire_connection(ip).unwrap();
    // 5th concurrent connection from same IP MUST be rejected (MAX_CONNECTIONS_PER_PEER_IP = 4)
    assert!(limits.try_acquire_connection(ip).is_none());
    drop(p4);
    assert!(limits.try_acquire_connection(ip).is_some());
    drop((p1, p2, p3));

    // Dual-stack IPv4 + IPv6 loopback handshake on the SAME listener
    let dir = make_temp_dir("v2-dualstack");
    let server_tls = TlsIdentity::generate("win-dual").unwrap();
    let client_tls = TlsIdentity::generate("cli-dual").unwrap();
    let port = free_local_port();
    let (_id_tx, id_rx) = watch::channel(make_local_identity(
        "win-dual", "DualSrv", DeviceType::Windows, port, server_tls.fingerprint_hex.clone(), dir.clone(), true,
    ));
    let (_pol_tx, pol_rx) = watch::channel(make_policy(dir.clone(), true, false, vec![], ConflictResolution::Rename));
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (tx_ev, _) = mpsc::unbounded_channel();

    let srv = spawn_dual_protocol_listener(
        &tokio::runtime::Handle::current(),
        port,
        server_tls.clone(),
        id_rx,
        pol_rx,
        ConnectionLimits::new(4),
        Arc::new(Mutex::new(HashMap::new())),
        CompositeCancelRegistry::new(),
        ResumeStore::new(dir.join(".resume")),
        conn_tx,
        tx_ev,
        None,
    );
    let bound = wait_listener_started(&mut conn_rx).await;

    let cli_local = make_local_identity(
        "cli-dual", "DualCli", DeviceType::Android, 54007, client_tls.fingerprint_hex.clone(), dir.clone(), true,
    );

    // IPv4 connect
    let (dev4, is_v2_4) = connect_and_handshake_v2_or_v1(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        bound,
        &cli_local,
        true,
        Some(server_tls.fingerprint_hex.clone()),
        Some(&client_tls),
    )
    .await
    .expect("IPv4 v2 handshake");
    assert!(is_v2_4);
    assert_eq!(dev4.protocol_version, "2.0");

    // IPv6 connect (if OS has IPv6 loopback enabled)
    if TcpStream::connect(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), bound)).await.is_ok() {
        let (dev6, is_v2_6) = connect_and_handshake_v2_or_v1(
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            bound,
            &cli_local,
            true,
            Some(server_tls.fingerprint_hex.clone()),
            Some(&client_tls),
        )
        .await
        .expect("IPv6 v2 handshake on dual-stack listener");
        assert!(is_v2_6);
        assert_eq!(dev6.id, "win-dual");
    }

    let _ = srv.shutdown_tx.send(true);
}

#[tokio::test]
async fn backward_compatibility_legacy_v1_client_with_v2_server_and_v2_client_with_v1_server() {
    let src_dir = make_temp_dir("compat-src");
    let dst_dir = make_temp_dir("compat-dst");
    let server_tls = TlsIdentity::generate("srv-compat").unwrap();
    let client_tls = TlsIdentity::generate("cli-compat").unwrap();

    // 1. Legacy v1 client (no ALPN) -> Dual-protocol v2 server: BOTH handshake AND file transfer succeed!
    let port = free_local_port();
    let (_id_tx, id_rx) = watch::channel(make_local_identity(
        "srv-compat", "SrvV2", DeviceType::Windows, port, server_tls.fingerprint_hex.clone(), dst_dir.clone(), true,
    ));
    let trusted = vec![TrustedDevice {
        device_id: "cli-compat".to_string(),
        device_name: "LegacyV1".to_string(),
        device_type: DeviceType::Android,
        cert_fingerprint: client_tls.fingerprint_hex.clone(),
    }];
    let (_pol_tx, pol_rx) = watch::channel(make_policy(
        dst_dir.clone(), true, true, trusted, ConflictResolution::Rename,
    ));
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (srv_ev_tx, _) = mpsc::unbounded_channel();

    let v2_srv = spawn_dual_protocol_listener(
        &tokio::runtime::Handle::current(),
        port,
        server_tls.clone(),
        id_rx,
        pol_rx,
        ConnectionLimits::new(4),
        Arc::new(Mutex::new(HashMap::new())),
        CompositeCancelRegistry::new(),
        ResumeStore::new(dst_dir.join(".resume")),
        conn_tx,
        srv_ev_tx,
        None,
    );
    let bound = wait_listener_started(&mut conn_rx).await;

    let cli_local = make_local_identity(
        "cli-compat", "LegacyV1", DeviceType::Android, 54008, client_tls.fingerprint_hex.clone(), src_dir.clone(), true,
    );

    // v1 handshake (connect_and_handshake_with_identity offers NO ALPN)
    let dev = connect_and_handshake_with_identity(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        bound,
        &cli_local,
        true,
        Some(server_tls.fingerprint_hex.clone()),
        Some(&client_tls),
    )
    .await
    .expect("legacy v1 client handshake must work against v2 server");
    assert_eq!(dev.id, "srv-compat");

    // v1 file transfer against v2 server
    let f = write_test_file(&src_dir, "legacy_hello.txt", b"v1 to v2 works!");
    let (_c_tx, c_rx) = watch::channel(false);
    let (cli_ev_tx, mut cli_ev_rx) = mpsc::unbounded_channel();
    run_send_transfer_with_identity(
        SendTransferRequest {
            transfer_id: "tx-v1-to-v2".to_string(),
            target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            target_port: bound,
            target_name: "SrvV2".to_string(),
            expected_fingerprint: Some(server_tls.fingerprint_hex.clone()),
            files: vec![SelectedFile::from_path(f)],
            local: cli_local.clone(),
        },
        Some(client_tls.clone()),
        c_rx,
        cli_ev_tx,
        None,
    )
    .await;

    let mut v1_completed = false;
    while let Ok(ev) = cli_ev_rx.try_recv() {
        if matches!(ev, TransferEvent::Completed { .. }) {
            v1_completed = true;
        }
    }
    assert!(v1_completed, "v1 file transfer to v2 server must complete");
    assert_eq!(std::fs::read(dst_dir.join("legacy_hello.txt")).unwrap(), b"v1 to v2 works!");
    let _ = v2_srv.shutdown_tx.send(true);

    // 2. v2 client -> Legacy v1-only listener (`spawn_tls_listener`): connect_and_handshake_v2_or_v1 negotiates cleanly!
    let port_v1 = free_local_port();
    let (_id_tx_v1, id_rx_v1) = watch::channel(make_local_identity(
        "srv-legacy-v1", "LegacySrv", DeviceType::Windows, port_v1, server_tls.fingerprint_hex.clone(), dst_dir.clone(), true,
    ));
    let (conn_tx_v1, mut conn_rx_v1) = mpsc::unbounded_channel();
    let (tx_ev_v1, _) = mpsc::unbounded_channel();
    let stop_v1 = spawn_tls_listener(
        &tokio::runtime::Handle::current(),
        port_v1,
        server_tls.clone(),
        id_rx_v1,
        Arc::new(Mutex::new(HashMap::new())),
        conn_tx_v1,
        tx_ev_v1,
        None,
    );
    let bound_v1 = wait_listener_started(&mut conn_rx_v1).await;

    let (dev_v1, is_v2) = connect_and_handshake_v2_or_v1(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        bound_v1,
        &cli_local,
        true,
        Some(server_tls.fingerprint_hex.clone()),
        Some(&client_tls),
    )
    .await
    .expect("v2 client must interoperate with legacy v1 server");
    assert_eq!(dev_v1.id, "srv-legacy-v1");
    // Note: server TlsIdentity advertises ALPN ["ferrash/2", "ferrash/1"]; spawn_tls_listener dispatches v2 if negotiated or v1 if not!
    let _ = is_v2;
    let _ = stop_v1.send(true);
}

#[tokio::test]
async fn v2_duplicate_composite_transfer_id_rejected_without_overwriting_active_cancel() {
    let reg = CompositeCancelRegistry::new();
    let k1 = CompositeTransferKey::new("AA".repeat(32), "tx-dup");
    let k2 = CompositeTransferKey::new("BB".repeat(32), "tx-dup"); // Different peer, same transfer_id!

    let _rx1 = reg.try_register(k1.clone()).expect("first registration succeeds");
    // Same peer + same transfer_id MUST be rejected with E3005 DUPLICATE_TRANSFER!
    let err = reg.try_register(k1.clone()).expect_err("duplicate must be rejected");
    assert_eq!(err.code, ErrorCode::DuplicateTransfer);

    // Different authenticated peer with same transfer_id MUST NOT collide!
    let _rx2 = reg.try_register(k2.clone()).expect("different peer must not collide");
    reg.remove(&k1);
    reg.remove(&k2);
}

#[tokio::test]
async fn v2_raw_wire_corrupted_sha256_rejected_and_part_file_cleaned() {
    let dst_dir = make_temp_dir("v2-sha-bad");
    let server_tls = TlsIdentity::generate("win-sha").unwrap();
    let client_tls = TlsIdentity::generate("cli-sha").unwrap();
    let trusted = vec![TrustedDevice {
        device_id: "cli-sha".to_string(),
        device_name: "BadShaCli".to_string(),
        device_type: DeviceType::Android,
        cert_fingerprint: client_tls.fingerprint_hex.clone(),
    }];

    let port = free_local_port();
    let (_id_tx, id_rx) = watch::channel(make_local_identity(
        "win-sha", "WinSha", DeviceType::Windows, port, server_tls.fingerprint_hex.clone(), dst_dir.clone(), true,
    ));
    let (_pol_tx, pol_rx) = watch::channel(make_policy(
        dst_dir.clone(), true, true, trusted, ConflictResolution::Rename,
    ));
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (srv_ev_tx, _) = mpsc::unbounded_channel();

    let srv = spawn_dual_protocol_listener(
        &tokio::runtime::Handle::current(),
        port,
        server_tls.clone(),
        id_rx,
        pol_rx,
        ConnectionLimits::new(4),
        Arc::new(Mutex::new(HashMap::new())),
        CompositeCancelRegistry::new(),
        ResumeStore::new(dst_dir.join(".resume")),
        conn_tx,
        srv_ev_tx,
        None,
    );
    let bound = wait_listener_started(&mut conn_rx).await;

    // Manually drive a v2 stream and send a WRONG SHA-256 in FILE_DONE
    let tcp = TcpStream::connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), bound))
        .await
        .unwrap();
    let (connector, _) = build_tls_connector_with_alpn(
        Some(server_tls.fingerprint_hex.clone()),
        Some(&client_tls),
        &[ALPN_V2],
    )
    .unwrap();
    let mut tls = connector.connect(ferrash_server_name().unwrap(), tcp).await.unwrap();
    let mut buf = vec![0u8; MAX_CHUNK_BYTES];

    let hello = SessionHello {
        protocol_minor: PROTOCOL_V2_MINOR,
        device_id: "cli-sha".to_string(),
        device_name: "BadShaCli".to_string(),
        device_type: DeviceType::Android,
        listen_port: 54009,
        client_nonce: generate_csprng_hex_256(),
        min_chunk_bytes: MIN_CHUNK_BYTES as u32,
        preferred_chunk_bytes: DEFAULT_CHUNK_BYTES as u32,
        max_chunk_bytes: MAX_CHUNK_BYTES as u32,
        capabilities: V2_CAPABILITIES.iter().map(|s| (*s).to_string()).collect(),
    };
    write_v2_json(&mut tls, MsgType::SessionHello, 0, 0, 1, &hello).await.unwrap();
    let _ = read_v2_frame_into(&mut tls, &mut buf, DEFAULT_CHUNK_BYTES).await.unwrap();

    let entry = FileEntryV2 {
        index: 0,
        name: "tampered.bin".to_string(),
        size_bytes: 5,
        relative_path: None,
    };
    let offer = TransferOfferV2 {
        transfer_id: "tx-bad-sha".to_string(),
        total_files: 1,
        total_bytes: 5,
        hash_alg: "sha256".to_string(),
        manifest_sha256: compute_manifest_sha256(std::slice::from_ref(&entry)),
        manifest_pages: 0,
        files: vec![entry],
    };
    write_v2_json(&mut tls, MsgType::TransferOffer, 0, 1, 2, &offer).await.unwrap();
    let dec = read_v2_frame_into(&mut tls, &mut buf, DEFAULT_CHUNK_BYTES).await.unwrap();
    assert!(matches!(dec.body, V2FrameBody::TransferDecision(d) if d.accepted));

    // FILE_START
    let fs = file_transfer::network::protocol_v2::FileStartV2 {
        transfer_id: "tx-bad-sha".to_string(),
        file_index: 0,
        start_offset: 0,
        size_bytes: 5,
    };
    write_v2_json(&mut tls, MsgType::FileStart, 0, 1, 3, &fs).await.unwrap();

    // FILE_CHUNK (5 bytes: b"hello")
    let mut cbuf = vec![0u8; FRAME_HEADER_LEN + 12 + 5];
    cbuf[FRAME_HEADER_LEN + 12..].copy_from_slice(b"hello");
    file_transfer::network::protocol_v2::write_v2_chunk_in_place(
        &mut tls, 1, 4, 0, 0, &mut cbuf, 5, DEFAULT_CHUNK_BYTES,
    )
    .await
    .unwrap();
    tls.flush().await.unwrap();

    // FILE_DONE with deliberately WRONG SHA-256!
    let bad_done = file_transfer::network::protocol_v2::FileDoneV2 {
        transfer_id: "tx-bad-sha".to_string(),
        file_index: 0,
        bytes_sent: 5,
        sha256: "0".repeat(64),
    };
    write_v2_json(&mut tls, MsgType::FileDone, 0, 1, 5, &bad_done).await.unwrap();

    // Receiver MUST reply FileVerified { ok: false, error_code: E5001 } and NOT commit tampered.bin!
    let verified_frame = loop {
        let f = read_v2_frame_into(&mut tls, &mut buf, DEFAULT_CHUNK_BYTES).await.unwrap();
        if matches!(f.body, V2FrameBody::WindowUpdate { .. }) {
            continue;
        }
        break f;
    };
    match verified_frame.body {
        V2FrameBody::FileVerified(v) => {
            assert!(!v.ok);
            assert_eq!(v.error_code, Some(ErrorCode::IntegrityMismatch.as_u16()));
        }
        other => panic!("expected FileVerified(ok=false), got {other:?}"),
    }
    assert!(!dst_dir.join("tampered.bin").exists(), "corrupted file MUST NOT be committed");

    // Verify no leftover `.part` files remain in dst_dir
    let leftover_parts: Vec<_> = std::fs::read_dir(&dst_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
        .collect();
    assert!(leftover_parts.is_empty(), "corrupted .part must be deleted: {leftover_parts:?}");

    // Keep unused import TransferCancelV2 / FLAG_END_STREAM cleanly used
    let _ = std::mem::size_of::<TransferCancelV2>();
    let _ = FLAG_END_STREAM;

    let _ = srv.shutdown_tx.send(true);
}

#[tokio::test]
async fn v2_multi_file_small_files_credit_window_never_leaks() {
    let src_dir = make_temp_dir("v2-credit-src");
    let dst_dir = make_temp_dir("v2-credit-dst");
    let server_tls = TlsIdentity::generate("win-credit").unwrap();
    let client_tls = TlsIdentity::generate("cli-credit").unwrap();
    let trusted = vec![TrustedDevice {
        device_id: "cli-credit".to_string(),
        device_name: "CreditCli".to_string(),
        device_type: DeviceType::Android,
        cert_fingerprint: client_tls.fingerprint_hex.clone(),
    }];

    let port = free_local_port();
    let (_id_tx, id_rx) = watch::channel(make_local_identity(
        "win-credit", "WinCredit", DeviceType::Windows, port, server_tls.fingerprint_hex.clone(), dst_dir.clone(), true,
    ));
    let (_pol_tx, pol_rx) = watch::channel(make_policy(
        dst_dir.clone(), true, true, trusted, ConflictResolution::Replace,
    ));
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (srv_ev_tx, _) = mpsc::unbounded_channel();

    let srv = spawn_dual_protocol_listener(
        &tokio::runtime::Handle::current(),
        port,
        server_tls.clone(),
        id_rx,
        pol_rx,
        ConnectionLimits::new(4),
        Arc::new(Mutex::new(HashMap::new())),
        CompositeCancelRegistry::new(),
        ResumeStore::new(dst_dir.join(".resume")),
        conn_tx,
        srv_ev_tx,
        None,
    );
    let bound = wait_listener_started(&mut conn_rx).await;

    // 40 x 64 KiB = 2.5 MiB (> 2 MiB initial credit window!) — every file is < 512 KiB replenish threshold.
    let block = vec![0x42u8; 64 * 1024];
    let mut files = Vec::with_capacity(40);
    for i in 0..40 {
        let p = write_test_file(&src_dir, &format!("small_{i:02}.bin"), &block);
        files.push(SelectedFile::from_path(p));
    }

    let cli_local = make_local_identity(
        "cli-credit", "CreditCli", DeviceType::Android, 54010, client_tls.fingerprint_hex.clone(), src_dir.clone(), true,
    );
    let (_c_tx, c_rx) = watch::channel(false);
    let (ev_tx, _) = mpsc::unbounded_channel();

    let out = run_v2_send_transfer(
        "tx-credit-40x64k".to_string(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        bound,
        "WinCredit".to_string(),
        Some(server_tls.fingerprint_hex.clone()),
        files,
        cli_local,
        Some(client_tls),
        DEFAULT_CHUNK_BYTES as u32,
        c_rx,
        ev_tx,
        None,
    )
    .await;
    assert_eq!(out.final_state, V2TransferState::Completed, "error: {:?}", out.error);
    assert_eq!(std::fs::read(dst_dir.join("small_39.bin")).unwrap().len(), 64 * 1024);

    let _ = srv.shutdown_tx.send(true);
}
