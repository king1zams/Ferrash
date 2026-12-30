//! Automated tests for Ferrash Smart Connection Diagnostics (Windows Rust).
//! Covers all 12 required diagnostic scenarios:
//! 1. Device not discovered
//! 2. Invalid destination address (invalid port, malformed IP, unscoped IPv6 link-local)
//! 3. Connection refused
//! 4. Connection timeout
//! 5. Network unreachable / Host unreachable
//! 6. TLS handshake failure (never misclassified as TCP)
//! 7. Certificate fingerprint mismatch (non-retryable)
//! 8. Invalid application handshake
//! 9. Receiver not ready
//! 10. IPv4 fallback after IPv6 failure
//! 11. Successful connection & read-only diagnostics
//! 12. Retryable vs non-retryable error policy

use file_transfer::config::AppLanguage;
use file_transfer::models::device::DeviceType;
use file_transfer::network::connection::{spawn_dual_protocol_listener, LocalIdentity};
use file_transfer::network::diagnostics::{
    classify_ferrash_error, classify_tcp_io_error, connect_and_handshake_with_diagnostics,
    parse_and_order_candidates, run_read_only_diagnostics, DiagnosticErrorCode, DiagnosticStage,
};
use file_transfer::network::errors::{ErrorCode, FerrashError};
use file_transfer::network::resume::ResumeStore;
use file_transfer::network::tls::TlsIdentity;
use file_transfer::network::v2_engine::{CompositeCancelRegistry, ConnectionLimits, ReceivePolicy};
use file_transfer::storage::file_manager::ConflictResolution;
use std::collections::HashMap;
use std::io::ErrorKind;
use std::sync::{Arc, Mutex};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

fn test_local_identity(id: &str, name: &str, port: u16, ready: bool) -> LocalIdentity {
    LocalIdentity {
        device_id: id.to_string(),
        device_name: name.to_string(),
        device_type: DeviceType::Windows,
        listen_port: port,
        cert_fingerprint: String::new(),
        receive_folder: std::env::temp_dir().join("ferrash-diag-test"),
        receive_ready: ready,
    }
}

fn ephemeral_tls_identity(id: &str) -> TlsIdentity {
    let dir = std::env::temp_dir().join(format!("ferrash-diag-tls-{id}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let res = TlsIdentity::load_or_generate(id, &dir).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    res
}

// 1. Device not discovered
#[tokio::test]
async fn diag_01_device_not_discovered() {
    let local = test_local_identity("diag-client-01", "WinClient", 53317, true);
    let diag = run_read_only_diagnostics(
        &[],
        53317,
        None,
        None,
        None,
        None,
        &local,
        None,
        AppLanguage::English,
    )
    .await;

    assert!(!diag.is_success());
    assert_eq!(diag.stage, DiagnosticStage::Discovery);
    assert_eq!(diag.error_code, DiagnosticErrorCode::DiscNotFound);
    assert!(!diag.is_retryable);
    assert!(!diag.checks.is_empty());
}

// 2. Invalid destination address (port, IPv4, IPv6, unscoped link-local fe80::)
#[test]
fn diag_02_invalid_destination_addresses_and_unscoped_v6() {
    let bad_port = parse_and_order_candidates(&["192.168.1.20".to_string()], 80);
    assert_eq!(bad_port.unwrap_err().0, DiagnosticErrorCode::AddrInvalidEndpoint);

    let bad_v4 = parse_and_order_candidates(&["999.999.1.1".to_string()], 53317);
    assert_eq!(bad_v4.unwrap_err().0, DiagnosticErrorCode::AddrIpv4Failed);

    let bad_v6 = parse_and_order_candidates(&["fe80::gggg".to_string()], 53317);
    assert_eq!(bad_v6.unwrap_err().0, DiagnosticErrorCode::AddrIpv6Failed);

    let unscoped_ll = parse_and_order_candidates(&["fe80::1a2b:3c4d:5e6f:7890".to_string()], 53317);
    assert_eq!(
        unscoped_ll.unwrap_err().0,
        DiagnosticErrorCode::AddrIpv6LinkLocalNoScope
    );

    // Scoped link-local retains scope ID cleanly
    let scoped = parse_and_order_candidates(&["fe80::1a2b:3c4d:5e6f:7890%4".to_string()], 53317)
        .expect("scoped fe80::%4 must be accepted");
    assert_eq!(scoped.len(), 1);
    assert_eq!(scoped[0].address_family, "IPv6");
}

// 3. Connection refused
#[tokio::test]
async fn diag_03_connection_refused() {
    // Bind and immediately drop a loopback port so connect returns ECONNREFUSED deterministically.
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = probe.local_addr().unwrap().port();
    drop(probe);

    let local = test_local_identity("diag-client-03", "WinClient", 53317, true);
    let res = connect_and_handshake_with_diagnostics(
        &["127.0.0.1".to_string()],
        closed_port,
        &local,
        true,
        Some("peer-closed".to_string()),
        Some("ClosedPeer".to_string()),
        None,
        None,
        AppLanguage::English,
    )
    .await;

    let diag = res.unwrap_err();
    assert_eq!(diag.stage, DiagnosticStage::TcpConnection);
    assert_eq!(diag.error_code, DiagnosticErrorCode::TcpRefused);
    assert!(diag.is_retryable);
    assert_eq!(diag.technical.destination_port, Some(closed_port));
}

// 4. Connection timeout & 5. Network unreachable classification
#[test]
fn diag_04_and_05_tcp_timeout_and_network_unreachable() {
    let timeout_err = std::io::Error::new(ErrorKind::TimedOut, "connection timed out");
    assert_eq!(classify_tcp_io_error(&timeout_err), DiagnosticErrorCode::TcpTimeout);

    let net_unreach = std::io::Error::new(ErrorKind::NetworkUnreachable, "network unreachable");
    assert_eq!(
        classify_tcp_io_error(&net_unreach),
        DiagnosticErrorCode::TcpNetUnreachable
    );

    let host_unreach = std::io::Error::new(ErrorKind::HostUnreachable, "host unreachable");
    assert_eq!(
        classify_tcp_io_error(&host_unreach),
        DiagnosticErrorCode::TcpHostUnreachable
    );

    let perm_denied = std::io::Error::new(ErrorKind::PermissionDenied, "firewall blocked");
    assert_eq!(
        classify_tcp_io_error(&perm_denied),
        DiagnosticErrorCode::TcpPermissionDenied
    );
}

// 6. TLS handshake failure (TCP succeeds, peer closes / sends non-TLS bytes -> MUST be TLS stage, NEVER TCP!)
#[tokio::test]
async fn diag_06_tls_handshake_failure_not_misclassified_as_tcp() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream.write_all(b"NOT_A_TLS_SERVER\r\n").await;
            let _ = stream.shutdown().await;
        }
    });

    let local = test_local_identity("diag-client-06", "WinClient", 53317, true);
    let err = connect_and_handshake_with_diagnostics(
        &["127.0.0.1".to_string()],
        port,
        &local,
        true,
        None,
        Some("PlainTcpPeer".to_string()),
        None,
        None,
        AppLanguage::English,
    )
    .await
    .unwrap_err();

    assert_eq!(err.stage, DiagnosticStage::TlsHandshake);
    assert_ne!(err.stage, DiagnosticStage::TcpConnection);
}

// 7. Certificate fingerprint mismatch (non-retryable security failure)
#[tokio::test]
async fn diag_07_certificate_fingerprint_mismatch() {
    let server_tls = ephemeral_tls_identity("diag-srv-07");
    let srv_local = test_local_identity("diag-srv-07", "Server07", 0, true);
    let (_id_tx, id_rx) = watch::channel(srv_local.clone());
    let policy = Arc::new(ReceivePolicy {
        receive_ready: true,
        auto_accept_enabled: false,
        trusted_devices: Vec::new(),
        receive_folder: srv_local.receive_folder.clone(),
        auto_accept_conflict_resolution: ConflictResolution::Rename,
        max_concurrent_transfers: 2,
    });
    let (_pol_tx, pol_rx) = watch::channel(policy);
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (tx_tx, _tx_rx) = mpsc::unbounded_channel();

    let handle = spawn_dual_protocol_listener(
        &tokio::runtime::Handle::current(),
        0,
        server_tls,
        id_rx,
        pol_rx,
        ConnectionLimits::new(2),
        Arc::new(Mutex::new(HashMap::new())),
        CompositeCancelRegistry::new(),
        ResumeStore::new(std::env::temp_dir().join("ferrash-diag-res-07")),
        conn_tx,
        tx_tx,
        None,
    );

    let bound_port = match conn_rx.recv().await.unwrap() {
        file_transfer::network::connection::ConnectionEvent::ListenerStarted { port } => port,
        other => panic!("Expected ListenerStarted, got {other:?}"),
    };

    let wrong_fp = "0".repeat(64);
    let client_local = test_local_identity("diag-cli-07", "Client07", 53318, true);
    let err = connect_and_handshake_with_diagnostics(
        &["127.0.0.1".to_string()],
        bound_port,
        &client_local,
        true,
        Some("diag-srv-07".to_string()),
        Some("Server07".to_string()),
        Some(wrong_fp),
        None,
        AppLanguage::English,
    )
    .await
    .unwrap_err();

    let _ = handle.shutdown_tx.send(true);
    assert_eq!(err.stage, DiagnosticStage::TlsHandshake);
    assert_eq!(err.error_code, DiagnosticErrorCode::TlsFingerprintMismatch);
    assert!(!err.is_retryable);
    assert!(err.error_code.auto_retry_backoff().is_none());
}

// 8. Invalid application handshake & 9. Receiver not ready
#[test]
fn diag_08_and_09_invalid_handshake_and_receiver_not_ready() {
    let malformed = FerrashError::new(ErrorCode::MalformedFrame, "invalid frame magic");
    assert_eq!(
        classify_ferrash_error(&malformed),
        DiagnosticErrorCode::HsInvalidMessage
    );
    assert_eq!(
        classify_ferrash_error(&malformed).stage(),
        DiagnosticStage::ApplicationHandshake
    );

    let unsupported = FerrashError::new(ErrorCode::UnsupportedVersion, "protocol v99");
    let unsupported_code = classify_ferrash_error(&unsupported);
    assert_eq!(unsupported_code, DiagnosticErrorCode::HsInvalidProtocolVersion);
    assert!(!unsupported_code.is_retryable());

    let paused = FerrashError::new(ErrorCode::ReceiverUnavailable, "receiver paused");
    let paused_code = classify_ferrash_error(&paused);
    assert_eq!(paused_code, DiagnosticErrorCode::TxReceiverNotReady);
    assert_eq!(paused_code.stage(), DiagnosticStage::TransferInitialization);
    assert!(!paused_code.is_retryable());
}

// 10. IPv4 fallback after IPv6 failure & 11. Successful connection + Read-only diagnostics
#[tokio::test]
async fn diag_10_and_11_ipv4_fallback_and_successful_diagnostics() {
    let server_tls = ephemeral_tls_identity("diag-srv-10");
    let srv_fp = server_tls.fingerprint_hex.clone();
    let srv_local = test_local_identity("diag-srv-10", "Server10", 0, true);
    let (_id_tx, id_rx) = watch::channel(srv_local.clone());
    let policy = Arc::new(ReceivePolicy {
        receive_ready: true,
        auto_accept_enabled: false,
        trusted_devices: Vec::new(),
        receive_folder: srv_local.receive_folder.clone(),
        auto_accept_conflict_resolution: ConflictResolution::Rename,
        max_concurrent_transfers: 2,
    });
    let (_pol_tx, pol_rx) = watch::channel(policy);
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (tx_tx, _tx_rx) = mpsc::unbounded_channel();

    let handle = spawn_dual_protocol_listener(
        &tokio::runtime::Handle::current(),
        0,
        server_tls,
        id_rx,
        pol_rx,
        ConnectionLimits::new(2),
        Arc::new(Mutex::new(HashMap::new())),
        CompositeCancelRegistry::new(),
        ResumeStore::new(std::env::temp_dir().join("ferrash-diag-res-10")),
        conn_tx,
        tx_tx,
        None,
    );

    let bound_port = match conn_rx.recv().await.unwrap() {
        file_transfer::network::connection::ConnectionEvent::ListenerStarted { port } => port,
        other => panic!("Expected ListenerStarted, got {other:?}"),
    };

    // Unscoped fe80:: + unreachable documentation IPv6 + valid IPv4 loopback -> MUST fall back to IPv4 and succeed!
    let candidates = vec![
        "fe80::dead:beef".to_string(),
        "127.0.0.1".to_string(),
    ];
    let client_local = test_local_identity("diag-cli-10", "Client10", 53319, true);
    let (dev, is_v2, ok_diag) = connect_and_handshake_with_diagnostics(
        &candidates,
        bound_port,
        &client_local,
        true,
        Some("diag-srv-10".to_string()),
        Some("Server10".to_string()),
        Some(srv_fp.clone()),
        None,
        AppLanguage::English,
    )
    .await
    .expect("Fallback to valid IPv4 candidate must succeed");

    assert!(is_v2);
    assert_eq!(dev.id, "diag-srv-10");
    assert_eq!(dev.ip_address, "127.0.0.1");
    assert!(ok_diag.is_success());
    assert_eq!(ok_diag.stage, DiagnosticStage::Ready);
    assert_eq!(ok_diag.error_code, DiagnosticErrorCode::Ok);

    // Run read-only diagnostics on ready receiver -> Ready / Ok
    let probe_ok = run_read_only_diagnostics(
        &["127.0.0.1".to_string()],
        bound_port,
        Some("diag-srv-10".to_string()),
        Some("Server10".to_string()),
        Some(true),
        Some(srv_fp.clone()),
        &client_local,
        None,
        AppLanguage::English,
    )
    .await;
    assert!(probe_ok.is_success());
    assert!(probe_ok.checks.iter().all(|c| c.passed));

    // Run read-only diagnostics when receiver advertised paused (ready=0) -> TxReceiverNotReady
    let probe_paused = run_read_only_diagnostics(
        &["127.0.0.1".to_string()],
        bound_port,
        Some("diag-srv-10".to_string()),
        Some("Server10".to_string()),
        Some(false),
        Some(srv_fp),
        &client_local,
        None,
        AppLanguage::Indonesian,
    )
    .await;
    assert_eq!(probe_paused.error_code, DiagnosticErrorCode::TxReceiverNotReady);
    assert_eq!(probe_paused.stage, DiagnosticStage::TransferInitialization);

    let _ = handle.shutdown_tx.send(true);
}

// 12. Retryable vs non-retryable error policy
#[test]
fn diag_12_retryable_vs_non_retryable_policy() {
    // Transient network errors may be retried with bounded backoff
    assert!(DiagnosticErrorCode::TcpTimeout.is_retryable());
    assert!(DiagnosticErrorCode::TcpTimeout.auto_retry_backoff().is_some());
    assert!(DiagnosticErrorCode::TcpRefused.is_retryable());
    assert!(DiagnosticErrorCode::TcpRefused.auto_retry_backoff().is_some());

    // Security, protocol mismatch, invalid address, and user rejection MUST NEVER auto-retry
    for non_retryable in [
        DiagnosticErrorCode::TlsFingerprintMismatch,
        DiagnosticErrorCode::TlsCertValidationFailed,
        DiagnosticErrorCode::HsInvalidProtocolVersion,
        DiagnosticErrorCode::HsAuthOrTrustFailed,
        DiagnosticErrorCode::TxRejected,
        DiagnosticErrorCode::TxReceiverNotReady,
        DiagnosticErrorCode::AddrInvalidEndpoint,
        DiagnosticErrorCode::AddrIpv6LinkLocalNoScope,
    ] {
        assert!(
            !non_retryable.is_retryable(),
            "{non_retryable:?} must NOT be retryable"
        );
        assert!(
            non_retryable.auto_retry_backoff().is_none(),
            "{non_retryable:?} must NEVER auto-retry"
        );
    }
}
