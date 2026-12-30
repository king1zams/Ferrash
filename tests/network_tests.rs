use file_transfer::config::PROTOCOL_VERSION;
use file_transfer::models::device::{ConnectionStatus, DeviceType};
use file_transfer::network::connection::{
    connect_and_handshake, handle_incoming_handshake, LocalIdentity,
};
use file_transfer::network::protocol::{
    is_compatible_protocol, read_frame, sanitize_device_name, validate_device_id, validate_message,
    write_frame, ProtocolMessage, FRAME_TAG_JSON, MAX_CONTROL_MESSAGE_BYTES,
};
use file_transfer::network::tls::TlsIdentity;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use tokio::net::TcpListener;

#[test]
fn protocol_validation_accepts_clean_values_and_rejects_bad_input() {
    assert!(is_compatible_protocol("1.0"));
    assert!(is_compatible_protocol("1.3"));
    assert!(!is_compatible_protocol("2.0"));
    assert!(!is_compatible_protocol(""));

    assert_eq!(
        sanitize_device_name("  Office-PC\r\n ").expect("valid name"),
        "Office-PC"
    );
    assert!(sanitize_device_name("   ").is_err());
    assert!(sanitize_device_name(&"a".repeat(65)).is_err());

    assert!(validate_device_id("win-device_01").is_ok());
    assert!(validate_device_id("bad id/path").is_err());
    assert!(validate_device_id("").is_err());

    let bad_hello = ProtocolMessage::Hello {
        device_id: "peer-1".to_string(),
        device_name: "Peer".to_string(),
        device_type: DeviceType::Android,
        protocol_version: "2.0".to_string(),
        listen_port: 53317,
        cert_fingerprint: None,
        capabilities: vec![],
    };
    assert!(validate_message(&bad_hello).is_err());
}

#[tokio::test]
async fn protocol_frame_roundtrip_and_size_limit_enforced() {
    let msg = ProtocolMessage::Hello {
        device_id: "peer-win-01".to_string(),
        device_name: "Workstation".to_string(),
        device_type: DeviceType::Windows,
        protocol_version: PROTOCOL_VERSION.to_string(),
        listen_port: 53317,
        cert_fingerprint: Some("ABCDEF12".to_string()),
        capabilities: vec!["tls_v1".to_string(), "handshake_v1".to_string()],
    };

    let mut buffer = Vec::new();
    write_frame(&mut buffer, &msg).await.expect("write frame");

    let mut cursor = Cursor::new(buffer);
    let decoded = read_frame(&mut cursor).await.expect("read frame");
    assert_eq!(decoded, msg);

    // Uji batas ukuran frame: header mengklaim lebih dari MAX_CONTROL_MESSAGE_BYTES
    let mut bad_header = [0u8; 5];
    bad_header[0] = FRAME_TAG_JSON;
    bad_header[1..5].copy_from_slice(&((MAX_CONTROL_MESSAGE_BYTES + 1) as u32).to_be_bytes());
    let mut bad_cursor = Cursor::new(bad_header.to_vec());
    assert!(read_frame(&mut bad_cursor).await.is_err());
}

#[tokio::test]
async fn tls_handshake_succeeds_and_pins_certificate_fingerprint() {
    let server_tls = TlsIdentity::generate("android-peer-02").expect("server tls");
    let expected_fp = server_tls.fingerprint_hex.clone();

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind ephemeral listener");
    let server_port = listener.local_addr().expect("local addr").port();

    let server_identity = LocalIdentity {
        device_id: "android-peer-02".to_string(),
        device_name: "Pixel-Android".to_string(),
        device_type: DeviceType::Android,
        listen_port: server_port,
        cert_fingerprint: expected_fp.clone(),
        receive_folder: PathBuf::from("."),
        receive_ready: true,
    };

    let acceptor = server_tls.acceptor.clone();
    let server_task = tokio::spawn(async move {
        // Terima 2 koneksi: pertama sukses, kedua uji mismatch pin gagal di TLS layer
        let (tcp, peer_addr) = listener.accept().await.expect("accept client 1");
        let tls = acceptor.accept(tcp).await.expect("tls accept 1");
        let res = handle_incoming_handshake(tls, peer_addr, &server_identity).await;

        let (tcp2, _) = listener.accept().await.expect("accept client 2");
        let _ = acceptor.accept(tcp2).await;
        res
    });

    let client_tls = TlsIdentity::generate("windows-host-01").expect("client tls");
    let client_identity = LocalIdentity {
        device_id: "windows-host-01".to_string(),
        device_name: "Desktop-Windows".to_string(),
        device_type: DeviceType::Windows,
        listen_port: 53317,
        cert_fingerprint: client_tls.fingerprint_hex,
        receive_folder: PathBuf::from("."),
        receive_ready: true,
    };

    // 1. Handshake pertama berhasil dan menangkap fingerprint peer
    let connected = connect_and_handshake(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        server_port,
        &client_identity,
        true,
        None,
    )
    .await
    .expect("TLS handshake should succeed");

    assert_eq!(connected.id, "android-peer-02");
    assert_eq!(connected.name, "Pixel-Android");
    assert_eq!(connected.device_type, DeviceType::Android);
    assert_eq!(connected.status, ConnectionStatus::Connected);
    assert_eq!(
        connected.cert_fingerprint.as_deref(),
        Some(expected_fp.as_str())
    );

    // 2. Jika pin fingerprint salah (simulasi MITM), koneksi TLS wajib ditolak!
    let mismatch_err = connect_and_handshake(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        server_port,
        &client_identity,
        true,
        Some("0000000000000000000000000000000000000000000000000000000000000000".to_string()),
    )
    .await
    .expect_err("wrong TLS fingerprint must be rejected");
    assert!(mismatch_err.to_lowercase().contains("tls") || mismatch_err.contains("mismatch"));

    let incoming_peer = server_task
        .await
        .expect("join server")
        .expect("server handshake ok")
        .expect("peer verified");
    assert_eq!(incoming_peer.id, "windows-host-01");
}

#[tokio::test]
async fn tls_handshake_rejects_connecting_to_self() {
    let tls = TlsIdentity::generate("same-device-uuid").expect("tls");
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind ephemeral listener");
    let server_port = listener.local_addr().expect("local addr").port();

    let same_identity = LocalIdentity {
        device_id: "same-device-uuid".to_string(),
        device_name: "My-PC".to_string(),
        device_type: DeviceType::Windows,
        listen_port: server_port,
        cert_fingerprint: tls.fingerprint_hex.clone(),
        receive_folder: PathBuf::from("."),
        receive_ready: true,
    };
    let server_id = same_identity.clone();
    let acceptor = tls.acceptor.clone();

    let server_task = tokio::spawn(async move {
        let (tcp, peer_addr) = listener.accept().await.expect("accept");
        let tls_stream = acceptor.accept(tcp).await.expect("tls accept");
        handle_incoming_handshake(tls_stream, peer_addr, &server_id).await
    });

    let result = connect_and_handshake(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        server_port,
        &same_identity,
        true,
        None,
    )
    .await;

    assert!(result.is_err());
    let _ = server_task.await;
}

#[tokio::test]
async fn tls_handshake_returns_clear_error_when_port_is_closed() {
    let probe = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind probe");
    let closed_port = probe.local_addr().expect("addr").port();
    drop(probe);

    let client_identity = LocalIdentity {
        device_id: "windows-host-01".to_string(),
        device_name: "Desktop-Windows".to_string(),
        device_type: DeviceType::Windows,
        listen_port: 53317,
        cert_fingerprint: "AABBCCDD".to_string(),
        receive_folder: PathBuf::from("."),
        receive_ready: true,
    };

    let err = connect_and_handshake(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        closed_port,
        &client_identity,
        true,
        None,
    )
    .await
    .expect_err("closed port must fail");

    assert!(
        err.to_lowercase().contains("refused") || err.to_lowercase().contains("could not connect"),
        "unexpected error message: {err}"
    );
}
