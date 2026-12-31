//! Round 2 security & reliability regression test suite (R2, R5, R6, R7, R8, R10, R11, R14).

use file_transfer::config::TrustedDevice;
use file_transfer::models::device::DeviceType;
use file_transfer::models::transfer::SelectedFile;
use file_transfer::network::connection::{
    spawn_dual_protocol_listener, ConnectionEvent, LocalIdentity,
};
use file_transfer::network::discovery::{
    is_allowed_discovery_ip, select_preferred_ip_from_slice,
};
use file_transfer::network::errors::ErrorCode;
use file_transfer::network::protocol::{write_frame, ProtocolMessage, TransferFileMeta};
use file_transfer::network::protocol_v2::{
    compute_manifest_sha256, paginate_manifest, read_v2_frame_into, write_v2_json,
    write_v2_window_update, FileEntryV2, MsgType, ResumeRequestV2, ResumeStatusV2, SessionAck,
    SessionHello, TransferDecisionV2, TransferOfferV2, V2FrameBody, ALPN_V2, DEFAULT_CHUNK_BYTES,
    MAX_CHUNK_BYTES, MIN_CHUNK_BYTES, PROTOCOL_V2_MINOR, V2_CAPABILITIES,
};
use file_transfer::network::receiver::{
    handle_incoming_transfer_with_watchdog, IncomingOfferPayload, V1WatchdogConfig,
};
use file_transfer::network::resume::{
    CompositeTransferKey, ResumeStore,
};
use file_transfer::network::sender::{run_send_transfer_with_identity, SendTransferRequest};
use file_transfer::network::tls::{
    build_tls_connector_with_alpn, ferrash_server_name, generate_csprng_hex_256, TlsIdentity,
};
use file_transfer::network::transfer::{IncomingApproval, TransferEvent};
use file_transfer::network::v2_engine::{
    run_v2_resume_file, run_v2_send_transfer, ClientResumeHandle, CompositeCancelRegistry,
    ConnectionLimits, ReceivePolicy,
};
use file_transfer::storage::file_manager::{
    validate_file_name, validate_manifest_paths_and_collisions, ConflictResolution,
};
use file_transfer::storage::win_security::available_disk_space;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use uuid::Uuid;

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ferrash-r2-{label}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn free_local_port() -> u16 {
    let listener = StdTcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn make_local_identity(
    id: &str,
    name: &str,
    port: u16,
    fp: String,
    recv_dir: PathBuf,
) -> LocalIdentity {
    LocalIdentity {
        device_id: id.to_string(),
        device_name: name.to_string(),
        device_type: DeviceType::Windows,
        listen_port: port,
        cert_fingerprint: fp,
        receive_folder: recv_dir,
        receive_ready: true,
    }
}

fn make_policy(recv_dir: PathBuf, auto_accept: bool, trusted: Vec<TrustedDevice>) -> Arc<ReceivePolicy> {
    Arc::new(ReceivePolicy {
        receive_ready: true,
        auto_accept_enabled: auto_accept,
        auto_accept_conflict_resolution: ConflictResolution::Rename,
        receive_folder: recv_dir,
        trusted_devices: trusted,
        max_concurrent_transfers: 4,
    })
}

async fn wait_listener_started(conn_rx: &mut mpsc::UnboundedReceiver<ConnectionEvent>) -> u16 {
    loop {
        match timeout(Duration::from_secs(3), conn_rx.recv())
            .await
            .expect("listener timeout")
            .expect("channel closed")
        {
            ConnectionEvent::ListenerStarted { port } => return port,
            _ => continue,
        }
    }
}

// ============================================================================
// R2 + R14: Receive v1 & v2 end-to-end + F4 UNVERIFIED dialog check
// ============================================================================

#[tokio::test]
async fn r2_and_r14_receive_v1_and_v2_end_to_end_and_unverified_f4_dialog() {
    let dir = make_temp_dir("r2-e2e");
    let recv_dir = dir.join("recv");
    std::fs::create_dir_all(&recv_dir).unwrap();
    assert!(available_disk_space(&recv_dir).expect("disk space query must work") > 0);

    let srv_tls = TlsIdentity::generate("srv-r2").unwrap();
    let port = free_local_port();
    let (_id_tx, id_rx) = watch::channel(make_local_identity(
        "srv-r2",
        "SrvR2",
        port,
        srv_tls.fingerprint_hex.clone(),
        recv_dir.clone(),
    ));
    let (_pol_tx, pol_rx) = watch::channel(make_policy(recv_dir.clone(), false, vec![]));
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (tx_tx, mut tx_rx) = mpsc::unbounded_channel();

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
        tx_tx,
        None,
    );
    let bound = wait_listener_started(&mut conn_rx).await;

    // 1. Legacy v1 transfer WITHOUT client cert -> UI MUST display "UNVERIFIED" (F4) & complete end-to-end!
    let src_v1 = dir.join("v1-sample.txt");
    let payload_v1 = b"Ferrash R2 v1 end-to-end verified payload";
    std::fs::write(&src_v1, payload_v1).unwrap();

    let recv_dir_c = recv_dir.clone();
    let saw_unverified = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_unverified_c = saw_unverified.clone();
    let approver = tokio::spawn(async move {
        let mut approved = 0usize;
        while approved < 2 {
            match timeout(Duration::from_secs(5), tx_rx.recv()).await {
                Ok(Some(TransferEvent::IncomingOffer(handle))) => {
                    if handle.request.id == "tx-r2-v1" {
                        assert_eq!(
                            handle.request.sender_fingerprint, "UNVERIFIED",
                            "unauthenticated v1 sender must display UNVERIFIED (F4)"
                        );
                        saw_unverified_c.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    let _ = handle.decision_tx.send(IncomingApproval {
                        accepted: true,
                        conflict_resolution: ConflictResolution::Rename,
                        save_dir: recv_dir_c.clone(),
                        reason: None,
                    });
                    approved += 1;
                }
                Ok(Some(_)) => continue,
                _ => break,
            }
        }
    });

    let cli_local = make_local_identity(
        "cli-r2-unauth",
        "CliR2",
        54100,
        "F".repeat(64), // spoofed JSON fingerprint claim with NO client cert
        dir.clone(),
    );
    let (_c1_tx, c1_rx) = watch::channel(false);
    let (s1_tx, mut s1_rx) = mpsc::unbounded_channel();
    run_send_transfer_with_identity(
        SendTransferRequest {
            transfer_id: "tx-r2-v1".to_string(),
            target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            target_port: bound,
            target_name: "SrvR2".to_string(),
            expected_fingerprint: Some(srv_tls.fingerprint_hex.clone()),
            files: vec![SelectedFile::from_path(src_v1)],
            local: cli_local.clone(),
        },
        None, // NO client cert -> unauthenticated
        c1_rx,
        s1_tx,
        None,
    )
    .await;

    let mut v1_ok = false;
    while let Ok(ev) = s1_rx.try_recv() {
        if matches!(ev, TransferEvent::Completed { .. }) {
            v1_ok = true;
        }
    }
    assert!(v1_ok, "v1 receive end-to-end must succeed");
    assert!(saw_unverified.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(std::fs::read(recv_dir.join("v1-sample.txt")).unwrap(), payload_v1);

    // 2. Protocol v2 transfer end-to-end
    let cli_tls = TlsIdentity::generate("cli-r2-v2").unwrap();
    let src_v2 = dir.join("v2-sample.bin");
    let payload_v2 = vec![0x5Au8; 150 * 1024];
    std::fs::write(&src_v2, &payload_v2).unwrap();
    let (_c2_tx, c2_rx) = watch::channel(false);
    let (s2_tx, _s2_rx) = mpsc::unbounded_channel();
    let out = run_v2_send_transfer(
        "tx-r2-v2".to_string(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        bound,
        "SrvR2".to_string(),
        Some(srv_tls.fingerprint_hex.clone()),
        vec![SelectedFile::from_path(src_v2)],
        make_local_identity("cli-r2-v2", "CliV2", 54101, cli_tls.fingerprint_hex.clone(), dir.clone()),
        Some(cli_tls),
        DEFAULT_CHUNK_BYTES as u32,
        c2_rx,
        s2_tx,
        None,
    )
    .await;
    assert!(out.error.is_none(), "v2 transfer failed: {:?}", out.error);
    assert_eq!(std::fs::read(recv_dir.join("v2-sample.bin")).unwrap(), payload_v2);

    let _ = approver.await;
    let _ = srv.shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// R5: Incoming v2 resume acquires active_transfer permit & reserves only remaining bytes
// ============================================================================

#[tokio::test]
async fn r5_v2_resume_enforces_active_transfer_permit_and_remaining_bytes_reservation() {
    let dir = make_temp_dir("r5-resume-limits");
    let recv_dir = dir.join("recv");
    std::fs::create_dir_all(&recv_dir).unwrap();
    let resume_store = ResumeStore::new(dir.join(".resume"));

    let srv_tls = TlsIdentity::generate("srv-r5").unwrap();
    let cli_tls = TlsIdentity::generate("cli-r5").unwrap();
    let port = free_local_port();

    let src_path = dir.join("partial-test.bin");
    // 10 MiB total: 8 MiB prefix already written on disk, only 2 MiB remaining unwritten.
    let full_size: usize = 10 * 1024 * 1024;
    let prefix_size: usize = 8 * 1024 * 1024;
    let full_data = vec![0xABu8; full_size];
    std::fs::write(&src_path, &full_data).unwrap();
    let entry = FileEntryV2 {
        index: 0,
        name: "partial-test.bin".to_string(),
        size_bytes: full_data.len() as u64,
        relative_path: None,
    };
    let manifest_sha = compute_manifest_sha256(std::slice::from_ref(&entry));
    let part_path = recv_dir.join(format!(".ferrash-{}.part", Uuid::new_v4()));
    std::fs::write(&part_path, &full_data[..prefix_size]).unwrap();

    let key = CompositeTransferKey::new(&cli_tls.fingerprint_hex, "tx-r5-resume");
    let rec = resume_store
        .create_session(
            &key,
            manifest_sha.clone(),
            recv_dir.clone(),
            ConflictResolution::Rename,
            std::slice::from_ref(&entry),
            std::slice::from_ref(&part_path),
        )
        .expect("create resume session");

    // Configure ConnectionLimits with max_active_transfers = 1
    let limits = ConnectionLimits::new(1);
    let (_id_tx, id_rx) = watch::channel(make_local_identity(
        "srv-r5",
        "SrvR5",
        port,
        srv_tls.fingerprint_hex.clone(),
        recv_dir.clone(),
    ));
    let (_pol_tx, pol_rx) = watch::channel(make_policy(recv_dir.clone(), true, vec![]));
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (tx_tx, _tx_rx) = mpsc::unbounded_channel();

    let srv = spawn_dual_protocol_listener(
        &tokio::runtime::Handle::current(),
        port,
        srv_tls.clone(),
        id_rx,
        pol_rx,
        limits.clone(),
        Arc::new(Mutex::new(HashMap::new())),
        CompositeCancelRegistry::new(),
        resume_store.clone(),
        conn_tx,
        tx_tx,
        None,
    );
    let bound = wait_listener_started(&mut conn_rx).await;

    let handle = ClientResumeHandle {
        transfer_id: "tx-r5-resume".to_string(),
        resume_token: rec.resume_token.clone(),
        manifest_sha256: manifest_sha,
        target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        target_port: bound,
        target_name: "SrvR5".to_string(),
        expected_fingerprint: Some(srv_tls.fingerprint_hex.clone()),
        files: vec![(SelectedFile::from_path(src_path), entry)],
    };

    // 1. Occupy the sole active transfer permit -> incoming resume MUST be rejected (E3001 ReceiverUnavailable)!
    let held_permit = limits
        .try_acquire_active_transfer()
        .expect("acquire sole active transfer slot");
    let (_c1_tx, c1_rx) = watch::channel(false);
    let (ev1_tx, _ev1_rx) = mpsc::unbounded_channel();
    let blocked = run_v2_resume_file(
        &handle,
        0,
        make_local_identity("cli-r5", "CliR5", 54102, cli_tls.fingerprint_hex.clone(), dir.clone()),
        Some(cli_tls.clone()),
        DEFAULT_CHUNK_BYTES as u32,
        c1_rx,
        ev1_tx,
        None,
    )
    .await;
    assert_eq!(
        blocked.error.as_ref().map(|e| e.code),
        Some(ErrorCode::ReceiverUnavailable),
        "resume must respect active_transfer concurrency cap"
    );

    // 2. Release active permit, hold a concurrent disk reservation leaving 6 MiB headroom:
    //    comfortably >= 2 MiB remaining unwritten bytes (resilient to OS temp I/O),
    //    and strictly < 10 MiB full size (proving no double-counting of written 8 MiB prefix)!
    drop(held_permit);
    let free_now = available_disk_space(&recv_dir).unwrap();
    let safety = file_transfer::storage::file_manager::DISK_SPACE_SAFETY_MARGIN_BYTES;
    let remaining_only = (full_size - prefix_size) as u64;
    if free_now > safety + 12 * 1024 * 1024 {
        let reserve_target = free_now - safety - 6 * 1024 * 1024;
        let _concurrent_disk_guard = limits
            .try_reserve_disk_space(&recv_dir, reserve_target)
            .expect("concurrent transfer reservation");
        assert!(
            limits.check_disk_space_with_reservations(&recv_dir, full_size as u64).is_err(),
            "full 10 MiB would over-reject if 8 MiB prefix were double-counted"
        );
        assert!(
            limits.check_disk_space_with_reservations(&recv_dir, remaining_only).is_ok(),
            "remaining 2 MiB must fit alongside concurrent reservation"
        );

        let (_c2_tx, c2_rx) = watch::channel(false);
        let (ev2_tx, _ev2_rx) = mpsc::unbounded_channel();
        let resumed = run_v2_resume_file(
            &handle,
            0,
            make_local_identity("cli-r5", "CliR5", 54102, cli_tls.fingerprint_hex.clone(), dir.clone()),
            Some(cli_tls),
            DEFAULT_CHUNK_BYTES as u32,
            c2_rx,
            ev2_tx,
            None,
        )
        .await;
        assert!(
            resumed.error.is_none(),
            "resume should succeed reserving only remaining unwritten bytes, got {:?}",
            resumed.error
        );
        assert_eq!(std::fs::read(recv_dir.join("partial-test.bin")).unwrap(), full_data);
    }

    let _ = srv.shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// R6: v1 slow-drip watchdog aborts stalled drip & lets normal v1 finish
// ============================================================================

#[tokio::test]
async fn r6_v1_slow_drip_aborted_by_watchdog_and_normal_v1_completes() {
    let dir = make_temp_dir("r6-v1-drip");
    let recv_dir = dir.join("recv");
    std::fs::create_dir_all(&recv_dir).unwrap();

    let watchdog = V1WatchdogConfig {
        progress_window: Duration::from_millis(350),
        min_bytes_per_window: 16 * 1024,
    };

    // 1. Slow-drip attacker sends 256 bytes every 120ms (< 16 KiB per 350ms window) -> MUST fail!
    let (mut client_drip, server_drip) = tokio::io::duplex(64 * 1024);
    let offer_drip = IncomingOfferPayload {
        transfer_id: "tx-v1-drip".to_string(),
        sender_id: "drip-peer".to_string(),
        sender_name: "Dripper".to_string(),
        sender_type: DeviceType::Android,
        sender_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 55500),
        sender_fingerprint: None,
        authenticated_fingerprint: None,
        files: vec![TransferFileMeta {
            name: "slow.bin".to_string(),
            size_bytes: 64 * 1024,
            relative_path: None,
        }],
    };
    let (_cancel_tx, cancel_rx) = watch::channel(false);
    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
    let recv_dir_c = recv_dir.clone();
    let srv_task = tokio::spawn(async move {
        handle_incoming_transfer_with_watchdog(
            server_drip,
            offer_drip,
            recv_dir_c,
            true,
            None,
            None,
            watchdog,
            cancel_rx,
            ev_tx,
            None,
        )
        .await;
    });

    // Approve offer
    let handle = match timeout(Duration::from_secs(2), ev_rx.recv()).await.unwrap().unwrap() {
        TransferEvent::IncomingOffer(h) => h,
        _ => panic!("expected IncomingOffer"),
    };
    let _ = handle.decision_tx.send(IncomingApproval {
        accepted: true,
        conflict_resolution: ConflictResolution::Rename,
        save_dir: recv_dir.clone(),
        reason: None,
    });

    // Read TransferDecision then drip tiny chunks
    let mut tmp = [0u8; 256];
    let _ = file_transfer::network::protocol::read_wire_frame(&mut client_drip).await;
    write_frame(
        &mut client_drip,
        &ProtocolMessage::FileStart {
            transfer_id: "tx-v1-drip".to_string(),
            file_index: 0,
            file_name: "slow.bin".to_string(),
            size_bytes: 64 * 1024,
        },
    )
    .await
    .unwrap();
    for _ in 0..8 {
        tokio::time::sleep(Duration::from_millis(120)).await;
        // Raw v1 chunk frame: tag 0x02 + u32 len + bytes
        let mut frame = Vec::with_capacity(5 + tmp.len());
        frame.push(0x02);
        frame.extend_from_slice(&(tmp.len() as u32).to_be_bytes());
        frame.extend_from_slice(&tmp);
        if client_drip.write_all(&frame).await.is_err() {
            break;
        }
        tmp[0] = tmp[0].wrapping_add(1);
    }

    let _ = timeout(Duration::from_secs(3), srv_task).await;
    let mut saw_failed = false;
    while let Ok(ev) = ev_rx.try_recv() {
        if let TransferEvent::Failed { error, .. } = ev {
            assert!(
                error.to_lowercase().contains("stalled") || error.to_lowercase().contains("timed out"),
                "unexpected drip failure reason: {error}"
            );
            saw_failed = true;
        }
    }
    assert!(saw_failed, "v1 slow-drip must be aborted by progress watchdog");
    assert!(!recv_dir.join("slow.bin").exists());

    // 2. Normal steady v1 transfer completes cleanly under the exact same watchdog!
    let (mut client_ok, server_ok) = tokio::io::duplex(256 * 1024);
    let data = vec![0x33u8; 48 * 1024];
    let sha = format!("{:x}", Sha256::digest(&data));
    let offer_ok = IncomingOfferPayload {
        transfer_id: "tx-v1-ok".to_string(),
        sender_id: "ok-peer".to_string(),
        sender_name: "SteadySender".to_string(),
        sender_type: DeviceType::Android,
        sender_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 55501),
        sender_fingerprint: None,
        authenticated_fingerprint: None,
        files: vec![TransferFileMeta {
            name: "steady.bin".to_string(),
            size_bytes: data.len() as u64,
            relative_path: None,
        }],
    };
    let (_c2_tx, c2_rx) = watch::channel(false);
    let (ev2_tx, mut ev2_rx) = mpsc::unbounded_channel();
    let recv_dir_c2 = recv_dir.clone();
    let srv_ok_task = tokio::spawn(async move {
        handle_incoming_transfer_with_watchdog(
            server_ok,
            offer_ok,
            recv_dir_c2,
            true,
            None,
            None,
            watchdog,
            c2_rx,
            ev2_tx,
            None,
        )
        .await;
    });
    let h2 = match timeout(Duration::from_secs(2), ev2_rx.recv()).await.unwrap().unwrap() {
        TransferEvent::IncomingOffer(h) => h,
        _ => panic!("expected IncomingOffer"),
    };
    let _ = h2.decision_tx.send(IncomingApproval {
        accepted: true,
        conflict_resolution: ConflictResolution::Rename,
        save_dir: recv_dir.clone(),
        reason: None,
    });
    let _ = file_transfer::network::protocol::read_wire_frame(&mut client_ok).await;
    write_frame(
        &mut client_ok,
        &ProtocolMessage::FileStart {
            transfer_id: "tx-v1-ok".to_string(),
            file_index: 0,
            file_name: "steady.bin".to_string(),
            size_bytes: data.len() as u64,
        },
    )
    .await
    .unwrap();
    for chunk in data.chunks(16 * 1024) {
        let mut frame = Vec::with_capacity(5 + chunk.len());
        frame.push(0x02);
        frame.extend_from_slice(&(chunk.len() as u32).to_be_bytes());
        frame.extend_from_slice(chunk);
        client_ok.write_all(&frame).await.unwrap();
    }
    write_frame(
        &mut client_ok,
        &ProtocolMessage::FileDone {
            transfer_id: "tx-v1-ok".to_string(),
            file_index: 0,
            sha256: sha,
        },
    )
    .await
    .unwrap();
    let _ = file_transfer::network::protocol::read_wire_frame(&mut client_ok).await;
    write_frame(
        &mut client_ok,
        &ProtocolMessage::TransferComplete {
            transfer_id: "tx-v1-ok".to_string(),
        },
    )
    .await
    .unwrap();
    srv_ok_task.await.unwrap();
    assert_eq!(std::fs::read(recv_dir.join("steady.bin")).unwrap(), data);

    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// R7: Rust ResumeStore binds record.save_dir & temp_part_path to configured receive folder
// ============================================================================

#[test]
fn r7_tampered_resume_save_dir_outside_configured_receive_root_rejected_safely() {
    let dir = make_temp_dir("r7-root-bind");
    let approved_recv = dir.join("approved_receive");
    let outside_dir = dir.join("outside_victim");
    std::fs::create_dir_all(&approved_recv).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    let outside_part = outside_dir.join(format!(".ferrash-{}.part", Uuid::new_v4()));
    let victim_payload = b"DO-NOT-TOUCH-OR-COMMIT-OUTSIDE";
    std::fs::write(&outside_part, victim_payload).unwrap();

    let store = ResumeStore::new(dir.join(".resume"));
    let key = CompositeTransferKey::new("A".repeat(64), "tx-r7-tamper");
    let entry = FileEntryV2 {
        index: 0,
        name: "evil.txt".to_string(),
        size_bytes: 100,
        relative_path: None,
    };
    let manifest_sha = compute_manifest_sha256(std::slice::from_ref(&entry));
    let rec = store
        .create_session(
            &key,
            manifest_sha.clone(),
            outside_dir.clone(),
            ConflictResolution::Replace,
            std::slice::from_ref(&entry),
            std::slice::from_ref(&outside_part),
        )
        .unwrap();

    // Validating against user's configured `approved_recv` MUST reject tampered `save_dir`!
    let err = store
        .validate_and_hash_partial_in_root(
            &key,
            &rec.resume_token,
            &manifest_sha,
            0,
            100,
            false,
            &approved_recv,
        )
        .err()
        .expect("resume record pointing outside configured receive folder must be rejected");
    assert_eq!(err.code, ErrorCode::ResumeManifestMismatch);
    assert_eq!(
        std::fs::read(&outside_part).unwrap(),
        victim_payload,
        "rejected tampered record must NOT delete files outside configured receive root"
    );

    // Legitimate resume inside `approved_recv` succeeds cleanly!
    let legit_part = approved_recv.join(format!(".ferrash-{}.part", Uuid::new_v4()));
    std::fs::write(&legit_part, b"valid-prefix-data").unwrap();
    let legit_key = CompositeTransferKey::new("B".repeat(64), "tx-r7-legit");
    let legit_rec = store
        .create_session(
            &legit_key,
            manifest_sha.clone(),
            approved_recv.clone(),
            ConflictResolution::Rename,
            std::slice::from_ref(&entry),
            std::slice::from_ref(&legit_part),
        )
        .unwrap();
    let verified = store
        .validate_and_hash_partial_in_root(
            &legit_key,
            &legit_rec.resume_token,
            &manifest_sha,
            0,
            100,
            false,
            &approved_recv,
        )
        .expect("legitimate resume inside configured receive folder must succeed");
    assert_eq!(verified.resume_offset, 17);

    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// R8: Full Unicode NFC (non-Latin-1) + Platform-aware absolute path pre-check
// ============================================================================

#[test]
fn r8_full_unicode_nfc_non_latin1_collisions_platform_abs_path_and_indonesian_battery() {
    let dir = make_temp_dir("r8-unicode");

    // 1. Non-Latin-1 NFC vs NFD collisions MUST all be caught (Greek, Cyrillic, Vietnamese, Hangul)
    let non_latin1_pairs = [
        // Greek alpha with tonos: U+03AC vs U+03B1 + U+0301
        ("\u{03AC}lpha.txt", "\u{03B1}\u{0301}lpha.txt"),
        // Cyrillic short I: U+0439 vs U+0438 + U+0306
        ("фа\u{0439}л.txt", "фа\u{0438}\u{0306}л.txt"),
        // Vietnamese e with circumflex and dot below: U+1EC7 vs e + U+0302 + U+0323
        ("vi\u{1EC7}t.pdf", "vie\u{0302}\u{0323}t.pdf"),
        // Korean Hangul syllable 한 (U+D55C) vs Jamo ㅎ+ㅏ+ㄴ (U+1112 U+1161 U+11AB)
        ("\u{D55C}글.txt", "\u{1112}\u{1161}\u{11AB}글.txt"),
    ];
    for (nfc, nfd) in non_latin1_pairs {
        assert!(
            validate_manifest_paths_and_collisions(
                &dir,
                &[(nfc.to_string(), None), (nfd.to_string(), None)]
            )
            .is_err(),
            "non-Latin-1 NFC/NFD pair ({nfc:?} vs {nfd:?}) must collide"
        );
    }

    // 2. Legitimate Indonesian & international Unicode names MUST be accepted
    for good in [
        "Laporan Keuangan (Final) 2026.pdf",
        "Foto Liburan - Bali & Yogyakarta!.jpg",
        "Catatan_Rapat_Kamis_#12.docx",
        "Документ_№1.docx",
        "会議メモ_2026年.txt",
        "Tiếng Việt có dấu.pdf",
        "한국어_문서.txt",
    ] {
        assert!(
            validate_file_name(good).is_ok(),
            "legitimate name '{good}' must be accepted"
        );
    }

    // 3. Platform-aware absolute destination path length check (not blind 240-char relative cap!)
    #[cfg(not(windows))]
    {
        // On Unix, a deep 300-char legitimate folder inside a normal root fits well inside PATH_MAX (4000 B)
        let deep_rel = format!(
            "{}/{}/{}/{}/{}/laporan.pdf",
            "folder_kerja_tahunan_2026_bagian_a".repeat(2),
            "departemen_keuangan_dan_operasional".repeat(2),
            "arsip_dokumen_resmi_triwulan_empat".repeat(2),
            "lampiran_audit_internal_final_v2".repeat(2),
            "dokumen_pendukung"
        );
        assert!(deep_rel.chars().count() > 240);
        assert!(
            validate_manifest_paths_and_collisions(
                &dir,
                &[("laporan.pdf".to_string(), Some(deep_rel))]
            )
            .is_ok(),
            "deep legitimate folder > 240 chars fitting Unix PATH_MAX must be accepted"
        );
    }
    #[cfg(windows)]
    {
        // On Windows, test against a short synthetic root `C:\R` where a 245-char relative path
        // fits final_utf16 (4+1+245 = 250 <= 258) AND staging_utf16 (parent ~180 + 50 <= 258) -> ACCEPTED!
        let short_root = PathBuf::from(r"C:\R");
        let leaf = "a_very_descriptive_legitimate_document_name_final_2026_v12_signed_copy_verified_ok.pdf";
        let deep_fitting_rel = format!(
            "{}/{}/{}/{leaf}",
            "sub_dir_one_0123456789012345678901234567890123456789",
            "sub_dir_two_0123456789012345678901234567890123456789",
            "sub_dir_thr_0123456789012345678901234567890123456789",
        );
        assert!(
            deep_fitting_rel.chars().count() > 240,
            "test rel len = {}",
            deep_fitting_rel.chars().count()
        );
        assert!(
            validate_manifest_paths_and_collisions(
                &short_root,
                &[(leaf.to_string(), Some(deep_fitting_rel.clone()))]
            )
            .is_ok(),
            "deep folder > 240 chars whose Windows absolute path fits MAX_PATH must be accepted"
        );

        // Same relative path inside a long receive directory exceeds MAX_PATH -> MUST be rejected pre-approval!
        let long_root = PathBuf::from(r"C:\Users\Administrator\Documents\VeryLongCompanyArchiveDirectory");
        assert!(
            validate_manifest_paths_and_collisions(
                &long_root,
                &[(leaf.to_string(), Some(deep_fitting_rel))]
            )
            .is_err(),
            "path exceeding Windows MAX_PATH must be rejected pre-approval"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// R10 + R14: Client rejects in_reply_to mismatch & non-monotonic server msg_id;
//            Server rejects RESUME_STATUS in_reply_to mismatch while allowing omitted field
// ============================================================================

#[tokio::test]
async fn r10_client_rejects_in_reply_to_mismatch_and_non_monotonic_server_msg_id() {
    let dir = make_temp_dir("r10-client-checks");
    let sample = dir.join("tiny.txt");
    std::fs::write(&sample, b"hello r10").unwrap();

    // Helper: spin up raw mock TLS v2 server that sends custom SESSION_ACK + TRANSFER_DECISION
    async fn run_mock_server(
        srv_tls: TlsIdentity,
        bad_in_reply_to: bool,
        non_monotonic_decision: bool,
    ) -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = srv_tls.acceptor.clone();
        tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut buf = vec![0u8; 64 * 1024];
                    if let Ok(hello_frame) = read_v2_frame_into(&mut tls, &mut buf, DEFAULT_CHUNK_BYTES).await {
                        let ack = SessionAck {
                            in_reply_to: if bad_in_reply_to {
                                hello_frame.header.msg_id + 99
                            } else {
                                hello_frame.header.msg_id
                            },
                            protocol_minor: PROTOCOL_V2_MINOR,
                            accepted: true,
                            device_id: "mock-srv".to_string(),
                            device_name: "MockSrv".to_string(),
                            device_type: DeviceType::Windows,
                            server_nonce: generate_csprng_hex_256(),
                            session_id: "sess-1".to_string(),
                            negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES as u32,
                            receive_ready: true,
                            capabilities: V2_CAPABILITIES.iter().map(|s| (*s).to_string()).collect(),
                            error_code: None,
                            reason: None,
                        };
                        let _ = write_v2_json(&mut tls, MsgType::SessionAck, 0, 0, 5, &ack).await;
                        if !bad_in_reply_to {
                            if let Ok(offer_frame) =
                                read_v2_frame_into(&mut tls, &mut buf, DEFAULT_CHUNK_BYTES).await
                            {
                                if let V2FrameBody::TransferOffer(off) = offer_frame.body {
                                    let dec = TransferDecisionV2 {
                                        transfer_id: off.transfer_id,
                                        accepted: true,
                                        initial_window_bytes: 256 * 1024,
                                        max_in_flight_files: 1,
                                        resume_token: None,
                                        resume_expires_unix: None,
                                        error_code: None,
                                        reason: None,
                                    };
                                    // Replay msg_id = 5 (non-monotonic!)
                                    let dec_msg_id = if non_monotonic_decision { 5 } else { 6 };
                                    let _ = write_v2_json(
                                        &mut tls,
                                        MsgType::TransferDecision,
                                        0,
                                        1,
                                        dec_msg_id,
                                        &dec,
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                }
            }
        });
        port
    }

    let srv_tls = TlsIdentity::generate("mock-srv").unwrap();
    let cli_tls = TlsIdentity::generate("mock-cli").unwrap();

    // Case 1: SESSION_ACK in_reply_to mismatch -> MUST be rejected with UnexpectedMessage
    let port1 = run_mock_server(srv_tls.clone(), true, false).await;
    let (_c1_tx, c1_rx) = watch::channel(false);
    let (e1_tx, _e1_rx) = mpsc::unbounded_channel();
    let out1 = run_v2_send_transfer(
        "tx-r10-1".to_string(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        port1,
        "MockSrv".to_string(),
        Some(srv_tls.fingerprint_hex.clone()),
        vec![SelectedFile::from_path(sample.clone())],
        make_local_identity("mock-cli", "MockCli", 54110, cli_tls.fingerprint_hex.clone(), dir.clone()),
        Some(cli_tls.clone()),
        DEFAULT_CHUNK_BYTES as u32,
        c1_rx,
        e1_tx,
        None,
    )
    .await;
    assert_eq!(
        out1.error.as_ref().map(|e| e.code),
        Some(ErrorCode::UnexpectedMessage),
        "client must reject SESSION_ACK in_reply_to mismatch"
    );

    // Case 2: Non-monotonic server msg_id on TRANSFER_DECISION (5 then 5) -> MUST be rejected!
    let port2 = run_mock_server(srv_tls.clone(), false, true).await;
    let (_c2_tx, c2_rx) = watch::channel(false);
    let (e2_tx, _e2_rx) = mpsc::unbounded_channel();
    let out2 = run_v2_send_transfer(
        "tx-r10-2".to_string(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        port2,
        "MockSrv".to_string(),
        Some(srv_tls.fingerprint_hex.clone()),
        vec![SelectedFile::from_path(sample)],
        make_local_identity("mock-cli", "MockCli", 54110, cli_tls.fingerprint_hex.clone(), dir.clone()),
        Some(cli_tls),
        DEFAULT_CHUNK_BYTES as u32,
        c2_rx,
        e2_tx,
        None,
    )
    .await;
    assert_eq!(
        out2.error.as_ref().map(|e| e.code),
        Some(ErrorCode::MalformedFrame),
        "client must reject non-monotonic server msg_id"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn r10_server_rejects_resume_status_in_reply_to_mismatch() {
    let dir = make_temp_dir("r10-resume-reply");
    let recv_dir = dir.join("recv");
    std::fs::create_dir_all(&recv_dir).unwrap();
    let store = ResumeStore::new(dir.join(".resume"));

    let srv_tls = TlsIdentity::generate("srv-r10-res").unwrap();
    let cli_tls = TlsIdentity::generate("cli-r10-res").unwrap();
    let port = free_local_port();

    let entry = FileEntryV2 {
        index: 0,
        name: "f.bin".to_string(),
        size_bytes: 1024,
        relative_path: None,
    };
    let manifest_sha = compute_manifest_sha256(std::slice::from_ref(&entry));
    let part = recv_dir.join(format!(".ferrash-{}.part", Uuid::new_v4()));
    std::fs::write(&part, vec![1u8; 512]).unwrap();
    let key = CompositeTransferKey::new(&cli_tls.fingerprint_hex, "tx-r10-res");
    let rec = store
        .create_session(
            &key,
            manifest_sha.clone(),
            recv_dir.clone(),
            ConflictResolution::Rename,
            std::slice::from_ref(&entry),
            std::slice::from_ref(&part),
        )
        .unwrap();

    let (_id_tx, id_rx) = watch::channel(make_local_identity(
        "srv-r10-res",
        "Srv",
        port,
        srv_tls.fingerprint_hex.clone(),
        recv_dir.clone(),
    ));
    let (_pol_tx, pol_rx) = watch::channel(make_policy(recv_dir.clone(), true, vec![]));
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (tx_tx, _tx_rx) = mpsc::unbounded_channel();
    let srv = spawn_dual_protocol_listener(
        &tokio::runtime::Handle::current(),
        port,
        srv_tls.clone(),
        id_rx,
        pol_rx,
        ConnectionLimits::new(4),
        Arc::new(Mutex::new(HashMap::new())),
        CompositeCancelRegistry::new(),
        store,
        conn_tx,
        tx_tx,
        None,
    );
    let bound = wait_listener_started(&mut conn_rx).await;

    let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, bound)).await.unwrap();
    let (connector, _) = build_tls_connector_with_alpn(
        Some(srv_tls.fingerprint_hex.clone()),
        Some(&cli_tls),
        &[ALPN_V2],
    )
    .unwrap();
    let mut tls = connector.connect(ferrash_server_name().unwrap(), tcp).await.unwrap();
    let mut buf = vec![0u8; 64 * 1024];

    let hello = SessionHello {
        protocol_minor: PROTOCOL_V2_MINOR,
        device_id: "cli-r10-res".to_string(),
        device_name: "Cli".to_string(),
        device_type: DeviceType::Windows,
        listen_port: 54111,
        client_nonce: generate_csprng_hex_256(),
        min_chunk_bytes: MIN_CHUNK_BYTES as u32,
        preferred_chunk_bytes: DEFAULT_CHUNK_BYTES as u32,
        max_chunk_bytes: MAX_CHUNK_BYTES as u32,
        capabilities: V2_CAPABILITIES.iter().map(|s| (*s).to_string()).collect(),
    };
    write_v2_json(&mut tls, MsgType::SessionHello, 0, 0, 1, &hello).await.unwrap();
    let _ack = read_v2_frame_into(&mut tls, &mut buf, DEFAULT_CHUNK_BYTES).await.unwrap();

    let req = ResumeRequestV2 {
        transfer_id: "tx-r10-res".to_string(),
        resume_token: rec.resume_token,
        manifest_sha256: manifest_sha,
        file_index: 0,
        expected_size_bytes: 1024,
    };
    write_v2_json(&mut tls, MsgType::ResumeRequest, 0, 1, 2, &req).await.unwrap();
    let accept_frame = read_v2_frame_into(&mut tls, &mut buf, DEFAULT_CHUNK_BYTES).await.unwrap();
    assert!(matches!(accept_frame.body, V2FrameBody::ResumeAccept(_)));

    // Send RESUME_STATUS with wrong in_reply_to -> MUST receive ERROR(UnexpectedMessage)!
    let bad_status = ResumeStatusV2 {
        transfer_id: "tx-r10-res".to_string(),
        file_index: 0,
        prefix_matched: true,
        resume_offset: 512,
        in_reply_to: Some(accept_frame.header.msg_id + 77),
    };
    write_v2_json(&mut tls, MsgType::ResumeStatus, 0, 1, 3, &bad_status).await.unwrap();
    let reply = timeout(Duration::from_secs(2), read_v2_frame_into(&mut tls, &mut buf, DEFAULT_CHUNK_BYTES))
        .await
        .unwrap()
        .unwrap();
    match reply.body {
        V2FrameBody::Error(e) => assert_eq!(e.error_code, ErrorCode::UnexpectedMessage.as_u16()),
        other => panic!("expected Error(UnexpectedMessage) for bad RESUME_STATUS in_reply_to, got {other:?}"),
    }

    let _ = srv.shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// R11: Link-local IPv4 & private LAN devices remain discoverable
// ============================================================================

#[test]
fn r11_discovery_preserves_lan_and_ipv4_link_local_peers() {
    let ll_v4: IpAddr = "169.254.12.34".parse().unwrap();
    let lan_v4: IpAddr = "192.168.100.42".parse().unwrap();
    let public_v4: IpAddr = "8.8.8.8".parse().unwrap();
    assert!(is_allowed_discovery_ip(ll_v4, &[]));
    assert!(is_allowed_discovery_ip(lan_v4, &[]));
    assert!(!is_allowed_discovery_ip(public_v4, &[]));

    assert_eq!(select_preferred_ip_from_slice(&[ll_v4]), Some(ll_v4));
    assert_eq!(select_preferred_ip_from_slice(&[ll_v4, lan_v4]), Some(lan_v4));
}

// ============================================================================
// R14: Symlink / NTFS junction `.part` end-to-end rejection
// ============================================================================

#[tokio::test]
async fn r14_symlink_or_junction_part_path_rejected_end_to_end() {
    let dir = make_temp_dir("r14-symlink-part");
    let recv_dir = dir.join("recv");
    let victim_dir = dir.join("victim");
    std::fs::create_dir_all(&recv_dir).unwrap();
    std::fs::create_dir_all(&victim_dir).unwrap();

    let part_name = format!(".ferrash-{}.part", Uuid::new_v4());
    let victim_part = victim_dir.join(&part_name);
    let victim_bytes = b"SENSITIVE-OUTSIDE-CONTENT";
    std::fs::write(&victim_part, victim_bytes).unwrap();

    let link_dir = recv_dir.join("linked_sub");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&victim_dir, &link_dir).expect("create unix symlink");
    #[cfg(windows)]
    {
        // NTFS directory junction (`mklink /J`) works without Administrator privileges!
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link_dir.to_string_lossy(),
                &victim_dir.to_string_lossy(),
            ])
            .status()
            .expect("create NTFS junction");
        assert!(status.success(), "mklink /J failed");
    }

    let linked_part = link_dir.join(&part_name);
    assert!(linked_part.exists());

    let store = ResumeStore::new(dir.join(".resume"));
    let cli_tls = TlsIdentity::generate("cli-r14-sym").unwrap();
    let srv_tls = TlsIdentity::generate("srv-r14-sym").unwrap();
    let entry = FileEntryV2 {
        index: 0,
        name: "escape.txt".to_string(),
        size_bytes: 64,
        relative_path: Some("linked_sub/escape.txt".to_string()),
    };
    let manifest_sha = compute_manifest_sha256(std::slice::from_ref(&entry));
    let key = CompositeTransferKey::new(&cli_tls.fingerprint_hex, "tx-r14-sym");
    let rec = store
        .create_session(
            &key,
            manifest_sha.clone(),
            recv_dir.clone(),
            ConflictResolution::Replace,
            std::slice::from_ref(&entry),
            std::slice::from_ref(&linked_part),
        )
        .unwrap();

    // End-to-end live TLS v2 resume attempt against junction/symlink `.part` MUST be rejected!
    let port = free_local_port();
    let (_id_tx, id_rx) = watch::channel(make_local_identity(
        "srv-r14-sym",
        "SrvSym",
        port,
        srv_tls.fingerprint_hex.clone(),
        recv_dir.clone(),
    ));
    let (_pol_tx, pol_rx) = watch::channel(make_policy(recv_dir.clone(), true, vec![]));
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (tx_tx, _tx_rx) = mpsc::unbounded_channel();
    let srv = spawn_dual_protocol_listener(
        &tokio::runtime::Handle::current(),
        port,
        srv_tls.clone(),
        id_rx,
        pol_rx,
        ConnectionLimits::new(4),
        Arc::new(Mutex::new(HashMap::new())),
        CompositeCancelRegistry::new(),
        store,
        conn_tx,
        tx_tx,
        None,
    );
    let bound = wait_listener_started(&mut conn_rx).await;

    let src = dir.join("escape.txt");
    std::fs::write(&src, vec![0x42u8; 64]).unwrap();
    let handle = ClientResumeHandle {
        transfer_id: "tx-r14-sym".to_string(),
        resume_token: rec.resume_token,
        manifest_sha256: manifest_sha,
        target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        target_port: bound,
        target_name: "SrvSym".to_string(),
        expected_fingerprint: Some(srv_tls.fingerprint_hex.clone()),
        files: vec![(SelectedFile::from_path(src), entry)],
    };
    let (_c_tx, c_rx) = watch::channel(false);
    let (e_tx, _e_rx) = mpsc::unbounded_channel();
    let out = run_v2_resume_file(
        &handle,
        0,
        make_local_identity("cli-r14-sym", "CliSym", 54112, cli_tls.fingerprint_hex.clone(), dir.clone()),
        Some(cli_tls),
        DEFAULT_CHUNK_BYTES as u32,
        c_rx,
        e_tx,
        None,
    )
    .await;
    assert!(out.error.is_some(), "symlink/junction .part resume MUST be rejected");
    assert_eq!(
        std::fs::read(&victim_part).unwrap(),
        victim_bytes,
        "victim file behind symlink/junction must remain untouched"
    );

    let _ = srv.shutdown_tx.send(true);
    #[cfg(windows)]
    let _ = std::fs::remove_dir(&link_dir);
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// R14: Valid manifest with EXACT 2,000 files accepted end-to-end
// ============================================================================

#[tokio::test]
async fn r14_valid_manifest_exact_2000_files_accepted_end_to_end() {
    let dir = make_temp_dir("r14-2000-files");
    let recv_dir = dir.join("recv");
    std::fs::create_dir_all(&recv_dir).unwrap();

    let entries: Vec<FileEntryV2> = (0..2_000u32)
        .map(|i| FileEntryV2 {
            index: i,
            name: format!("f_{i:04}.txt"),
            size_bytes: 16,
            relative_path: Some(format!("b_{}/f_{i:04}.txt", i / 100)),
        })
        .collect();
    let manifest_sha = compute_manifest_sha256(&entries);
    let (inline, pages) = paginate_manifest("tx-exact-2000", &entries).expect("paginate 2000");
    assert!(inline.is_empty());
    assert!(!pages.is_empty());

    let srv_tls = TlsIdentity::generate("srv-r14-2k").unwrap();
    let port = free_local_port();
    let (_id_tx, id_rx) = watch::channel(make_local_identity(
        "srv-r14-2k",
        "Srv2K",
        port,
        srv_tls.fingerprint_hex.clone(),
        recv_dir.clone(),
    ));
    let (_pol_tx, pol_rx) = watch::channel(make_policy(recv_dir.clone(), false, vec![]));
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (tx_tx, mut tx_rx) = mpsc::unbounded_channel();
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
        tx_tx,
        None,
    );
    let bound = wait_listener_started(&mut conn_rx).await;

    let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, bound)).await.unwrap();
    let (connector, _) =
        build_tls_connector_with_alpn(Some(srv_tls.fingerprint_hex.clone()), None, &[ALPN_V2])
            .unwrap();
    let mut tls = connector.connect(ferrash_server_name().unwrap(), tcp).await.unwrap();
    let mut buf = vec![0u8; 64 * 1024];

    let hello = SessionHello {
        protocol_minor: PROTOCOL_V2_MINOR,
        device_id: "cli-2k".to_string(),
        device_name: "Cli2K".to_string(),
        device_type: DeviceType::Windows,
        listen_port: 54115,
        client_nonce: generate_csprng_hex_256(),
        min_chunk_bytes: MIN_CHUNK_BYTES as u32,
        preferred_chunk_bytes: DEFAULT_CHUNK_BYTES as u32,
        max_chunk_bytes: MAX_CHUNK_BYTES as u32,
        capabilities: V2_CAPABILITIES.iter().map(|s| (*s).to_string()).collect(),
    };
    write_v2_json(&mut tls, MsgType::SessionHello, 0, 0, 1, &hello).await.unwrap();
    let _ack = read_v2_frame_into(&mut tls, &mut buf, DEFAULT_CHUNK_BYTES).await.unwrap();

    let mut msg_id = 2u32;
    let offer = TransferOfferV2 {
        transfer_id: "tx-exact-2000".to_string(),
        total_files: 2_000,
        total_bytes: 2_000 * 16,
        hash_alg: "sha256".to_string(),
        manifest_sha256: manifest_sha,
        manifest_pages: pages.len() as u32,
        files: vec![],
    };
    write_v2_json(&mut tls, MsgType::TransferOffer, 0, 1, msg_id, &offer).await.unwrap();
    msg_id += 1;
    for page in &pages {
        write_v2_json(&mut tls, MsgType::ManifestPage, 0, 1, msg_id, page).await.unwrap();
        msg_id += 1;
    }

    let handle = match timeout(Duration::from_secs(5), tx_rx.recv()).await.unwrap().unwrap() {
        TransferEvent::IncomingOffer(h) => h,
        _ => panic!("expected IncomingOffer for valid 2,000-file manifest"),
    };
    assert_eq!(handle.request.files.len(), 2_000);
    let _ = handle.decision_tx.send(IncomingApproval {
        accepted: false,
        conflict_resolution: ConflictResolution::Rename,
        save_dir: recv_dir,
        reason: Some("test complete".to_string()),
    });

    let _ = srv.shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// R14: Slow-drip sender WINDOW_UPDATE zero/tiny-credit guard
// ============================================================================

#[tokio::test]
async fn r14_v2_sender_rejects_zero_and_excessive_tiny_window_update_credits() {
    let dir = make_temp_dir("r14-credit-guard");
    let big_file = dir.join("credit-test.bin");
    std::fs::write(&big_file, vec![0x77u8; 128 * 1024]).unwrap();

    async fn run_tiny_credit_server(srv_tls: TlsIdentity, send_zero: bool) -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = srv_tls.acceptor.clone();
        tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut buf = vec![0u8; 128 * 1024];
                    let h = read_v2_frame_into(&mut tls, &mut buf, DEFAULT_CHUNK_BYTES).await.unwrap();
                    let ack = SessionAck {
                        in_reply_to: h.header.msg_id,
                        protocol_minor: PROTOCOL_V2_MINOR,
                        accepted: true,
                        device_id: "credit-srv".to_string(),
                        device_name: "CreditSrv".to_string(),
                        device_type: DeviceType::Windows,
                        server_nonce: generate_csprng_hex_256(),
                        session_id: "s-cred".to_string(),
                        negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES as u32,
                        receive_ready: true,
                        capabilities: V2_CAPABILITIES.iter().map(|s| (*s).to_string()).collect(),
                        error_code: None,
                        reason: None,
                    };
                    write_v2_json(&mut tls, MsgType::SessionAck, 0, 0, 1, &ack).await.unwrap();
                    let offer_f = read_v2_frame_into(&mut tls, &mut buf, DEFAULT_CHUNK_BYTES).await.unwrap();
                    let tid = match offer_f.body {
                        V2FrameBody::TransferOffer(o) => o.transfer_id,
                        _ => return,
                    };
                    // Grant only 16 KiB initial window so sender MUST wait for WINDOW_UPDATE before sending 64 KiB chunk!
                    let dec = TransferDecisionV2 {
                        transfer_id: tid,
                        accepted: true,
                        initial_window_bytes: 16 * 1024,
                        max_in_flight_files: 1,
                        resume_token: None,
                        resume_expires_unix: None,
                        error_code: None,
                        reason: None,
                    };
                    write_v2_json(&mut tls, MsgType::TransferDecision, 0, 1, 2, &dec).await.unwrap();
                    // Read FILE_START
                    let _ = read_v2_frame_into(&mut tls, &mut buf, DEFAULT_CHUNK_BYTES).await;
                    if send_zero {
                        // Send a 0-byte WINDOW_UPDATE (raw frame bypassing client guard) -> sender must reject!
                        let mut hdr = [0u8; 20];
                        hdr[0] = 0x02;
                        hdr[1] = 0x00;
                        hdr[2] = MsgType::WindowUpdate as u8;
                        hdr[3] = 0x00;
                        hdr[4..8].copy_from_slice(&1u32.to_be_bytes());
                        hdr[8..12].copy_from_slice(&3u32.to_be_bytes());
                        hdr[12..16].copy_from_slice(&4u32.to_be_bytes());
                        hdr[16..20].copy_from_slice(&0u32.to_be_bytes());
                        let _ = tls.write_all(&hdr).await;
                        let _ = tls.flush().await;
                    } else {
                        // Drip 6 consecutive tiny 1-byte WINDOW_UPDATE credits -> sender must abort!
                        for i in 0..6u32 {
                            if write_v2_window_update(&mut tls, 1, 3 + i, 1).await.is_err() {
                                break;
                            }
                            let _ = tls.flush().await;
                        }
                    }
                    let _ = read_v2_frame_into(&mut tls, &mut buf, DEFAULT_CHUNK_BYTES).await;
                }
            }
        });
        port
    }

    let srv_tls = TlsIdentity::generate("credit-srv").unwrap();
    let cli_tls = TlsIdentity::generate("credit-cli").unwrap();

    // 1. Zero-credit WINDOW_UPDATE rejected
    let p_zero = run_tiny_credit_server(srv_tls.clone(), true).await;
    let (_c1, c1_rx) = watch::channel(false);
    let (e1, _e1_rx) = mpsc::unbounded_channel();
    let out_zero = run_v2_send_transfer(
        "tx-zero-cred".to_string(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        p_zero,
        "CreditSrv".to_string(),
        Some(srv_tls.fingerprint_hex.clone()),
        vec![SelectedFile::from_path(big_file.clone())],
        make_local_identity("credit-cli", "CreditCli", 54120, cli_tls.fingerprint_hex.clone(), dir.clone()),
        Some(cli_tls.clone()),
        DEFAULT_CHUNK_BYTES as u32,
        c1_rx,
        e1,
        None,
    )
    .await;
    assert_eq!(
        out_zero.error.as_ref().map(|e| e.code),
        Some(ErrorCode::MalformedFrame),
        "zero-byte WINDOW_UPDATE must be rejected with MalformedFrame"
    );

    // 2. Excessive consecutive tiny credits rejected
    let p_tiny = run_tiny_credit_server(srv_tls.clone(), false).await;
    let (_c2, c2_rx) = watch::channel(false);
    let (e2, _e2_rx) = mpsc::unbounded_channel();
    let out_tiny = run_v2_send_transfer(
        "tx-tiny-cred".to_string(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        p_tiny,
        "CreditSrv".to_string(),
        Some(srv_tls.fingerprint_hex.clone()),
        vec![SelectedFile::from_path(big_file)],
        make_local_identity("credit-cli", "CreditCli", 54120, cli_tls.fingerprint_hex.clone(), dir.clone()),
        Some(cli_tls),
        DEFAULT_CHUNK_BYTES as u32,
        c2_rx,
        e2,
        None,
    )
    .await;
    assert_eq!(
        out_tiny.error.as_ref().map(|e| e.code),
        Some(ErrorCode::TransferInterrupted),
        "excessive tiny WINDOW_UPDATE credits must abort transfer"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
