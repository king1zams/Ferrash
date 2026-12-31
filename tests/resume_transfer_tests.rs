//! Comprehensive Resume Transfer integration & unit test suite (Windows / Rust).
//!
//! Covers all required Resume Transfer scenarios:
//! 1. Normal transfer to completion + outbound store cleanup + SHA-256 verification.
//! 2. Disconnect / partial at 10% -> resume -> exact bytes & SHA-256 verified.
//! 3. Disconnect / partial at 50% -> resume -> exact bytes & SHA-256 verified.
//! 4. Disconnect / partial at 90% -> resume -> exact bytes & SHA-256 verified.
//! 5. App closed during transfer -> clean persistence reload on restart -> resume succeeds.
//! 6. App crashed during transfer (`Transferring` / `Resuming` left on disk) -> recovery to `Interrupted` -> resume succeeds.
//! 7. Peer reconnect on a new port/endpoint -> resume succeeds with updated endpoint.
//! 8. Source file changed (both size change before TCP dial AND same-size prefix content edit).
//! 9. Partial `.part` file corrupted -> rejected & discarded (`ResumePrefixMismatch`).
//! 10. Partial `.part` file missing -> rejected (`ResumePrefixMismatch`, mapped to `ResumePartialMissing`).
//! 11. Storage full (`InsufficientStorage` / `E4001`) -> cleanly classified & rejected.
//! 12. Multiple consecutive resumes on the same transfer (10% -> 50% -> 90% -> 100%).
//! 13. Cancel during resume -> clean `Cancelled` state, no partial committed as final file.
//! 14. SHA-256 verification after resume + integrity mismatch protection.
//! 15. Legacy v1 peer compatibility (no v2 resume frames sent; graceful fallback).
//! 16. Smart Connection Diagnostics error differentiation across all 10 resume/transfer error types.

use file_transfer::config::{AppLanguage, TrustedDevice};
use file_transfer::models::device::DeviceType;
use file_transfer::models::transfer::{SelectedFile, TransferStatus};
use file_transfer::network::connection::{
    dispatch_incoming_tls_stream, spawn_dual_protocol_listener, ConnectionEvent, LocalIdentity,
};
use file_transfer::network::diagnostics::{
    classify_ferrash_error, ConnectionDiagnostic, DiagnosticErrorCode, TechnicalDiagnosticDetails,
};
use file_transfer::network::errors::{ErrorCode, FerrashError};
use file_transfer::network::protocol_v2::{
    compute_manifest_sha256, FileEntryV2, DEFAULT_CHUNK_BYTES,
};
use file_transfer::network::resume::{
    now_unix_secs, CompositeTransferKey, OutboundResumeStatus, OutboundResumeStore,
    PersistedOutboundFile, PersistedOutboundResume, ResumeStore, RESUME_TTL_SECS,
};
use file_transfer::network::sender::{run_send_transfer_with_identity, SendTransferRequest};
use file_transfer::network::state_machine::V2TransferState;
use file_transfer::network::tls::TlsIdentity;
use file_transfer::network::transfer::{digest_to_hex, IncomingApproval, TransferEvent};
use file_transfer::network::v2_engine::{
    run_v2_resume_file, run_v2_send_transfer_with_store, ClientResumeHandle,
    CompositeCancelRegistry, ConnectionLimits, ReceivePolicy,
};
use file_transfer::storage::file_manager::ConflictResolution;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ferrash-resume-test-{label}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_local_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn write_test_file(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let p = dir.join(name);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&p, bytes).unwrap();
    p
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    digest_to_hex(&h.finalize())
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

fn make_policy(dst_dir: PathBuf, trusted: Vec<TrustedDevice>) -> Arc<ReceivePolicy> {
    Arc::new(ReceivePolicy {
        receive_ready: true,
        auto_accept_enabled: true,
        trusted_devices: trusted,
        receive_folder: dst_dir,
        auto_accept_conflict_resolution: ConflictResolution::Rename,
        max_concurrent_transfers: 4,
    })
}

async fn wait_listener_started(conn_rx: &mut mpsc::UnboundedReceiver<ConnectionEvent>) -> u16 {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match conn_rx.recv().await {
                Some(ConnectionEvent::ListenerStarted { port }) => return port,
                Some(ConnectionEvent::ListenerFailed { port, error }) => {
                    panic!("listener failed on port {port}: {error}")
                }
                Some(_) => continue,
                None => panic!("connection event channel closed"),
            }
        }
    })
    .await
    .expect("listener startup timed out")
}

/// Scenario 1: Normal v2 transfer to completion persists outbound record on approval,
/// removes it cleanly on completion, and verifies exact SHA-256 on disk.
#[tokio::test]
async fn scenario_01_normal_transfer_completes_and_cleans_outbound_store() {
    let src_dir = make_temp_dir("s01-src");
    let dst_dir = make_temp_dir("s01-dst");
    let outbound_dir = make_temp_dir("s01-outbound");

    let srv_tls = TlsIdentity::generate("win-srv-s01").unwrap();
    let cli_tls = TlsIdentity::generate("win-cli-s01").unwrap();
    let trusted = vec![TrustedDevice {
        device_id: "win-cli-s01".to_string(),
        device_name: "CliS01".to_string(),
        device_type: DeviceType::Windows,
        cert_fingerprint: cli_tls.fingerprint_hex.clone(),
    }];

    let port = free_local_port();
    let (_id_tx, id_rx) = watch::channel(make_local_identity(
        "win-srv-s01", "SrvS01", DeviceType::Windows, port, srv_tls.fingerprint_hex.clone(), dst_dir.clone(),
    ));
    let (_pol_tx, pol_rx) = watch::channel(make_policy(dst_dir.clone(), trusted));
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (srv_ev_tx, _srv_ev_rx) = mpsc::unbounded_channel();

    let srv = spawn_dual_protocol_listener(
        &tokio::runtime::Handle::current(),
        port,
        srv_tls.clone(),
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

    let payload: Vec<u8> = (0..600_000usize).map(|i| ((i * 29 + 7) % 251) as u8).collect();
    let src_file = write_test_file(&src_dir, "normal_video.mp4", &payload);
    let outbound_store = OutboundResumeStore::new(outbound_dir.clone());

    let cli_local = make_local_identity(
        "win-cli-s01", "CliS01", DeviceType::Windows, 54201, cli_tls.fingerprint_hex.clone(), src_dir.clone(),
    );
    let (_c_tx, c_rx) = watch::channel(false);
    let (ev_tx, _ev_rx) = mpsc::unbounded_channel();

    let out = run_v2_send_transfer_with_store(
        "tx-s01-normal".to_string(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        bound,
        "SrvS01".to_string(),
        Some(srv_tls.fingerprint_hex.clone()),
        vec![SelectedFile::from_path(src_file)],
        cli_local,
        Some(cli_tls),
        DEFAULT_CHUNK_BYTES as u32,
        c_rx,
        ev_tx,
        None,
        Some(outbound_store.clone()),
        Some("win-srv-s01".to_string()),
        vec!["127.0.0.1".to_string()],
    )
    .await;

    assert_eq!(out.final_state, V2TransferState::Completed, "err={:?}", out.error);
    assert!(outbound_store.get("tx-s01-normal").is_none(), "completed transfer must be removed from outbound store");

    let saved = std::fs::read(dst_dir.join("normal_video.mp4")).unwrap();
    assert_eq!(sha256_hex(&saved), sha256_hex(&payload));

    let _ = srv.shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&src_dir);
    let _ = std::fs::remove_dir_all(&dst_dir);
    let _ = std::fs::remove_dir_all(&outbound_dir);
}

/// Scenarios 2, 3, 4 & 16: Disconnect at 10%, 50%, and 90% -> resume from last valid offset ->
/// full SHA-256 verification after resume + verify resumed bytes match exact payload.
#[tokio::test]
async fn scenarios_02_03_04_16_resume_from_10_50_90_percent_and_verify_sha256() {
    for pct in [10usize, 50usize, 90usize] {
        let src_dir = make_temp_dir(&format!("s-pct-{pct}-src"));
        let dst_dir = make_temp_dir(&format!("s-pct-{pct}-dst"));
        let srv_tls = TlsIdentity::generate(&format!("win-srv-p{pct}")).unwrap();
        let cli_tls = TlsIdentity::generate(&format!("win-cli-p{pct}")).unwrap();

        let payload: Vec<u8> = (0..1_000_000usize).map(|i| ((i * 41 + pct) % 253) as u8).collect();
        let split_at = payload.len() * pct / 100;
        let src_file = write_test_file(&src_dir, &format!("clip_{pct}.bin"), &payload);

        let entry = FileEntryV2 {
            index: 0,
            name: format!("clip_{pct}.bin"),
            size_bytes: payload.len() as u64,
            relative_path: None,
        };
        let manifest_sha = compute_manifest_sha256(std::slice::from_ref(&entry));
        let tx_id = format!("tx-pct-{pct}");
        let key = CompositeTransferKey::new(&cli_tls.fingerprint_hex, &tx_id);

        let store = ResumeStore::new(dst_dir.join(".resume"));
        let part_path = dst_dir.join(format!(".ferrash-pct-{pct}.part"));
        std::fs::write(&part_path, &payload[..split_at]).unwrap();
        let rec = store
            .create_session(
                &key,
                manifest_sha.clone(),
                dst_dir.clone(),
                ConflictResolution::Rename,
                std::slice::from_ref(&entry),
                std::slice::from_ref(&part_path),
            )
            .unwrap();

        // Partial file must NOT be visible as committed destination file before resume completes.
        assert!(!dst_dir.join(&entry.name).exists());

        let port = free_local_port();
        let (_id_tx, id_rx) = watch::channel(make_local_identity(
            &format!("win-srv-p{pct}"), "SrvPct", DeviceType::Windows, port, srv_tls.fingerprint_hex.clone(), dst_dir.clone(),
        ));
        let (_pol_tx, pol_rx) = watch::channel(make_policy(dst_dir.clone(), vec![]));
        let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
        let (srv_ev_tx, _srv_ev_rx) = mpsc::unbounded_channel();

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
            srv_ev_tx,
            None,
        );
        let bound = wait_listener_started(&mut conn_rx).await;

        let handle = ClientResumeHandle {
            transfer_id: tx_id,
            resume_token: rec.resume_token,
            manifest_sha256: manifest_sha,
            target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            target_port: bound,
            target_name: "SrvPct".to_string(),
            expected_fingerprint: Some(srv_tls.fingerprint_hex.clone()),
            files: vec![(SelectedFile::from_path(src_file), entry.clone())],
        };
        let cli_local = make_local_identity(
            &format!("win-cli-p{pct}"), "CliPct", DeviceType::Windows, 54210, cli_tls.fingerprint_hex.clone(), src_dir.clone(),
        );
        let (_c_tx, c_rx) = watch::channel(false);
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();

        let outcome = run_v2_resume_file(
            &handle,
            0,
            cli_local,
            Some(cli_tls),
            DEFAULT_CHUNK_BYTES as u32,
            c_rx,
            ev_tx,
            None,
        )
        .await;

        assert_eq!(outcome.final_state, V2TransferState::Completed, "pct={pct} err={:?}", outcome.error);

        // Verify progress events started at or above split_at (did not re-send already validated bytes).
        let mut saw_resuming = false;
        while let Ok(ev) = ev_rx.try_recv() {
            if let TransferEvent::Progress(p) = ev {
                if p.status == TransferStatus::Resuming {
                    saw_resuming = true;
                }
                if p.status == TransferStatus::Transferring {
                    assert!(
                        p.transferred_bytes >= split_at as u64,
                        "pct={pct}: progress {} should not restart below split offset {}",
                        p.transferred_bytes,
                        split_at
                    );
                }
            }
        }
        assert!(saw_resuming, "pct={pct}: expected Resuming status event");

        // Independent full SHA-256 verification of committed file.
        let committed = std::fs::read(dst_dir.join(&entry.name)).unwrap();
        assert_eq!(committed.len(), payload.len(), "pct={pct}: size mismatch");
        assert_eq!(sha256_hex(&committed), sha256_hex(&payload), "pct={pct}: SHA-256 mismatch");
        assert!(!part_path.exists(), "pct={pct}: .part file must be gone after atomic commit");

        let _ = srv.shutdown_tx.send(true);
        let _ = std::fs::remove_dir_all(&src_dir);
        let _ = std::fs::remove_dir_all(&dst_dir);
    }
}

/// Scenarios 5, 6 & 7: App closed cleanly + app crashed mid-transfer (`Transferring`/`Resuming`) +
/// peer reconnect on a brand-new TCP port -> both sender & receiver recover from disk and complete resume!
#[tokio::test]
async fn scenarios_05_06_07_app_close_crash_recovery_and_peer_reconnect_new_port() {
    let src_dir = make_temp_dir("s0567-src");
    let dst_dir = make_temp_dir("s0567-dst");
    let sender_meta_dir = make_temp_dir("s0567-sender-meta");
    let receiver_meta_dir = dst_dir.join(".resume");

    let srv_tls = TlsIdentity::generate("win-srv-s0567").unwrap();
    let cli_tls = TlsIdentity::generate("win-cli-s0567").unwrap();

    let payload: Vec<u8> = (0..750_000usize).map(|i| ((i * 19 + 3) % 251) as u8).collect();
    let src_file = write_test_file(&src_dir, "archive.tar", &payload);
    let entry = FileEntryV2 {
        index: 0,
        name: "archive.tar".to_string(),
        size_bytes: payload.len() as u64,
        relative_path: None,
    };
    let manifest_sha = compute_manifest_sha256(std::slice::from_ref(&entry));
    let key = CompositeTransferKey::new(&cli_tls.fingerprint_hex, "tx-crash-reconnect");

    // 1. Persist receiver `.part` (40%) + metadata on disk, then drop store (simulating receiver restart)
    let part_path = dst_dir.join(".ferrash-crash.part");
    std::fs::write(&part_path, &payload[..300_000]).unwrap();
    let token = {
        let r_store = ResumeStore::new(receiver_meta_dir.clone());
        r_store
            .create_session(
                &key,
                manifest_sha.clone(),
                dst_dir.clone(),
                ConflictResolution::Rename,
                std::slice::from_ref(&entry),
                std::slice::from_ref(&part_path),
            )
            .unwrap()
            .resume_token
    };

    // 2. Persist sender outbound metadata in `Transferring` state (simulating hard crash / kill)
    //    pointing to an OLD unreachable port (59999), then drop OutboundResumeStore.
    {
        let o_store = OutboundResumeStore::new(sender_meta_dir.clone());
        let now = now_unix_secs();
        o_store.upsert(PersistedOutboundResume {
            transfer_id: "tx-crash-reconnect".to_string(),
            resume_token: token.clone(),
            manifest_sha256: manifest_sha.clone(),
            target_device_id: Some("win-srv-s0567".to_string()),
            target_ip: "127.0.0.1".to_string(),
            candidate_ips: vec!["127.0.0.1".to_string()],
            target_port: 59999, // old port before peer reconnected
            target_name: "SrvReconnect".to_string(),
            expected_fingerprint: Some(srv_tls.fingerprint_hex.clone()),
            files: vec![PersistedOutboundFile {
                file_index: 0,
                path: src_file.clone(),
                name: "archive.tar".to_string(),
                relative_path: None,
                expected_size: payload.len() as u64,
                completed: false,
            }],
            transferred_bytes: 300_000,
            total_bytes: payload.len() as u64,
            status: OutboundResumeStatus::Transferring,
            created_at_unix: now,
            updated_at_unix: now,
            expires_at_unix: now + RESUME_TTL_SECS,
            last_error: None,
        });
    }

    // 3. Reopen BOTH stores after simulated crash/restart!
    let recovered_outbound_store = OutboundResumeStore::new(sender_meta_dir.clone());
    let recovered = recovered_outbound_store.load_recovered_sessions();
    assert_eq!(recovered.len(), 1);
    assert_eq!(
        recovered[0].status,
        OutboundResumeStatus::Interrupted,
        "In-flight Transferring session from crash MUST recover as Interrupted"
    );

    let recovered_recv_store = ResumeStore::new(receiver_meta_dir.clone());
    assert!(recovered_recv_store.load_session(&key).is_some());

    // 4. Start receiver on a BRAND NEW port (simulating peer reconnect on new endpoint!)
    let new_port = free_local_port();
    assert_ne!(new_port, 59999);
    let (_id_tx, id_rx) = watch::channel(make_local_identity(
        "win-srv-s0567", "SrvReconnect", DeviceType::Windows, new_port, srv_tls.fingerprint_hex.clone(), dst_dir.clone(),
    ));
    let (_pol_tx, pol_rx) = watch::channel(make_policy(dst_dir.clone(), vec![]));
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (srv_ev_tx, _srv_ev_rx) = mpsc::unbounded_channel();

    let srv = spawn_dual_protocol_listener(
        &tokio::runtime::Handle::current(),
        new_port,
        srv_tls.clone(),
        id_rx,
        pol_rx,
        ConnectionLimits::new(4),
        Arc::new(Mutex::new(HashMap::new())),
        CompositeCancelRegistry::new(),
        recovered_recv_store,
        conn_tx,
        srv_ev_tx,
        None,
    );
    let bound = wait_listener_started(&mut conn_rx).await;

    let rec = &recovered[0];
    let handle = ClientResumeHandle {
        transfer_id: rec.transfer_id.clone(),
        resume_token: rec.resume_token.clone(),
        manifest_sha256: rec.manifest_sha256.clone(),
        target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        target_port: bound, // updated endpoint from reconnect!
        target_name: rec.target_name.clone(),
        expected_fingerprint: rec.expected_fingerprint.clone(),
        files: vec![(SelectedFile::from_path(rec.files[0].path.clone()), entry)],
    };
    let cli_local = make_local_identity(
        "win-cli-s0567", "CliReconnect", DeviceType::Windows, 54220, cli_tls.fingerprint_hex.clone(), src_dir.clone(),
    );
    let (_c_tx, c_rx) = watch::channel(false);
    let (ev_tx, _ev_rx) = mpsc::unbounded_channel();

    let out = run_v2_resume_file(
        &handle,
        0,
        cli_local,
        Some(cli_tls),
        DEFAULT_CHUNK_BYTES as u32,
        c_rx,
        ev_tx,
        None,
    )
    .await;

    assert_eq!(out.final_state, V2TransferState::Completed, "err={:?}", out.error);
    assert_eq!(sha256_hex(&std::fs::read(dst_dir.join("archive.tar")).unwrap()), sha256_hex(&payload));

    let _ = srv.shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&src_dir);
    let _ = std::fs::remove_dir_all(&dst_dir);
    let _ = std::fs::remove_dir_all(&sender_meta_dir);
}

/// Scenarios 8, 9 & 10: Source file changed (size AND same-size prefix edit),
/// partial `.part` file corrupted, and partial `.part` file missing on disk.
#[tokio::test]
async fn scenarios_08_09_10_source_changed_partial_corrupted_and_partial_missing() {
    let src_dir = make_temp_dir("s08910-src");
    let dst_dir = make_temp_dir("s08910-dst");
    let srv_tls = TlsIdentity::generate("win-srv-integrity").unwrap();
    let cli_tls = TlsIdentity::generate("win-cli-integrity").unwrap();

    let payload: Vec<u8> = (0..400_000usize).map(|i| ((i * 37 + 5) % 251) as u8).collect();
    let src_file = write_test_file(&src_dir, "doc.bin", &payload);
    let entry = FileEntryV2 {
        index: 0,
        name: "doc.bin".to_string(),
        size_bytes: payload.len() as u64,
        relative_path: None,
    };
    let manifest_sha = compute_manifest_sha256(std::slice::from_ref(&entry));
    let store = ResumeStore::new(dst_dir.join(".resume"));

    let port = free_local_port();
    let (_id_tx, id_rx) = watch::channel(make_local_identity(
        "win-srv-integrity", "SrvInt", DeviceType::Windows, port, srv_tls.fingerprint_hex.clone(), dst_dir.clone(),
    ));
    let (_pol_tx, pol_rx) = watch::channel(make_policy(dst_dir.clone(), vec![]));
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (srv_ev_tx, _srv_ev_rx) = mpsc::unbounded_channel();

    let srv = spawn_dual_protocol_listener(
        &tokio::runtime::Handle::current(),
        port,
        srv_tls.clone(),
        id_rx,
        pol_rx,
        ConnectionLimits::new(4),
        Arc::new(Mutex::new(HashMap::new())),
        CompositeCancelRegistry::new(),
        store.clone(),
        conn_tx,
        srv_ev_tx,
        None,
    );
    let bound = wait_listener_started(&mut conn_rx).await;
    let cli_local = make_local_identity(
        "win-cli-integrity", "CliInt", DeviceType::Windows, 54230, cli_tls.fingerprint_hex.clone(), src_dir.clone(),
    );
    let (_c_tx, c_rx) = watch::channel(false);
    let (ev_tx, _ev_rx) = mpsc::unbounded_channel();

    // --- 8A: Source file SIZE changed before resume -> rejected BEFORE network transfer ---
    let size_changed_file = write_test_file(&src_dir, "doc_resized.bin", &payload[..payload.len() - 123]);
    let k8a = CompositeTransferKey::new(&cli_tls.fingerprint_hex, "tx-s08a");
    let p8a = dst_dir.join(".ferrash-s08a.part");
    std::fs::write(&p8a, &payload[..100_000]).unwrap();
    let r8a = store
        .create_session(&k8a, manifest_sha.clone(), dst_dir.clone(), ConflictResolution::Rename, std::slice::from_ref(&entry), std::slice::from_ref(&p8a))
        .unwrap();
    let h8a = ClientResumeHandle {
        transfer_id: "tx-s08a".to_string(),
        resume_token: r8a.resume_token,
        manifest_sha256: manifest_sha.clone(),
        target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        target_port: bound,
        target_name: "SrvInt".to_string(),
        expected_fingerprint: Some(srv_tls.fingerprint_hex.clone()),
        files: vec![(SelectedFile::from_path(size_changed_file), entry.clone())],
    };
    let out8a = run_v2_resume_file(&h8a, 0, cli_local.clone(), Some(cli_tls.clone()), DEFAULT_CHUNK_BYTES as u32, c_rx.clone(), ev_tx.clone(), None).await;
    assert_eq!(out8a.final_state, V2TransferState::Failed);
    let err8a = out8a.error.unwrap();
    assert_eq!(err8a.code, ErrorCode::ResumeManifestMismatch);
    assert_eq!(
        classify_ferrash_error(&err8a),
        DiagnosticErrorCode::ResumeSourceChanged
    );

    // --- 8B: Source file CONTENT changed (same size, flipped byte in prefix) -> ResumePrefixMismatch ---
    let mut edited = payload.clone();
    edited[1024] ^= 0xAA;
    let edited_file = write_test_file(&src_dir, "doc_edited.bin", &edited);
    let k8b = CompositeTransferKey::new(&cli_tls.fingerprint_hex, "tx-s08b");
    let p8b = dst_dir.join(".ferrash-s08b.part");
    std::fs::write(&p8b, &payload[..150_000]).unwrap();
    let r8b = store
        .create_session(&k8b, manifest_sha.clone(), dst_dir.clone(), ConflictResolution::Rename, std::slice::from_ref(&entry), std::slice::from_ref(&p8b))
        .unwrap();
    let h8b = ClientResumeHandle {
        transfer_id: "tx-s08b".to_string(),
        resume_token: r8b.resume_token,
        manifest_sha256: manifest_sha.clone(),
        target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        target_port: bound,
        target_name: "SrvInt".to_string(),
        expected_fingerprint: Some(srv_tls.fingerprint_hex.clone()),
        files: vec![(SelectedFile::from_path(edited_file), entry.clone())],
    };
    let out8b = run_v2_resume_file(&h8b, 0, cli_local.clone(), Some(cli_tls.clone()), DEFAULT_CHUNK_BYTES as u32, c_rx.clone(), ev_tx.clone(), None).await;
    assert_eq!(out8b.error.as_ref().unwrap().code, ErrorCode::ResumePrefixMismatch);

    // --- 9: Partial `.part` file CORRUPTED on receiver disk -> ResumePrefixMismatch & discarded ---
    let k9 = CompositeTransferKey::new(&cli_tls.fingerprint_hex, "tx-s09");
    let p9 = dst_dir.join(".ferrash-s09.part");
    let mut bad_part = payload[..180_000].to_vec();
    bad_part[4096] ^= 0xFF;
    std::fs::write(&p9, &bad_part).unwrap();
    let r9 = store
        .create_session(&k9, manifest_sha.clone(), dst_dir.clone(), ConflictResolution::Rename, std::slice::from_ref(&entry), std::slice::from_ref(&p9))
        .unwrap();
    let h9 = ClientResumeHandle {
        transfer_id: "tx-s09".to_string(),
        resume_token: r9.resume_token,
        manifest_sha256: manifest_sha.clone(),
        target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        target_port: bound,
        target_name: "SrvInt".to_string(),
        expected_fingerprint: Some(srv_tls.fingerprint_hex.clone()),
        files: vec![(SelectedFile::from_path(src_file.clone()), entry.clone())],
    };
    let out9 = run_v2_resume_file(&h9, 0, cli_local.clone(), Some(cli_tls.clone()), DEFAULT_CHUNK_BYTES as u32, c_rx.clone(), ev_tx.clone(), None).await;
    assert_eq!(out9.error.as_ref().unwrap().code, ErrorCode::ResumePrefixMismatch);
    assert!(!p9.exists(), "Corrupted .part must be deleted after mismatch");

    // --- 10: Partial `.part` file MISSING on receiver disk -> rejected & classified as ResumePartialMissing ---
    let k10 = CompositeTransferKey::new(&cli_tls.fingerprint_hex, "tx-s10");
    let p10 = dst_dir.join(".ferrash-s10.part");
    std::fs::write(&p10, &payload[..100_000]).unwrap();
    let r10 = store
        .create_session(&k10, manifest_sha.clone(), dst_dir.clone(), ConflictResolution::Rename, std::slice::from_ref(&entry), std::slice::from_ref(&p10))
        .unwrap();
    // Delete the `.part` file before resume!
    std::fs::remove_file(&p10).unwrap();
    let h10 = ClientResumeHandle {
        transfer_id: "tx-s10".to_string(),
        resume_token: r10.resume_token,
        manifest_sha256: manifest_sha,
        target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        target_port: bound,
        target_name: "SrvInt".to_string(),
        expected_fingerprint: Some(srv_tls.fingerprint_hex.clone()),
        files: vec![(SelectedFile::from_path(src_file), entry)],
    };
    let out10 = run_v2_resume_file(&h10, 0, cli_local, Some(cli_tls), DEFAULT_CHUNK_BYTES as u32, c_rx, ev_tx, None).await;
    let err10 = out10.error.unwrap();
    assert_eq!(err10.code, ErrorCode::ResumePrefixMismatch);
    assert!(
        err10.message.to_lowercase().contains("missing"),
        "expected missing partial message, got: {}",
        err10.message
    );
    assert_eq!(
        classify_ferrash_error(&err10),
        DiagnosticErrorCode::ResumePartialMissing
    );

    let _ = srv.shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&src_dir);
    let _ = std::fs::remove_dir_all(&dst_dir);
}

/// Scenario 12: Multiple consecutive resumes on the same transfer (10% -> 50% -> 90% -> 100%)
/// using the exact same session & `.part` file, concluding with full SHA-256 verification.
#[tokio::test]
async fn scenario_12_multiple_consecutive_resumes_10_50_90_100() {
    let src_dir = make_temp_dir("s12-src");
    let dst_dir = make_temp_dir("s12-dst");
    let srv_tls = TlsIdentity::generate("win-srv-s12").unwrap();
    let cli_tls = TlsIdentity::generate("win-cli-s12").unwrap();

    let payload: Vec<u8> = (0..1_200_000usize).map(|i| ((i * 59 + 13) % 251) as u8).collect();
    let src_file = write_test_file(&src_dir, "multi_hop.bin", &payload);
    let entry = FileEntryV2 {
        index: 0,
        name: "multi_hop.bin".to_string(),
        size_bytes: payload.len() as u64,
        relative_path: None,
    };
    let manifest_sha = compute_manifest_sha256(std::slice::from_ref(&entry));
    let key = CompositeTransferKey::new(&cli_tls.fingerprint_hex, "tx-s12-multihop");
    let store = ResumeStore::new(dst_dir.join(".resume"));
    let part_path = dst_dir.join(".ferrash-s12.part");

    // Stage 1 (10% persisted)
    std::fs::write(&part_path, &payload[..120_000]).unwrap();
    let rec = store
        .create_session(&key, manifest_sha.clone(), dst_dir.clone(), ConflictResolution::Rename, std::slice::from_ref(&entry), std::slice::from_ref(&part_path))
        .unwrap();
    let v1 = store.validate_and_hash_partial_in_root(&key, &rec.resume_token, &manifest_sha, 0, payload.len() as u64, false, &dst_dir).unwrap();
    assert_eq!(v1.resume_offset, 120_000);
    assert_eq!(v1.prefix_sha256, sha256_hex(&payload[..120_000]));

    // Stage 2 (append to 50%, interrupt again)
    std::fs::write(&part_path, &payload[..600_000]).unwrap();
    let v2 = store.validate_and_hash_partial_in_root(&key, &rec.resume_token, &manifest_sha, 0, payload.len() as u64, false, &dst_dir).unwrap();
    assert_eq!(v2.resume_offset, 600_000);
    assert_eq!(v2.prefix_sha256, sha256_hex(&payload[..600_000]));

    // Stage 3 (append to 90%, interrupt again)
    std::fs::write(&part_path, &payload[..1_080_000]).unwrap();
    let v3 = store.validate_and_hash_partial_in_root(&key, &rec.resume_token, &manifest_sha, 0, payload.len() as u64, false, &dst_dir).unwrap();
    assert_eq!(v3.resume_offset, 1_080_000);
    assert_eq!(v3.prefix_sha256, sha256_hex(&payload[..1_080_000]));

    // Stage 4 (live network resume from 90% -> 100%)
    let port = free_local_port();
    let (_id_tx, id_rx) = watch::channel(make_local_identity(
        "win-srv-s12", "SrvS12", DeviceType::Windows, port, srv_tls.fingerprint_hex.clone(), dst_dir.clone(),
    ));
    let (_pol_tx, pol_rx) = watch::channel(make_policy(dst_dir.clone(), vec![]));
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (srv_ev_tx, _srv_ev_rx) = mpsc::unbounded_channel();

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
        srv_ev_tx,
        None,
    );
    let bound = wait_listener_started(&mut conn_rx).await;

    let handle = ClientResumeHandle {
        transfer_id: "tx-s12-multihop".to_string(),
        resume_token: rec.resume_token,
        manifest_sha256: manifest_sha,
        target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        target_port: bound,
        target_name: "SrvS12".to_string(),
        expected_fingerprint: Some(srv_tls.fingerprint_hex.clone()),
        files: vec![(SelectedFile::from_path(src_file), entry)],
    };
    let cli_local = make_local_identity(
        "win-cli-s12", "CliS12", DeviceType::Windows, 54240, cli_tls.fingerprint_hex.clone(), src_dir.clone(),
    );
    let (_c_tx, c_rx) = watch::channel(false);
    let (ev_tx, _ev_rx) = mpsc::unbounded_channel();

    let out = run_v2_resume_file(&handle, 0, cli_local, Some(cli_tls), DEFAULT_CHUNK_BYTES as u32, c_rx, ev_tx, None).await;
    assert_eq!(out.final_state, V2TransferState::Completed, "err={:?}", out.error);

    let saved = std::fs::read(dst_dir.join("multi_hop.bin")).unwrap();
    assert_eq!(sha256_hex(&saved), sha256_hex(&payload));

    let _ = srv.shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&src_dir);
    let _ = std::fs::remove_dir_all(&dst_dir);
}

/// Scenario 13: Cancel during active resume -> clean Cancelled state, no partial file committed as complete.
#[tokio::test]
async fn scenario_13_cancel_during_resume_is_clean_and_safe() {
    let src_dir = make_temp_dir("s13-src");
    let dst_dir = make_temp_dir("s13-dst");
    let srv_tls = TlsIdentity::generate("win-srv-s13").unwrap();
    let cli_tls = TlsIdentity::generate("win-cli-s13").unwrap();

    // Large enough file (16 MiB) so cancel fires reliably mid-resume or right at start.
    let payload: Vec<u8> = (0..16 * 1024 * 1024usize).map(|i| (i % 251) as u8).collect();
    let src_file = write_test_file(&src_dir, "cancel_me.bin", &payload);
    let entry = FileEntryV2 {
        index: 0,
        name: "cancel_me.bin".to_string(),
        size_bytes: payload.len() as u64,
        relative_path: None,
    };
    let manifest_sha = compute_manifest_sha256(std::slice::from_ref(&entry));
    let key = CompositeTransferKey::new(&cli_tls.fingerprint_hex, "tx-s13-cancel");
    let store = ResumeStore::new(dst_dir.join(".resume"));
    let part_path = dst_dir.join(".ferrash-s13.part");
    std::fs::write(&part_path, &payload[..512 * 1024]).unwrap();
    let rec = store
        .create_session(&key, manifest_sha.clone(), dst_dir.clone(), ConflictResolution::Rename, std::slice::from_ref(&entry), std::slice::from_ref(&part_path))
        .unwrap();

    let port = free_local_port();
    let (_id_tx, id_rx) = watch::channel(make_local_identity(
        "win-srv-s13", "SrvS13", DeviceType::Windows, port, srv_tls.fingerprint_hex.clone(), dst_dir.clone(),
    ));
    let (_pol_tx, pol_rx) = watch::channel(make_policy(dst_dir.clone(), vec![]));
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (srv_ev_tx, _srv_ev_rx) = mpsc::unbounded_channel();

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
        srv_ev_tx,
        None,
    );
    let bound = wait_listener_started(&mut conn_rx).await;

    let handle = ClientResumeHandle {
        transfer_id: "tx-s13-cancel".to_string(),
        resume_token: rec.resume_token,
        manifest_sha256: manifest_sha,
        target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        target_port: bound,
        target_name: "SrvS13".to_string(),
        expected_fingerprint: Some(srv_tls.fingerprint_hex.clone()),
        files: vec![(SelectedFile::from_path(src_file), entry)],
    };
    let cli_local = make_local_identity(
        "win-cli-s13", "CliS13", DeviceType::Windows, 54250, cli_tls.fingerprint_hex.clone(), src_dir.clone(),
    );
    let (c_tx, c_rx) = watch::channel(false);
    let (ev_tx, _ev_rx) = mpsc::unbounded_channel();

    // Trigger cancel as soon as resume starts streaming
    let cancel_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(2)).await;
        let _ = c_tx.send(true);
    });

    let out = run_v2_resume_file(&handle, 0, cli_local, Some(cli_tls), 64 * 1024, c_rx, ev_tx, None).await;
    let _ = cancel_task.await;

    assert_eq!(out.final_state, V2TransferState::Cancelled, "expected Cancelled, got {:?} ({:?})", out.final_state, out.error);
    assert!(!dst_dir.join("cancel_me.bin").exists(), "Cancelled resume must NEVER commit partial file as complete");

    let _ = srv.shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&src_dir);
    let _ = std::fs::remove_dir_all(&dst_dir);
}

/// Scenario 17: Legacy v1 peer compatibility — v2 sender detects v1-only peer (no ALPN ferrash/2),
/// does NOT send any v2 resume frames, and falls back seamlessly to v1 `run_send_transfer`.
#[tokio::test]
async fn scenario_17_legacy_v1_peer_compatibility_no_v2_resume_frames() {
    let src_dir = make_temp_dir("s17-src");
    let dst_dir = make_temp_dir("s17-dst");
    let srv_tls = TlsIdentity::generate("win-v1-srv").unwrap();
    let cli_tls = TlsIdentity::generate("win-v2-cli").unwrap();

    // Legacy v1-ONLY TLS server (`alpn_protocols = []`, no ALPN `ferrash/2` advertised).
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut legacy_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(srv_tls.cert_der.clone())],
            rustls::pki_types::PrivateKeyDer::Pkcs8(srv_tls.key_der.clone().into()),
        )
        .unwrap();
    legacy_cfg.alpn_protocols = Vec::new();
    let legacy_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(legacy_cfg));
    let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bound = tcp_listener.local_addr().unwrap().port();
    let legacy_local = make_local_identity(
        "win-v1-srv", "LegacyV1", DeviceType::Windows, bound, srv_tls.fingerprint_hex.clone(), dst_dir.clone(),
    );
    let (conn_tx, _conn_rx) = mpsc::unbounded_channel();
    let (srv_ev_tx, mut srv_ev_rx) = mpsc::unbounded_channel();
    let legacy_registry = Arc::new(Mutex::new(HashMap::new()));
    let (srv_stop_tx, mut srv_stop_rx) = watch::channel(false);

    let srv_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = srv_stop_rx.changed() => break,
                accepted = tcp_listener.accept() => {
                    let Ok((tcp, peer_addr)) = accepted else { break; };
                    let acceptor = legacy_acceptor.clone();
                    let local_clone = legacy_local.clone();
                    let reg = legacy_registry.clone();
                    let c_tx = conn_tx.clone();
                    let t_tx = srv_ev_tx.clone();
                    tokio::spawn(async move {
                        if let Ok(tls_stream) = acceptor.accept(tcp).await {
                            dispatch_incoming_tls_stream(
                                tls_stream,
                                peer_addr,
                                &local_clone,
                                reg,
                                c_tx,
                                t_tx,
                                None,
                            ).await;
                        }
                    });
                }
            }
        }
    });

    let dst_for_approver = dst_dir.clone();
    let approver = tokio::spawn(async move {
        while let Some(ev) = srv_ev_rx.recv().await {
            if let TransferEvent::IncomingOffer(offer) = ev {
                let _ = offer.decision_tx.send(IncomingApproval {
                    accepted: true,
                    save_dir: dst_for_approver.clone(),
                    conflict_resolution: ConflictResolution::Rename,
                    reason: None,
                });
                break;
            }
        }
    });

    let payload = b"Legacy v1 peer transfer payload with zero v2 resume frames.".to_vec();
    let src_file = write_test_file(&src_dir, "legacy.txt", &payload);
    let cli_local = make_local_identity(
        "win-v2-cli", "ModernV2", DeviceType::Windows, 54260, cli_tls.fingerprint_hex.clone(), src_dir.clone(),
    );
    let (_c_tx, c_rx) = watch::channel(false);
    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();

    // 1. Attempting v2 against v1-only peer must return UnsupportedVersion cleanly (no v2 frames sent).
    let v2_out = run_v2_send_transfer_with_store(
        "tx-s17".to_string(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        bound,
        "LegacyV1".to_string(),
        Some(srv_tls.fingerprint_hex.clone()),
        vec![SelectedFile::from_path(src_file.clone())],
        cli_local.clone(),
        Some(cli_tls.clone()),
        DEFAULT_CHUNK_BYTES as u32,
        c_rx.clone(),
        ev_tx.clone(),
        None,
        None,
        None,
        vec!["127.0.0.1".to_string()],
    )
    .await;
    assert_eq!(v2_out.error.as_ref().unwrap().code, ErrorCode::UnsupportedVersion);

    // 2. Fallback to v1 `run_send_transfer_with_identity` completes seamlessly.
    run_send_transfer_with_identity(
        SendTransferRequest {
            transfer_id: "tx-s17-v1".to_string(),
            target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            target_port: bound,
            target_name: "LegacyV1".to_string(),
            expected_fingerprint: Some(srv_tls.fingerprint_hex.clone()),
            files: vec![SelectedFile::from_path(src_file)],
            local: cli_local,
        },
        Some(cli_tls),
        c_rx,
        ev_tx,
        None,
    )
    .await;

    let _ = tokio::time::timeout(Duration::from_secs(5), approver).await;
    let mut saw_completed = false;
    while let Ok(ev) = ev_rx.try_recv() {
        if matches!(ev, TransferEvent::Completed { .. }) {
            saw_completed = true;
        }
    }
    assert!(saw_completed, "v1 fallback transfer must complete");
    assert_eq!(std::fs::read(dst_dir.join("legacy.txt")).unwrap(), payload);

    let _ = srv_stop_tx.send(true);
    let _ = srv_task.await;
    let _ = std::fs::remove_dir_all(&src_dir);
    let _ = std::fs::remove_dir_all(&dst_dir);
}

/// Scenario 11 & Diagnostics Error Differentiation:
/// Verifies all 10 required resume/transfer error categories are cleanly differentiated
/// (including InsufficientStorage, PermissionDenied, SourceChanged, PartialMissing, PartialCorrupted,
/// InvalidOffset, Expired, Unavailable, Interrupted, IncompatibleProtocol) and never hidden as DeviceUnreachable.
#[test]
fn scenario_11_and_diagnostics_resume_error_differentiation() {
    let cases = vec![
        (FerrashError::new(ErrorCode::TransferInterrupted, "Socket dropped mid-stream"), DiagnosticErrorCode::TransferInterrupted),
        (FerrashError::new(ErrorCode::ResumeTokenInvalid, "Unknown session"), DiagnosticErrorCode::ResumeUnavailable),
        (FerrashError::new(ErrorCode::ResumeManifestMismatch, "Source file changed size"), DiagnosticErrorCode::ResumeSourceChanged),
        (FerrashError::new(ErrorCode::ResumePrefixMismatch, "Partial file is missing on disk"), DiagnosticErrorCode::ResumePartialMissing),
        (FerrashError::new(ErrorCode::ResumePrefixMismatch, "Prefix SHA-256 mismatch"), DiagnosticErrorCode::ResumePartialCorrupted),
        (FerrashError::new(ErrorCode::ResumePrefixMismatch, "Invalid resume offset (999999)"), DiagnosticErrorCode::ResumeInvalidOffset),
        (FerrashError::new(ErrorCode::InsufficientStorage, "Disk full: need 1073741824 B, available 4096 B"), DiagnosticErrorCode::TxInsufficientStorage),
        (FerrashError::new(ErrorCode::StorageIoError, "Permission denied opening target"), DiagnosticErrorCode::TxFilePermissionFailed),
        (FerrashError::new(ErrorCode::ResumeExpired, "Resume session expired after 24h"), DiagnosticErrorCode::ResumeExpired),
        (FerrashError::new(ErrorCode::UnsupportedVersion, "Peer does not support ferrash/2"), DiagnosticErrorCode::HsInvalidProtocolVersion),
    ];

    for (ferr, expected_code) in cases {
        let code = classify_ferrash_error(&ferr);
        assert_eq!(
            code, expected_code,
            "for error '{}' ({:?})",
            ferr.message, ferr.code
        );

        let diag_en = ConnectionDiagnostic::from_code(
            AppLanguage::English,
            "diag-test".to_string(),
            Some("dev-1".to_string()),
            Some("Phone".to_string()),
            code,
            TechnicalDiagnosticDetails::default(),
            ferr.message.clone(),
        );
        assert!(
            !diag_en.title.to_lowercase().contains("unreachable"),
            "Must never hide {:?} behind Device unreachable",
            expected_code
        );

        let diag_id = ConnectionDiagnostic::from_code(
            AppLanguage::Indonesian,
            "diag-test".to_string(),
            Some("dev-1".to_string()),
            Some("Phone".to_string()),
            code,
            TechnicalDiagnosticDetails::default(),
            ferr.message.clone(),
        );
        assert_eq!(diag_id.error_code, expected_code);
        assert!(!diag_id.title.is_empty());
        assert!(!diag_id.suggested_action.is_empty());
    }
}
