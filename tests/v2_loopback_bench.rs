//! Reproducible loopback benchmark suite for Ferrash Windows (Rust).
//!
//! Run with:
//!   cargo test --release --test v2_loopback_bench -- --ignored --nocapture
//!
//! Measures (3 iterations per workload, full TLS 1.3 + SHA-256 + NTFS atomic commit):
//! - Connection setup latency (TCP + TLS 1.3 + ALPN ferrash/2 SESSION_HELLO/ACK, 5 runs)
//! - Single small file (1 MiB)
//! - Single large file (32 MiB)
//! - Many small files (100 x 64 KiB = 6.25 MiB)
//! - Nested folder transfer (25 files across 5 nested subfolders = 5.0 MiB)
//!
//! NOTE: Localhost loopback benchmarks measure crypto, framing, and local disk commit ceiling —
//! NOT over-the-air Wi-Fi radio speed.

use file_transfer::config::TrustedDevice;
use file_transfer::models::device::DeviceType;
use file_transfer::models::transfer::SelectedFile;
use file_transfer::network::connection::{
    spawn_dual_protocol_listener, ConnectionEvent, LocalIdentity,
};
use file_transfer::network::resume::ResumeStore;
use file_transfer::network::sender::{run_send_transfer_with_identity, SendTransferRequest};
use file_transfer::network::state_machine::V2TransferState;
use file_transfer::network::tls::TlsIdentity;
use file_transfer::network::transfer::TransferEvent;
use file_transfer::network::v2_engine::{
    connect_and_handshake_v2_or_v1, run_v2_send_transfer, CompositeCancelRegistry,
    ConnectionLimits, ReceivePolicy,
};
use file_transfer::storage::file_manager::ConflictResolution;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, TcpListener as StdTcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ferrash-bench-{label}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("create temp bench dir");
    dir
}

fn free_local_port() -> u16 {
    StdTcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn print_row(label: &str, proto: &str, times_ms: &[f64], speeds: &[f64]) {
    let avg_ms = times_ms.iter().sum::<f64>() / (times_ms.len() as f64);
    let avg_sp = speeds.iter().sum::<f64>() / (speeds.len() as f64);
    let min_sp = speeds.iter().copied().fold(f64::INFINITY, f64::min);
    let max_sp = speeds.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    println!(
        "{:<22} | {:<13} | {:>9.2} | {:>10.2} | {:>6.2} - {:>6.2}",
        label, proto, avg_ms, avg_sp, min_sp, max_sp
    );
}

#[tokio::test]
#[ignore = "Run explicitly with `cargo test --release --test v2_loopback_bench -- --ignored --nocapture`"]
async fn benchmark_v1_vs_v2_loopback_workloads() {
    const RUNS: usize = 3;
    let src_dir = make_temp_dir("src");
    let dst_dir = make_temp_dir("dst");

    let server_tls = TlsIdentity::generate("bench-srv").unwrap();
    let client_tls = TlsIdentity::generate("bench-cli").unwrap();
    let trusted = vec![TrustedDevice {
        device_id: "bench-cli".to_string(),
        device_name: "BenchClient".to_string(),
        device_type: DeviceType::Android,
        cert_fingerprint: client_tls.fingerprint_hex.clone(),
    }];

    let port = free_local_port();
    let (_id_tx, id_rx) = watch::channel(LocalIdentity {
        device_id: "bench-srv".to_string(),
        device_name: "BenchSrv".to_string(),
        device_type: DeviceType::Windows,
        listen_port: port,
        cert_fingerprint: server_tls.fingerprint_hex.clone(),
        receive_folder: dst_dir.clone(),
        receive_ready: true,
    });
    let (_pol_tx, pol_rx) = watch::channel(Arc::new(ReceivePolicy {
        receive_ready: true,
        auto_accept_enabled: true,
        trusted_devices: trusted,
        receive_folder: dst_dir.clone(),
        auto_accept_conflict_resolution: ConflictResolution::Replace,
        max_concurrent_transfers: 4,
    }));
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel();
    let (srv_ev_tx, _srv_ev_rx) = mpsc::unbounded_channel();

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
    let bound = match tokio::time::timeout(Duration::from_secs(5), conn_rx.recv())
        .await
        .unwrap()
        .unwrap()
    {
        ConnectionEvent::ListenerStarted { port } => port,
        other => panic!("unexpected {other:?}"),
    };

    let cli_local = LocalIdentity {
        device_id: "bench-cli".to_string(),
        device_name: "BenchClient".to_string(),
        device_type: DeviceType::Android,
        listen_port: 54100,
        cert_fingerprint: client_tls.fingerprint_hex.clone(),
        receive_folder: src_dir.clone(),
        receive_ready: true,
    };

    // 0. Measure TCP + TLS 1.3 + ALPN ferrash/2 connection setup time (5 runs)
    let mut hs_ms = Vec::with_capacity(5);
    for _ in 0..5 {
        let t0 = Instant::now();
        let res = connect_and_handshake_v2_or_v1(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            bound,
            &cli_local,
            true,
            Some(server_tls.fingerprint_hex.clone()),
            Some(&client_tls),
        )
        .await;
        assert!(res.is_ok(), "handshake failed: {res:?}");
        hs_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let hs_avg = hs_ms.iter().sum::<f64>() / (hs_ms.len() as f64);
    let hs_min = hs_ms.iter().copied().fold(f64::INFINITY, f64::min);
    let hs_max = hs_ms.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    println!("LOOPBACK_HANDSHAKE_MS avg={hs_avg:.2} min={hs_min:.2} max={hs_max:.2} runs=5");

    // Prepare workloads:
    // A: 1 MiB single file
    let data_1m: Vec<u8> = (0..1024 * 1024usize).map(|i| (i % 251) as u8).collect();
    let f_1m = src_dir.join("small_1mb.bin");
    std::fs::write(&f_1m, &data_1m).unwrap();

    // B: 32 MiB single file
    let data_32m: Vec<u8> = (0..32 * 1024 * 1024usize)
        .map(|i| ((i * 7) % 251) as u8)
        .collect();
    let f_32m = src_dir.join("large_32mb.bin");
    std::fs::write(&f_32m, &data_32m).unwrap();

    // C: 100 x 64 KiB small files (6.25 MiB total)
    let mut multi_100 = Vec::with_capacity(100);
    let chunk_64k = vec![0x5Au8; 64 * 1024];
    for i in 0..100 {
        let p = src_dir.join(format!("multi_{i:03}.bin"));
        std::fs::write(&p, &chunk_64k).unwrap();
        multi_100.push(SelectedFile::from_path(p));
    }

    // D: Nested folder (25 files x 204.8 KiB = 5.0 MiB across 5 subfolders)
    let mut folder_25 = Vec::with_capacity(25);
    let file_200k = vec![0x3Cu8; 204_800];
    for i in 0..25usize {
        let rel = format!("BenchFolder/Group_{}/Sub_{}/item_{i:02}.bin", i / 5, i % 3);
        let p = src_dir.join(&rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, &file_200k).unwrap();
        folder_25.push(SelectedFile::from_path_with_relative(p, Some(rel)));
    }
    let folder_mib = (25.0 * 204_800.0) / (1024.0 * 1024.0);

    println!("=== FERRASH WINDOWS LOOPBACK BENCHMARK (runs={RUNS}, TLS 1.3 + SHA-256 + NTFS Commit) ===");
    println!(
        "{:<22} | {:<13} | {:>9} | {:>10} | {:>15}",
        "Workload", "Proto/Chunk", "Avg (ms)", "Avg (MB/s)", "Range (MB/s)"
    );
    println!("{}", "-".repeat(80));

    let workloads: Vec<(&str, Vec<SelectedFile>, f64)> = vec![
        ("1 MiB single", vec![SelectedFile::from_path(f_1m)], 1.0),
        ("32 MiB single", vec![SelectedFile::from_path(f_32m)], 32.0),
        ("100 x 64 KiB (6.25M)", multi_100, 6.25),
        ("Folder 25f (4.88M)", folder_25, folder_mib),
    ];

    for (label, files, total_mib) in &workloads {
        // 1. Legacy v1 (64 KiB)
        let mut t_v1 = Vec::with_capacity(RUNS);
        let mut s_v1 = Vec::with_capacity(RUNS);
        for _ in 0..RUNS {
            let (_c_tx, c_rx) = watch::channel(false);
            let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
            let t0 = Instant::now();
            run_send_transfer_with_identity(
                SendTransferRequest {
                    transfer_id: format!("bench-v1-{}", Uuid::new_v4()),
                    target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    target_port: bound,
                    target_name: "BenchSrv".to_string(),
                    expected_fingerprint: Some(server_tls.fingerprint_hex.clone()),
                    files: files.clone(),
                    local: cli_local.clone(),
                },
                Some(client_tls.clone()),
                c_rx,
                ev_tx,
                None,
            )
            .await;
            let elapsed = t0.elapsed().as_secs_f64();
            let mut ok = false;
            while let Ok(ev) = ev_rx.try_recv() {
                if matches!(ev, TransferEvent::Completed { .. }) {
                    ok = true;
                }
            }
            assert!(ok, "v1 bench failed for {label}");
            t_v1.push(elapsed * 1000.0);
            s_v1.push(total_mib / elapsed);
        }
        print_row(label, "v1 / 64 KiB", &t_v1, &s_v1);

        // 2. Protocol v2 at 64 KiB, 128 KiB, 256 KiB
        for &chunk in &[64 * 1024u32, 128 * 1024u32, 256 * 1024u32] {
            let mut t_v2 = Vec::with_capacity(RUNS);
            let mut s_v2 = Vec::with_capacity(RUNS);
            for _ in 0..RUNS {
                let (_c_tx, c_rx) = watch::channel(false);
                let (ev_tx, _) = mpsc::unbounded_channel();
                let t0 = Instant::now();
                let out = run_v2_send_transfer(
                    format!("bench-v2-{chunk}-{}", Uuid::new_v4()),
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    bound,
                    "BenchSrv".to_string(),
                    Some(server_tls.fingerprint_hex.clone()),
                    files.clone(),
                    cli_local.clone(),
                    Some(client_tls.clone()),
                    chunk,
                    c_rx,
                    ev_tx,
                    None,
                )
                .await;
                let elapsed = t0.elapsed().as_secs_f64();
                assert_eq!(
                    out.final_state,
                    V2TransferState::Completed,
                    "v2 bench failed: {:?}",
                    out.error
                );
                t_v2.push(elapsed * 1000.0);
                s_v2.push(total_mib / elapsed);
            }
            print_row(label, &format!("v2 / {} KiB", chunk / 1024), &t_v2, &s_v2);
        }
    }

    let _ = srv.shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&src_dir);
    let _ = std::fs::remove_dir_all(&dst_dir);
}
