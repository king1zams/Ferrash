//! Cross-platform Protocol v2 interop & live hardware Wi-Fi test helper.
//!
//! Usage:
//!   v2_interop_peer server <dst_dir> <trusted_client_id> <trusted_client_fp> [resume_seed_file]
//!   v2_interop_peer client <port> <server_fp> <src_file> <rel_path> <client_identity_dir>
//!   v2_interop_peer init-id <client_id_dir>
//!   v2_interop_peer mdns-scan <secs>
//!   v2_interop_peer handshake <ip> <port> [expected_fp]
//!   v2_interop_peer send-wifi <ip> <port> <expected_fp> <client_id_dir> <chunk_bytes> <cancel_after_ms> <file1[::rel1]>...
//!   v2_interop_peer listen-wifi <port> <dst_dir> <trusted_id> <trusted_fp>

use file_transfer::config::TrustedDevice;
use file_transfer::models::device::DeviceType;
use file_transfer::models::transfer::SelectedFile;
use file_transfer::network::connection::{
    spawn_dual_protocol_listener, ConnectionEvent, LocalIdentity,
};
use file_transfer::network::discovery::DiscoveryService;
use file_transfer::network::protocol_v2::{compute_manifest_sha256, FileEntryV2};
use file_transfer::network::resume::{CompositeTransferKey, ResumeStore};
use file_transfer::network::sender::{run_send_transfer_with_identity, SendTransferRequest};
use file_transfer::network::state_machine::V2TransferState;
use file_transfer::network::tls::TlsIdentity;
use file_transfer::network::transfer::TransferEvent;
use file_transfer::models::transfer::TransferStatus;
use file_transfer::network::v2_engine::{
    connect_and_handshake_v2_or_v1, run_v2_send_transfer, CompositeCancelRegistry,
    ConnectionLimits, ReceivePolicy,
};
use file_transfer::storage::file_manager::ConflictResolution;
use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener as StdTcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: v2_interop_peer <server|client|init-id|mdns-scan|handshake|send-wifi|listen-wifi> ...");
        std::process::exit(2);
    }

    match args[1].as_str() {
        "server" => run_server(&args[2..]).await,
        "client" => run_client(&args[2..]).await,
        "init-id" => {
            let dir = PathBuf::from(&args[2]);
            std::fs::create_dir_all(&dir).unwrap();
            let id = TlsIdentity::load_or_generate("rust-interop-cli", &dir).unwrap();
            println!("{}", id.fingerprint_hex);
        }
        "mdns-scan" => run_mdns_scan(&args[2..]).await,
        "handshake" => run_handshake(&args[2..]).await,
        "send-wifi" => run_send_wifi(&args[2..]).await,
        "bench-wifi" => run_bench_wifi(&args[2..]).await,
        "listen-wifi" => run_listen_wifi(&args[2..]).await,
        other => {
            eprintln!("Unknown mode: {other}");
            std::process::exit(2);
        }
    }
}

async fn run_mdns_scan(args: &[String]) {
    let secs: u64 = args.first().and_then(|s| s.parse().ok()).unwrap_or(5);
    let daemon = mdns_sd::ServiceDaemon::new().expect("start mdns daemon");
    let rx = daemon.browse("_ferrash._tcp.local.").expect("browse _ferrash._tcp.local.");
    let deadline = Instant::now() + Duration::from_secs(secs);
    let mut found = 0usize;
    while Instant::now() < deadline {
        if let Ok(mdns_sd::ServiceEvent::ServiceResolved(info)) = rx.recv_timeout(Duration::from_millis(250)) {
            found += 1;
            let props: Vec<String> = info
                .get_properties()
                .iter()
                .map(|p| format!("{}={}", p.key(), p.val_str()))
                .collect();
            let addrs: Vec<String> = info.get_addresses().iter().map(|a| a.to_string()).collect();
            println!(
                "MDNS_FOUND fullname={} port={} addrs=[{}] txt=[{}]",
                info.get_fullname(),
                info.get_port(),
                addrs.join(","),
                props.join(", ")
            );
        }
    }
    println!("MDNS_SCAN_DONE count={found}");
    let _ = daemon.shutdown();
}

async fn run_handshake(args: &[String]) {
    if args.len() < 2 {
        eprintln!("handshake requires <ip> <port> [expected_fp]");
        std::process::exit(2);
    }
    let ip: IpAddr = args[0].parse().expect("valid IP");
    let port: u16 = args[1].parse().expect("valid port");
    let expected_fp = args.get(2).filter(|s| *s != "NONE").cloned();

    let client_tls = TlsIdentity::generate("win-hw-probe").unwrap();
    let local = LocalIdentity {
        device_id: "win-hw-probe".to_string(),
        device_name: "WindowsProbe".to_string(),
        device_type: DeviceType::Windows,
        listen_port: 53318,
        cert_fingerprint: client_tls.fingerprint_hex.clone(),
        receive_folder: std::env::temp_dir(),
        receive_ready: true,
    };

    let t0 = Instant::now();
    match connect_and_handshake_v2_or_v1(ip, port, &local, true, expected_fp, Some(&client_tls)).await {
        Ok((dev, is_v2)) => {
            println!(
                "HANDSHAKE_OK ms={:.1} is_v2={} id={} name=\"{}\" ver={} fp={}",
                t0.elapsed().as_secs_f64() * 1000.0,
                is_v2,
                dev.id,
                dev.name,
                dev.protocol_version,
                dev.cert_fingerprint.unwrap_or_default()
            );
        }
        Err(e) => {
            eprintln!("HANDSHAKE_FAIL err={e}");
            std::process::exit(1);
        }
    }
}

async fn run_send_wifi(args: &[String]) {
    if args.len() < 7 {
        eprintln!("send-wifi requires <ip> <port> <expected_fp|NONE> <client_id_dir> <chunk_bytes> <cancel_after_ms> <file[::rel]>...");
        std::process::exit(2);
    }
    let ip: IpAddr = args[0].parse().expect("valid ip");
    let port: u16 = args[1].parse().expect("valid port");
    let expected_fp = if args[2] == "NONE" { None } else { Some(args[2].clone()) };
    let id_dir = PathBuf::from(&args[3]);
    std::fs::create_dir_all(&id_dir).unwrap();
    let chunk_bytes: u32 = args[4].parse().expect("chunk_bytes");
    let cancel_after_ms: u64 = args[5].parse().expect("cancel_after_ms");

    let client_tls = TlsIdentity::load_or_generate("win-hw-sender", &id_dir).unwrap();
    let local = LocalIdentity {
        device_id: "win-hw-sender".to_string(),
        device_name: "Windows-Ferrash-Test".to_string(),
        device_type: DeviceType::Windows,
        listen_port: 53318,
        cert_fingerprint: client_tls.fingerprint_hex.clone(),
        receive_folder: id_dir,
        receive_ready: true,
    };

    let mut files = Vec::new();
    let mut total_bytes = 0u64;
    for spec in &args[6..] {
        let (path_str, rel_opt) = match spec.split_once("::") {
            Some((p, r)) => (p, Some(r.to_string())),
            None => (spec.as_str(), None),
        };
        let p = PathBuf::from(path_str);
        total_bytes += std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
        files.push(SelectedFile::from_path_with_relative(p, rel_opt));
    }

    let (c_tx, c_rx) = watch::channel(false);
    if cancel_after_ms > 0 {
        let c_tx_clone = c_tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(cancel_after_ms)).await;
            let _ = c_tx_clone.send(true);
        });
    }

    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
    let tx_id = format!("tx-hw-{}", uuid::Uuid::new_v4());
    let t0 = Instant::now();
    let out = run_v2_send_transfer(
        tx_id.clone(),
        ip,
        port,
        "Samsung SM-A165F".to_string(),
        expected_fp,
        files,
        local,
        Some(client_tls),
        chunk_bytes,
        c_rx,
        ev_tx,
        None,
    )
    .await;
    let elapsed_s = t0.elapsed().as_secs_f64();
    let mbps = if elapsed_s > 0.0 {
        (total_bytes as f64 / (1024.0 * 1024.0)) / elapsed_s
    } else {
        0.0
    };
    while let Ok(ev) = ev_rx.try_recv() {
        if let TransferEvent::Failed { error, .. } = ev {
            eprintln!("EVENT_FAILED: {error}");
        }
    }
    println!(
        "SEND_WIFI_RESULT state={:?} chunk={} bytes={} ms={:.1} mbps={:.2} has_resume={} err={:?}",
        out.final_state,
        out.negotiated_chunk_bytes,
        total_bytes,
        elapsed_s * 1000.0,
        mbps,
        out.resume_handle.is_some(),
        out.error
    );
    if out.final_state != V2TransferState::Completed && cancel_after_ms == 0 {
        std::process::exit(1);
    }
}

/// Full automated over-the-air Wi-Fi benchmark suite (Windows -> Android, requires Auto Accept ON).
/// Usage: bench-wifi <ip> <port> <expected_fp> <client_id_dir> <runs_per_case>
async fn run_bench_wifi(args: &[String]) {
    if args.len() < 5 {
        eprintln!("bench-wifi requires <ip> <port> <expected_fp> <client_id_dir> <runs>");
        std::process::exit(2);
    }
    let ip: IpAddr = args[0].parse().expect("valid ip");
    let port: u16 = args[1].parse().expect("valid port");
    let expected_fp = args[2].clone();
    let id_dir = PathBuf::from(&args[3]);
    let runs: usize = args[4].parse().unwrap_or(3).max(1);
    std::fs::create_dir_all(&id_dir).unwrap();

    let client_tls = TlsIdentity::load_or_generate("win-hw-sender", &id_dir).unwrap();
    let local = LocalIdentity {
        device_id: "win-hw-sender".to_string(),
        device_name: "Windows-Ferrash-Test".to_string(),
        device_type: DeviceType::Windows,
        listen_port: 53318,
        cert_fingerprint: client_tls.fingerprint_hex.clone(),
        receive_folder: id_dir.clone(),
        receive_ready: true,
    };

    // 1. Measure TCP + TLS 1.3 + ALPN ferrash/2 handshake latency (5 runs)
    let mut hs_times = Vec::new();
    for _ in 0..5 {
        let t0 = Instant::now();
        let res = connect_and_handshake_v2_or_v1(
            ip,
            port,
            &local,
            true,
            Some(expected_fp.clone()),
            Some(&client_tls),
        )
        .await;
        if res.is_ok() {
            hs_times.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
    }
    let hs_avg = hs_times.iter().sum::<f64>() / (hs_times.len().max(1) as f64);
    println!("WIFI_HANDSHAKE_AVG_MS={hs_avg:.1} samples={hs_times:?}");

    // 2. Prepare deterministic payloads on disk
    let work = std::env::temp_dir().join("ferrash_wifi_bench_files");
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).unwrap();

    let f_1m = work.join("wifi_bench_1mb.bin");
    let data_1m: Vec<u8> = (0..1024 * 1024usize).map(|i| (i % 251) as u8).collect();
    std::fs::write(&f_1m, &data_1m).unwrap();

    let f_16m = work.join("wifi_bench_16mb.bin");
    let data_16m: Vec<u8> = (0..16 * 1024 * 1024usize).map(|i| ((i * 13) % 251) as u8).collect();
    std::fs::write(&f_16m, &data_16m).unwrap();

    let mut batch_30 = Vec::with_capacity(30);
    let blk = vec![0xA5u8; 64 * 1024];
    for i in 0..30 {
        let p = work.join(format!("wifi_small_{i:02}.bin"));
        std::fs::write(&p, &blk).unwrap();
        batch_30.push(SelectedFile::from_path(p));
    }

    // Optional 6th arg: "small-only" to run ONLY the fair zero-collision 30 x 64 KiB batch
    let small_only = args.get(5).is_some_and(|s| s == "small-only");
    let tag = uuid::Uuid::new_v4().to_string()[..6].to_string();

    let workloads: Vec<(&str, Vec<SelectedFile>, f64)> = if small_only {
        vec![("30 x 64 KiB", batch_30, (30.0 * 64.0) / 1024.0)]
    } else {
        vec![
            ("1 MiB single", vec![SelectedFile::from_path(f_1m)], 1.0),
            ("16 MiB single", vec![SelectedFile::from_path(f_16m)], 16.0),
            ("30 x 64 KiB", batch_30, (30.0 * 64.0) / 1024.0),
        ]
    };

    println!("=== REAL WIFI BENCHMARK: Windows 11 -> Samsung SM-A165F (Android 17) ===");
    println!(
        "{:<16} | {:<14} | {:>10} | {:>11} | {:>16}",
        "Workload", "Protocol/Chunk", "Avg (ms)", "Avg (MB/s)", "Range (MB/s)"
    );
    println!("{}", "-".repeat(78));

    for (label, files, total_mib) in &workloads {
        // A. Legacy v1 / 64 KiB (rename unique per run so MediaStore RENAME never accumulates!)
        let mut speeds = Vec::new();
        let mut times_ms = Vec::new();
        for r in 0..runs {
            let unique_files: Vec<SelectedFile> = files
                .iter()
                .enumerate()
                .map(|(i, f)| SelectedFile {
                    name: format!("b_{tag}_v1_r{r}_{i:02}_{}", f.name),
                    ..f.clone()
                })
                .collect();
            let (_c_tx, c_rx) = watch::channel(false);
            let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
            let t0 = Instant::now();
            run_send_transfer_with_identity(
                SendTransferRequest {
                    transfer_id: format!("wbench-v1-{r}-{}", uuid::Uuid::new_v4()),
                    target_ip: ip,
                    target_port: port,
                    target_name: "Samsung SM-A165F".to_string(),
                    expected_fingerprint: Some(expected_fp.clone()),
                    files: unique_files,
                    local: local.clone(),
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
            if !ok {
                eprintln!("BENCH_FAIL v1 {label} run={r}");
                std::process::exit(1);
            }
            times_ms.push(elapsed * 1000.0);
            speeds.push(total_mib / elapsed);
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        print_bench_row(label, "v1 / 64 KiB", &times_ms, &speeds);

        // B. Protocol v2 at 64 KiB, 128 KiB, 256 KiB
        for &chunk in &[64 * 1024u32, 128 * 1024u32, 256 * 1024u32] {
            let mut speeds = Vec::new();
            let mut times_ms = Vec::new();
            for r in 0..runs {
                let unique_files: Vec<SelectedFile> = files
                    .iter()
                    .enumerate()
                    .map(|(i, f)| SelectedFile {
                        name: format!("b_{tag}_v2_{}_r{r}_{i:02}_{}", chunk / 1024, f.name),
                        ..f.clone()
                    })
                    .collect();
                let (_c_tx, c_rx) = watch::channel(false);
                let (ev_tx, _ev_rx) = mpsc::unbounded_channel();
                let t0 = Instant::now();
                let out = run_v2_send_transfer(
                    format!("wbench-v2-{chunk}-{r}-{}", uuid::Uuid::new_v4()),
                    ip,
                    port,
                    "Samsung SM-A165F".to_string(),
                    Some(expected_fp.clone()),
                    unique_files,
                    local.clone(),
                    Some(client_tls.clone()),
                    chunk,
                    c_rx,
                    ev_tx,
                    None,
                )
                .await;
                let elapsed = t0.elapsed().as_secs_f64();
                if out.final_state != V2TransferState::Completed {
                    eprintln!("BENCH_FAIL v2 chunk={chunk} {label} run={r} err={:?}", out.error);
                    std::process::exit(1);
                }
                times_ms.push(elapsed * 1000.0);
                speeds.push(total_mib / elapsed);
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            print_bench_row(label, &format!("v2 / {} KiB", chunk / 1024), &times_ms, &speeds);
        }
    }
    let _ = std::fs::remove_dir_all(&work);
}

fn print_bench_row(label: &str, proto: &str, times_ms: &[f64], speeds: &[f64]) {
    let avg_ms = times_ms.iter().sum::<f64>() / (times_ms.len().max(1) as f64);
    let avg_s = speeds.iter().sum::<f64>() / (speeds.len().max(1) as f64);
    let min_s = speeds.iter().cloned().fold(f64::INFINITY, f64::min);
    let max_s = speeds.iter().cloned().fold(0.0f64, f64::max);
    println!(
        "{:<16} | {:<14} | {:>10.1} | {:>11.2} | {:>6.2} – {:<6.2}",
        label, proto, avg_ms, avg_s, min_s, max_s
    );
    let _ = std::io::stdout().flush();
}

async fn run_listen_wifi(args: &[String]) {
    if args.len() < 4 {
        eprintln!("listen-wifi requires <port> <dst_dir> <trusted_id> <trusted_fp>");
        std::process::exit(2);
    }
    let port: u16 = args[0].parse().unwrap();
    let dst_dir = PathBuf::from(&args[1]);
    let trusted_id = args[2].clone();
    let trusted_fp = args[3].clone();
    std::fs::create_dir_all(&dst_dir).unwrap();

    let server_tls = TlsIdentity::generate("win-hw-receiver").unwrap();
    let trusted = if trusted_fp != "NONE" {
        vec![TrustedDevice {
            device_id: trusted_id,
            device_name: "Samsung SM-A165F".to_string(),
            device_type: DeviceType::Android,
            cert_fingerprint: trusted_fp,
        }]
    } else {
        vec![]
    };

    let local_id = LocalIdentity {
        device_id: "win-hw-receiver".to_string(),
        device_name: "Windows-Ferrash-PC".to_string(),
        device_type: DeviceType::Windows,
        listen_port: port,
        cert_fingerprint: server_tls.fingerprint_hex.clone(),
        receive_folder: dst_dir.clone(),
        receive_ready: true,
    };
    let (_id_tx, id_rx) = watch::channel(local_id.clone());
    let (_pol_tx, pol_rx) = watch::channel(Arc::new(ReceivePolicy {
        receive_ready: true,
        auto_accept_enabled: true,
        trusted_devices: trusted,
        receive_folder: dst_dir.clone(),
        auto_accept_conflict_resolution: ConflictResolution::Rename,
        max_concurrent_transfers: 4,
    }));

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

    let bound = match tokio::time::timeout(Duration::from_secs(5), conn_rx.recv())
        .await
        .unwrap()
        .unwrap()
    {
        ConnectionEvent::ListenerStarted { port } => port,
        other => panic!("unexpected listener event: {other:?}"),
    };

    // Also advertise via mDNS so the Android phone sees Windows-Ferrash-PC on Wi-Fi!
    let mut disc = DiscoveryService::new().ok();
    if let Some(d) = disc.as_mut() {
        let _ = d.register_local(&local_id);
    }

    println!("LISTEN_WIFI_READY port={} fp={}", bound, server_tls.fingerprint_hex);
    std::io::stdout().flush().unwrap();

    // Auto-log incoming transfer events + pure-transfer speed for up to 120s or until stdin closes
    let ev_task = tokio::spawn(async move {
        let mut start_times: HashMap<String, Instant> = HashMap::new();
        while let Some(ev) = srv_ev_rx.recv().await {
            match ev {
                TransferEvent::IncomingOffer(h) => {
                    println!("OFFER_RECEIVED id={} from={} files={}", h.request.id, h.request.sender_name, h.request.files.len());
                    let _ = h.decision_tx.send(file_transfer::network::transfer::IncomingApproval {
                        accepted: true,
                        save_dir: dst_dir.clone(),
                        conflict_resolution: ConflictResolution::Replace,
                        reason: None,
                    });
                }
                TransferEvent::Progress(p) => {
                    if p.status == TransferStatus::Transferring {
                        start_times.entry(p.transfer_id).or_insert_with(Instant::now);
                    }
                }
                TransferEvent::Completed { transfer_id, summary_name, total_bytes, saved_paths, .. } => {
                    let secs = start_times
                        .remove(&transfer_id)
                        .map(|t| t.elapsed().as_secs_f64())
                        .unwrap_or(0.0);
                    let mbps = if secs > 0.0 {
                        (total_bytes as f64 / (1024.0 * 1024.0)) / secs
                    } else {
                        0.0
                    };
                    println!(
                        "RECV_COMPLETED id={} name={} bytes={} ms={:.1} mbps={:.2} saved={:?}",
                        transfer_id,
                        summary_name,
                        total_bytes,
                        secs * 1000.0,
                        mbps,
                        saved_paths
                    );
                }
                TransferEvent::Cancelled { transfer_id, reason, .. } => {
                    start_times.remove(&transfer_id);
                    println!("RECV_CANCELLED id={} reason={}", transfer_id, reason);
                }
                TransferEvent::Interrupted { transfer_id, transferred_bytes, total_bytes, error, .. } => {
                    start_times.remove(&transfer_id);
                    println!(
                        "RECV_INTERRUPTED id={} bytes={}/{} err={}",
                        transfer_id, transferred_bytes, total_bytes, error
                    );
                }
                TransferEvent::Failed { transfer_id, error, .. } => {
                    start_times.remove(&transfer_id);
                    println!("RECV_FAILED id={} err={}", transfer_id, error);
                }
            }
            let _ = std::io::stdout().flush();
        }
    });

    let _ = tokio::time::timeout(
        Duration::from_secs(120),
        tokio::task::spawn_blocking(|| {
            let stdin = std::io::stdin();
            let mut line = String::new();
            let _ = stdin.lock().read_line(&mut line);
        }),
    )
    .await;

    ev_task.abort();
    if let Some(mut d) = disc {
        d.shutdown();
    }
    let _ = handle.shutdown_tx.send(true);
}

async fn run_server(args: &[String]) {
    if args.len() < 3 {
        eprintln!("server requires <dst_dir> <client_id> <client_fp> [resume_seed_file]");
        std::process::exit(2);
    }
    let dst_dir = PathBuf::from(&args[0]);
    let client_id = args[1].clone();
    let client_fp = args[2].clone();
    std::fs::create_dir_all(&dst_dir).unwrap();

    let server_tls = TlsIdentity::generate("rust-interop-srv").unwrap();
    let port = StdTcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();

    let resume_store = ResumeStore::new(dst_dir.join(".resume"));
    let mut resume_token_out = String::from("NONE");

    if let Some(seed_path) = args.get(3) {
        let full = std::fs::read(seed_path).unwrap();
        let entry = FileEntryV2 {
            index: 0,
            name: "cross_resume.bin".to_string(),
            size_bytes: full.len() as u64,
            relative_path: None,
        };
        let manifest_sha = compute_manifest_sha256(std::slice::from_ref(&entry));
        let part_path = dst_dir.join(".ferrash-cross-resume.part");
        let prefix_len = (128 * 1024).min(full.len());
        std::fs::write(&part_path, &full[..prefix_len]).unwrap();
        let key = CompositeTransferKey::new(&client_fp, "tx-cross-resume-1");
        let rec = resume_store
            .create_session(
                &key,
                manifest_sha,
                dst_dir.clone(),
                ConflictResolution::Replace,
                std::slice::from_ref(&entry),
                std::slice::from_ref(&part_path),
            )
            .unwrap();
        resume_token_out = rec.resume_token;
    }

    let trusted = vec![TrustedDevice {
        device_id: client_id,
        device_name: "AndroidInterop".to_string(),
        device_type: DeviceType::Android,
        cert_fingerprint: client_fp,
    }];
    let (_id_tx, id_rx) = watch::channel(LocalIdentity {
        device_id: "rust-interop-srv".to_string(),
        device_name: "RustInteropSrv".to_string(),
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

    let handle = spawn_dual_protocol_listener(
        &tokio::runtime::Handle::current(),
        port,
        server_tls.clone(),
        id_rx,
        pol_rx,
        ConnectionLimits::new(4),
        Arc::new(Mutex::new(HashMap::new())),
        CompositeCancelRegistry::new(),
        resume_store,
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
        other => panic!("unexpected listener event: {other:?}"),
    };

    println!("READY {} {} {}", bound, server_tls.fingerprint_hex, resume_token_out);
    std::io::stdout().flush().unwrap();

    let _ = tokio::time::timeout(
        Duration::from_secs(60),
        tokio::task::spawn_blocking(|| {
            let stdin = std::io::stdin();
            let mut line = String::new();
            let _ = stdin.lock().read_line(&mut line);
        }),
    )
    .await;

    let _ = handle.shutdown_tx.send(true);
}

async fn run_client(args: &[String]) {
    if args.len() < 5 {
        eprintln!("client requires <port> <server_fp> <src_file> <rel_path> <client_id_dir>");
        std::process::exit(2);
    }
    let port: u16 = args[0].parse().unwrap();
    let server_fp = args[1].clone();
    let src_file = PathBuf::from(&args[2]);
    let rel_path = args[3].clone();
    let id_dir = PathBuf::from(&args[4]);

    let client_tls = TlsIdentity::load_or_generate("rust-interop-cli", &id_dir).unwrap();
    let local = LocalIdentity {
        device_id: "rust-interop-cli".to_string(),
        device_name: "RustInteropCli".to_string(),
        device_type: DeviceType::Windows,
        listen_port: 54120,
        cert_fingerprint: client_tls.fingerprint_hex.clone(),
        receive_folder: id_dir,
        receive_ready: true,
    };

    let selected = SelectedFile::from_path_with_relative(src_file, Some(rel_path));
    let (_c_tx, c_rx) = watch::channel(false);
    let (ev_tx, _ev_rx) = mpsc::unbounded_channel();

    let out = run_v2_send_transfer(
        "tx-rust-to-kotlin-v2".to_string(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        port,
        "AndroidInteropSrv".to_string(),
        Some(server_fp),
        vec![selected],
        local,
        Some(client_tls),
        128 * 1024,
        c_rx,
        ev_tx,
        None,
    )
    .await;

    if out.final_state == V2TransferState::Completed && out.error.is_none() {
        println!("CLIENT_OK chunk={}", out.negotiated_chunk_bytes);
        std::process::exit(0);
    } else {
        eprintln!("CLIENT_FAIL state={:?} err={:?}", out.final_state, out.error);
        std::process::exit(1);
    }
}
