//! Pengujian menyeluruh Stage 3 — File Transfer Engine.
//!
//! Skenario yang diuji:
//! 1. Mengirim satu file kecil (termasuk nama Unicode).
//! 2. Mengirim beberapa file sekaligus.
//! 3. Mengirim file berukuran besar (12 MB streaming chunk 64 KB) + verifikasi SHA-256.
//! 4. Menolak permintaan transfer (Reject) -> tidak menulis file ke disk.
//! 5. Membatalkan transfer di tengah proses (Cancel) -> `.part` terhapus bersih.
//! 6. Mengirim file dengan nama duplikat (`Rename`, `Replace`, dan `Cancel`).
//! 7. Memutus koneksi saat transfer berlangsung -> gagal dengan bersih & `.part` terhapus.
//! 8. Deteksi korupsi data SHA-256 -> file rusak ditolak & `.part` terhapus.
//! 9. Validasi keamanan nama file (anti path traversal & nama reserved Windows).

use file_transfer::config::PROTOCOL_VERSION;
use file_transfer::models::device::DeviceType;
use file_transfer::models::transfer::{SelectedFile, TransferDirection};
use file_transfer::network::connection::{dispatch_incoming_tls_stream, LocalIdentity};
use file_transfer::network::protocol::{
    read_frame, write_chunk_frame, write_frame, ProtocolMessage, TransferFileMeta,
};
use file_transfer::network::sender::{run_send_transfer, SendTransferRequest};
use file_transfer::network::tls::{build_tls_connector, ferrash_server_name, TlsIdentity};
use file_transfer::network::transfer::{digest_to_hex, IncomingApproval, TransferEvent};
use file_transfer::storage::file_manager::{validate_file_name, ConflictResolution};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

struct TestDir(PathBuf);

impl TestDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ferrash-test-{tag}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sha256_file(path: &Path) -> String {
    let bytes = std::fs::read(path).expect("read file for sha256");
    digest_to_hex(&Sha256::digest(&bytes))
}

fn count_part_files(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
                .count()
        })
        .unwrap_or(0)
}

/// Helper memulai receiver TLS 1.3 satu-koneksi pada port ephemeral untuk pengujian terisolasi.
async fn spawn_test_receiver(
    receive_dir: PathBuf,
    decision_fn: impl FnOnce(Vec<String>) -> IncomingApproval + Send + 'static,
) -> (
    u16,
    String,
    mpsc::UnboundedReceiver<TransferEvent>,
    Arc<Mutex<HashMap<String, watch::Sender<bool>>>>,
) {
    let server_tls = TlsIdentity::generate("receiver-peer").expect("receiver tls");
    let server_fp = server_tls.fingerprint_hex.clone();
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind receiver");
    let port = listener.local_addr().expect("addr").port();

    let (conn_tx, _conn_rx) = mpsc::unbounded_channel();
    let (raw_transfer_tx, mut raw_transfer_rx) = mpsc::unbounded_channel();
    let (out_tx, out_rx) = mpsc::unbounded_channel();
    let cancel_registry = Arc::new(Mutex::new(HashMap::new()));

    let local_identity = LocalIdentity {
        device_id: "receiver-peer".to_string(),
        device_name: "Receiver-PC".to_string(),
        device_type: DeviceType::Windows,
        listen_port: port,
        cert_fingerprint: server_fp.clone(),
        receive_folder: receive_dir,
        receive_ready: true,
    };

    let registry_clone = cancel_registry.clone();
    tokio::spawn(async move {
        if let Ok((tcp, addr)) = listener.accept().await {
            if let Ok(tls) = server_tls.acceptor.accept(tcp).await {
                dispatch_incoming_tls_stream(
                    tls,
                    addr,
                    &local_identity,
                    registry_clone,
                    conn_tx,
                    raw_transfer_tx,
                    None,
                )
                .await;
            }
        }
    });

    // Auto-handler untuk IncomingOffer sesuai skenario uji (Accept / Reject / Conflict)
    tokio::spawn(async move {
        let mut decision_opt = Some(decision_fn);
        while let Some(ev) = raw_transfer_rx.recv().await {
            match ev {
                TransferEvent::IncomingOffer(handle) => {
                    if let Some(f) = decision_opt.take() {
                        let approval = f(handle.request.conflicting_files.clone());
                        let _ = handle.decision_tx.send(approval);
                    }
                }
                other => {
                    let _ = out_tx.send(other);
                }
            }
        }
    });

    (port, server_fp, out_rx, cancel_registry)
}

fn make_sender_identity() -> LocalIdentity {
    let tls = TlsIdentity::generate("sender-peer").expect("sender tls");
    LocalIdentity {
        device_id: "sender-peer".to_string(),
        device_name: "Sender-PC".to_string(),
        device_type: DeviceType::Windows,
        listen_port: 53318,
        cert_fingerprint: tls.fingerprint_hex,
        receive_folder: PathBuf::from("."),
        receive_ready: true,
    }
}

async fn wait_terminal_event(rx: &mut mpsc::UnboundedReceiver<TransferEvent>) -> TransferEvent {
    while let Some(ev) = rx.recv().await {
        match ev {
            TransferEvent::Progress(_) => continue,
            terminal => return terminal,
        }
    }
    panic!("transfer event channel closed without terminal event");
}

#[test]
fn security_rejects_path_traversal_and_reserved_windows_names() {
    assert!(validate_file_name("../secret.txt").is_err());
    assert!(validate_file_name("..\\secret.txt").is_err());
    assert!(validate_file_name("sub/dir/file.txt").is_err());
    assert!(validate_file_name("C:\\Windows\\win.ini").is_err());
    assert!(validate_file_name("CON.txt").is_err());
    assert!(validate_file_name("nul").is_err());
    assert!(validate_file_name("bad\0name.txt").is_err());
    assert!(validate_file_name("trailing.").is_err());

    // Nama Unicode yang sah harus diterima
    assert!(validate_file_name("Laporan_Keuangan_2026_日本語.pdf").is_ok());
}

#[tokio::test]
async fn scenario_1_send_single_small_unicode_file_verified_sha256() {
    let src_dir = TestDir::new("s1-src");
    let dst_dir = TestDir::new("s1-dst");

    let file_name = "Catatan_Desain_日本語.txt";
    let src_path = src_dir.path().join(file_name);
    std::fs::write(&src_path, "Halo Ferrash TLS 1.3 + SHA-256! 🚀").expect("write src");

    let save_dir = dst_dir.path().to_path_buf();
    let (port, fp, mut recv_rx, _) =
        spawn_test_receiver(save_dir.clone(), move |_| IncomingApproval {
            accepted: true,
            conflict_resolution: ConflictResolution::Rename,
            save_dir,
            reason: None,
        })
        .await;

    let (send_tx, mut send_rx) = mpsc::unbounded_channel();
    let (_cancel_tx, cancel_rx) = watch::channel(false);

    run_send_transfer(
        SendTransferRequest {
            transfer_id: "tx-small-1".to_string(),
            target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            target_port: port,
            target_name: "Receiver-PC".to_string(),
            expected_fingerprint: Some(fp),
            files: vec![SelectedFile::from_path(src_path.clone())],
            local: make_sender_identity(),
        },
        cancel_rx,
        send_tx,
        None,
    )
    .await;

    let send_end = wait_terminal_event(&mut send_rx).await;
    assert!(matches!(send_end, TransferEvent::Completed { .. }));

    let recv_end = wait_terminal_event(&mut recv_rx).await;
    let saved_path = match recv_end {
        TransferEvent::Completed { saved_paths, .. } => saved_paths[0].clone(),
        _ => panic!("expected receiver Completed"),
    };

    assert_eq!(saved_path.file_name().unwrap().to_string_lossy(), file_name);
    assert_eq!(sha256_file(&src_path), sha256_file(&saved_path));
    assert_eq!(count_part_files(dst_dir.path()), 0);
}

#[tokio::test]
async fn scenario_2_send_multiple_files_batch() {
    let src_dir = TestDir::new("s2-src");
    let dst_dir = TestDir::new("s2-dst");

    let files_spec = [
        ("doc1.txt", vec![b'A'; 1_234]),
        ("photo2.bin", vec![0x5Au8; 150_000]),
        ("archive3.zip", vec![0x99u8; 320_500]),
    ];

    let mut selected = Vec::new();
    let mut expected_hashes = Vec::new();
    for (name, data) in &files_spec {
        let p = src_dir.path().join(name);
        std::fs::write(&p, data).expect("write batch file");
        expected_hashes.push(((*name).to_string(), sha256_file(&p)));
        selected.push(SelectedFile::from_path(p));
    }

    let save_dir = dst_dir.path().to_path_buf();
    let (port, fp, mut recv_rx, _) =
        spawn_test_receiver(save_dir.clone(), move |_| IncomingApproval {
            accepted: true,
            conflict_resolution: ConflictResolution::Rename,
            save_dir,
            reason: None,
        })
        .await;

    let (send_tx, mut send_rx) = mpsc::unbounded_channel();
    let (_cancel_tx, cancel_rx) = watch::channel(false);

    run_send_transfer(
        SendTransferRequest {
            transfer_id: "tx-multi-2".to_string(),
            target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            target_port: port,
            target_name: "Receiver-PC".to_string(),
            expected_fingerprint: Some(fp),
            files: selected,
            local: make_sender_identity(),
        },
        cancel_rx,
        send_tx,
        None,
    )
    .await;

    assert!(matches!(
        wait_terminal_event(&mut send_rx).await,
        TransferEvent::Completed { .. }
    ));

    let recv_end = wait_terminal_event(&mut recv_rx).await;
    let saved_paths = match recv_end {
        TransferEvent::Completed { saved_paths, .. } => saved_paths,
        _ => panic!("expected Completed for batch"),
    };
    assert_eq!(saved_paths.len(), 3);

    for ((expected_name, expected_hash), saved_path) in
        expected_hashes.iter().zip(saved_paths.iter())
    {
        assert_eq!(
            saved_path.file_name().unwrap().to_string_lossy(),
            expected_name.as_str()
        );
        assert_eq!(sha256_file(saved_path), *expected_hash);
    }
}

#[tokio::test]
async fn scenario_3_send_large_file_streaming_12mb_verified_sha256() {
    let src_dir = TestDir::new("s3-src");
    let dst_dir = TestDir::new("s3-dst");

    // 12 MB (~192 chunk 64 KB) dengan pola deterministik non-seragam
    let src_path = src_dir.path().join("large_video_sample.bin");
    let total_size: usize = 12 * 1024 * 1024 + 371;
    let mut data = Vec::with_capacity(total_size);
    for i in 0..total_size {
        data.push(((i.wrapping_mul(31) ^ (i >> 7)) & 0xFF) as u8);
    }
    std::fs::write(&src_path, &data).expect("write 12MB file");
    let expected_hash = sha256_file(&src_path);

    let save_dir = dst_dir.path().to_path_buf();
    let (port, fp, mut recv_rx, _) =
        spawn_test_receiver(save_dir.clone(), move |_| IncomingApproval {
            accepted: true,
            conflict_resolution: ConflictResolution::Rename,
            save_dir,
            reason: None,
        })
        .await;

    let (send_tx, mut send_rx) = mpsc::unbounded_channel();
    let (_cancel_tx, cancel_rx) = watch::channel(false);

    run_send_transfer(
        SendTransferRequest {
            transfer_id: "tx-large-3".to_string(),
            target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            target_port: port,
            target_name: "Receiver-PC".to_string(),
            expected_fingerprint: Some(fp),
            files: vec![SelectedFile::from_path(src_path)],
            local: make_sender_identity(),
        },
        cancel_rx,
        send_tx,
        None,
    )
    .await;

    assert!(matches!(
        wait_terminal_event(&mut send_rx).await,
        TransferEvent::Completed { .. }
    ));

    let saved = match wait_terminal_event(&mut recv_rx).await {
        TransferEvent::Completed { saved_paths, .. } => saved_paths[0].clone(),
        _ => panic!("expected large file Completed"),
    };

    assert_eq!(std::fs::metadata(&saved).unwrap().len(), total_size as u64);
    assert_eq!(sha256_file(&saved), expected_hash);
    assert_eq!(count_part_files(dst_dir.path()), 0);
}

#[tokio::test]
async fn scenario_4_reject_incoming_transfer_writes_nothing() {
    let src_dir = TestDir::new("s4-src");
    let dst_dir = TestDir::new("s4-dst");

    let src_path = src_dir.path().join("do_not_save.txt");
    std::fs::write(&src_path, b"secret content").expect("write src");

    let save_dir = dst_dir.path().to_path_buf();
    let (port, fp, mut recv_rx, _) =
        spawn_test_receiver(save_dir.clone(), move |_| IncomingApproval {
            accepted: false,
            conflict_resolution: ConflictResolution::Cancel,
            save_dir,
            reason: Some("User declined transfer.".to_string()),
        })
        .await;

    let (send_tx, mut send_rx) = mpsc::unbounded_channel();
    let (_cancel_tx, cancel_rx) = watch::channel(false);

    run_send_transfer(
        SendTransferRequest {
            transfer_id: "tx-reject-4".to_string(),
            target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            target_port: port,
            target_name: "Receiver-PC".to_string(),
            expected_fingerprint: Some(fp),
            files: vec![SelectedFile::from_path(src_path)],
            local: make_sender_identity(),
        },
        cancel_rx,
        send_tx,
        None,
    )
    .await;

    assert!(matches!(
        wait_terminal_event(&mut send_rx).await,
        TransferEvent::Cancelled { .. }
    ));
    assert!(matches!(
        wait_terminal_event(&mut recv_rx).await,
        TransferEvent::Cancelled { .. }
    ));
    assert!(!dst_dir.path().join("do_not_save.txt").exists());
    assert_eq!(count_part_files(dst_dir.path()), 0);
}

#[tokio::test]
async fn scenario_5_cancel_mid_transfer_cleans_up_part_files() {
    let src_dir = TestDir::new("s5-src");
    let dst_dir = TestDir::new("s5-dst");

    // 20 MB agar cukup waktu untuk memicu pembatalan tepat di tengah pengiriman
    let src_path = src_dir.path().join("cancel_me.bin");
    std::fs::write(&src_path, vec![0x42u8; 20 * 1024 * 1024]).expect("write 20MB");

    let save_dir = dst_dir.path().to_path_buf();
    let (port, fp, mut recv_rx, _) =
        spawn_test_receiver(save_dir.clone(), move |_| IncomingApproval {
            accepted: true,
            conflict_resolution: ConflictResolution::Rename,
            save_dir,
            reason: None,
        })
        .await;

    let (send_tx, mut send_rx) = mpsc::unbounded_channel();
    let (cancel_tx, cancel_rx) = watch::channel(false);

    let send_task = tokio::spawn(run_send_transfer(
        SendTransferRequest {
            transfer_id: "tx-cancel-5".to_string(),
            target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            target_port: port,
            target_name: "Receiver-PC".to_string(),
            expected_fingerprint: Some(fp),
            files: vec![SelectedFile::from_path(src_path)],
            local: make_sender_identity(),
        },
        cancel_rx,
        send_tx,
        None,
    ));

    // Tunggu hingga transfer mulai mengirim chunk lalu langsung batalkan!
    let mut cancelled_triggered = false;
    let mut send_terminal = None;
    while let Some(ev) = send_rx.recv().await {
        match ev {
            TransferEvent::Progress(p) => {
                if !cancelled_triggered
                    && p.status == file_transfer::models::transfer::TransferStatus::Transferring
                {
                    let _ = cancel_tx.send(true);
                    cancelled_triggered = true;
                }
            }
            terminal => {
                send_terminal = Some(terminal);
                break;
            }
        }
    }

    let _ = send_task.await;
    assert!(matches!(
        send_terminal,
        Some(TransferEvent::Cancelled { .. })
    ));

    let recv_end = wait_terminal_event(&mut recv_rx).await;
    assert!(matches!(
        recv_end,
        TransferEvent::Cancelled { .. } | TransferEvent::Failed { .. }
    ));

    // File final tidak boleh tercipta dan file sementara .part wajib bersih!
    assert!(!dst_dir.path().join("cancel_me.bin").exists());
    assert_eq!(count_part_files(dst_dir.path()), 0);
}

#[tokio::test]
async fn scenario_6_duplicate_file_handles_rename_replace_and_cancel() {
    let src_dir = TestDir::new("s6-src");
    let dst_dir = TestDir::new("s6-dst");

    let existing_path = dst_dir.path().join("report.txt");
    std::fs::write(&existing_path, b"OLD_CONTENT").expect("write existing");

    let src_path = src_dir.path().join("report.txt");
    std::fs::write(&src_path, b"NEW_CONTENT_V2").expect("write new");

    // 6A. ConflictResolution::Cancel -> file lama tetap utuh!
    {
        let save_dir = dst_dir.path().to_path_buf();
        let (port, fp, mut recv_rx, _) = spawn_test_receiver(save_dir.clone(), move |conflicts| {
            assert_eq!(conflicts, vec!["report.txt".to_string()]);
            IncomingApproval {
                accepted: true,
                conflict_resolution: ConflictResolution::Cancel,
                save_dir,
                reason: None,
            }
        })
        .await;

        let (send_tx, mut send_rx) = mpsc::unbounded_channel();
        let (_c_tx, c_rx) = watch::channel(false);
        run_send_transfer(
            SendTransferRequest {
                transfer_id: "tx-dup-cancel".to_string(),
                target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                target_port: port,
                target_name: "Receiver-PC".to_string(),
                expected_fingerprint: Some(fp),
                files: vec![SelectedFile::from_path(src_path.clone())],
                local: make_sender_identity(),
            },
            c_rx,
            send_tx,
            None,
        )
        .await;

        assert!(matches!(
            wait_terminal_event(&mut send_rx).await,
            TransferEvent::Cancelled { .. }
        ));
        assert!(matches!(
            wait_terminal_event(&mut recv_rx).await,
            TransferEvent::Cancelled { .. }
        ));
        assert_eq!(std::fs::read(&existing_path).unwrap(), b"OLD_CONTENT");
    }

    // 6B. ConflictResolution::Rename -> file lama utuh, file baru jadi `report (1).txt`
    {
        let save_dir = dst_dir.path().to_path_buf();
        let (port, fp, mut recv_rx, _) =
            spawn_test_receiver(save_dir.clone(), move |_| IncomingApproval {
                accepted: true,
                conflict_resolution: ConflictResolution::Rename,
                save_dir,
                reason: None,
            })
            .await;

        let (send_tx, mut send_rx) = mpsc::unbounded_channel();
        let (_c_tx, c_rx) = watch::channel(false);
        run_send_transfer(
            SendTransferRequest {
                transfer_id: "tx-dup-rename".to_string(),
                target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                target_port: port,
                target_name: "Receiver-PC".to_string(),
                expected_fingerprint: Some(fp),
                files: vec![SelectedFile::from_path(src_path.clone())],
                local: make_sender_identity(),
            },
            c_rx,
            send_tx,
            None,
        )
        .await;

        assert!(matches!(
            wait_terminal_event(&mut send_rx).await,
            TransferEvent::Completed { .. }
        ));
        let saved = match wait_terminal_event(&mut recv_rx).await {
            TransferEvent::Completed { saved_paths, .. } => saved_paths[0].clone(),
            _ => panic!("expected Rename Completed"),
        };
        assert_eq!(
            saved.file_name().unwrap().to_string_lossy(),
            "report (1).txt"
        );
        assert_eq!(std::fs::read(&existing_path).unwrap(), b"OLD_CONTENT");
        assert_eq!(std::fs::read(&saved).unwrap(), b"NEW_CONTENT_V2");
    }

    // 6C. ConflictResolution::Replace -> menimpa secara eksplisit atas persetujuan pengguna
    {
        let save_dir = dst_dir.path().to_path_buf();
        let (port, fp, mut recv_rx, _) =
            spawn_test_receiver(save_dir.clone(), move |_| IncomingApproval {
                accepted: true,
                conflict_resolution: ConflictResolution::Replace,
                save_dir,
                reason: None,
            })
            .await;

        let (send_tx, mut send_rx) = mpsc::unbounded_channel();
        let (_c_tx, c_rx) = watch::channel(false);
        run_send_transfer(
            SendTransferRequest {
                transfer_id: "tx-dup-replace".to_string(),
                target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                target_port: port,
                target_name: "Receiver-PC".to_string(),
                expected_fingerprint: Some(fp),
                files: vec![SelectedFile::from_path(src_path)],
                local: make_sender_identity(),
            },
            c_rx,
            send_tx,
            None,
        )
        .await;

        assert!(matches!(
            wait_terminal_event(&mut send_rx).await,
            TransferEvent::Completed { .. }
        ));
        assert!(matches!(
            wait_terminal_event(&mut recv_rx).await,
            TransferEvent::Completed { .. }
        ));
        assert_eq!(std::fs::read(&existing_path).unwrap(), b"NEW_CONTENT_V2");
    }
}

#[tokio::test]
async fn scenario_7_and_8_disconnect_mid_stream_and_sha256_mismatch_discard_temp_files() {
    // 7. Putus koneksi tiba-tiba di tengah chunk -> receiver harus Failed & hapus `.part`
    {
        let dst_dir = TestDir::new("s7-disconnect");
        let save_dir = dst_dir.path().to_path_buf();
        let (port, fp, mut recv_rx, _) =
            spawn_test_receiver(save_dir.clone(), move |_| IncomingApproval {
                accepted: true,
                conflict_resolution: ConflictResolution::Rename,
                save_dir,
                reason: None,
            })
            .await;

        let (connector, _) = build_tls_connector(Some(fp)).expect("connector");
        let tcp = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port)))
            .await
            .expect("tcp connect");
        let mut tls = connector
            .connect(ferrash_server_name().unwrap(), tcp)
            .await
            .expect("tls connect");

        write_frame(
            &mut tls,
            &ProtocolMessage::TransferOffer {
                transfer_id: "tx-drop-7".to_string(),
                sender_id: "rogue-sender".to_string(),
                sender_name: "Drop-PC".to_string(),
                sender_type: DeviceType::Windows,
                protocol_version: PROTOCOL_VERSION.to_string(),
                sender_fingerprint: None,
                files: vec![TransferFileMeta {
                    name: "interrupted.bin".to_string(),
                    size_bytes: 50_000,
                    relative_path: None,
                }],
            },
        )
        .await
        .unwrap();

        let dec = read_frame(&mut tls).await.unwrap();
        assert!(matches!(
            dec,
            ProtocolMessage::TransferDecision { accepted: true, .. }
        ));

        write_frame(
            &mut tls,
            &ProtocolMessage::FileStart {
                transfer_id: "tx-drop-7".to_string(),
                file_index: 0,
                file_name: "interrupted.bin".to_string(),
                size_bytes: 50_000,
            },
        )
        .await
        .unwrap();
        write_chunk_frame(&mut tls, &[1u8; 4096]).await.unwrap();
        tls.flush().await.unwrap();
        // Putuskan koneksi paksa tanpa mengirim sisa byte!
        drop(tls);

        let end = wait_terminal_event(&mut recv_rx).await;
        assert!(matches!(
            end,
            TransferEvent::Failed {
                direction: TransferDirection::Received,
                ..
            }
        ));
        assert!(!dst_dir.path().join("interrupted.bin").exists());
        assert_eq!(count_part_files(dst_dir.path()), 0);
    }

    // 8. Checksum SHA-256 tidak cocok -> receiver WAJIB menolak & menghapus file `.part`!
    {
        let dst_dir = TestDir::new("s8-sha256");
        let save_dir = dst_dir.path().to_path_buf();
        let (port, fp, mut recv_rx, _) =
            spawn_test_receiver(save_dir.clone(), move |_| IncomingApproval {
                accepted: true,
                conflict_resolution: ConflictResolution::Rename,
                save_dir,
                reason: None,
            })
            .await;

        let (connector, _) = build_tls_connector(Some(fp)).expect("connector");
        let tcp = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port)))
            .await
            .expect("tcp connect");
        let mut tls = connector
            .connect(ferrash_server_name().unwrap(), tcp)
            .await
            .expect("tls connect");

        write_frame(
            &mut tls,
            &ProtocolMessage::TransferOffer {
                transfer_id: "tx-corrupt-8".to_string(),
                sender_id: "corrupt-sender".to_string(),
                sender_name: "Corrupt-PC".to_string(),
                sender_type: DeviceType::Windows,
                protocol_version: PROTOCOL_VERSION.to_string(),
                sender_fingerprint: None,
                files: vec![TransferFileMeta {
                    name: "tampered.txt".to_string(),
                    size_bytes: 11,
                    relative_path: None,
                }],
            },
        )
        .await
        .unwrap();

        let _ = read_frame(&mut tls).await.unwrap();
        write_frame(
            &mut tls,
            &ProtocolMessage::FileStart {
                transfer_id: "tx-corrupt-8".to_string(),
                file_index: 0,
                file_name: "tampered.txt".to_string(),
                size_bytes: 11,
            },
        )
        .await
        .unwrap();
        write_chunk_frame(&mut tls, b"hello world").await.unwrap();
        // Kirim SHA-256 palsu yang tidak cocok dengan "hello world"
        write_frame(
            &mut tls,
            &ProtocolMessage::FileDone {
                transfer_id: "tx-corrupt-8".to_string(),
                file_index: 0,
                sha256: "0".repeat(64),
            },
        )
        .await
        .unwrap();

        let reply = read_frame(&mut tls).await.unwrap();
        assert!(matches!(
            reply,
            ProtocolMessage::FileVerified { ok: false, .. }
        ));

        let end = wait_terminal_event(&mut recv_rx).await;
        match end {
            TransferEvent::Failed { error, .. } => {
                assert!(
                    error.contains("SHA-256"),
                    "expected SHA-256 error, got: {error}"
                );
            }
            _ => panic!("expected Failed on SHA-256 mismatch"),
        }
        assert!(!dst_dir.path().join("tampered.txt").exists());
        assert_eq!(count_part_files(dst_dir.path()), 0);
    }
}
