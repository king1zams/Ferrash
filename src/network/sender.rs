//! Engine pengiriman file Ferrash (`sender.rs`) — Streaming 64 KB di atas TLS 1.3 + SHA-256.
//!
//! Fitur:
//! - Membaca file secara streaming dalam potongan 64 KB (tidak pernah memuat seluruh file ke RAM).
//! - Menghitung SHA-256 sambil membaca potongan file, lalu menunggu konfirmasi `FileVerified` penerima.
//! - Mendukung pembatalan (`Cancel`) secara instan baik saat menunggu persetujuan maupun saat transfer.

use crate::config::PROTOCOL_VERSION;
use crate::models::transfer::{SelectedFile, TransferDirection, TransferStatus};
use crate::network::connection::{LocalIdentity, CONNECT_TIMEOUT, HANDSHAKE_TIMEOUT};
use crate::network::protocol::{
    read_frame, write_chunk_frame_coalesced, write_frame, ProtocolMessage, TransferFileMeta,
    CHUNK_SIZE,
};
use crate::network::tls::{
    build_tls_connector_with_client_auth, ferrash_server_name, TlsIdentity,
};
use crate::network::transfer::{
    digest_to_hex, summarize_file_names, SpeedTracker, TransferEvent, TransferProgressUpdate,
};
use crate::network::v2_engine::graceful_tls_shutdown;
use crate::storage::file_manager::validate_file_name;
use sha2::{Digest, Sha256};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;

/// Batas waktu maksimum menunggu pengguna penerima menekan Accept/Reject (120 detik).
pub const APPROVAL_WAIT_TIMEOUT: Duration = Duration::from_secs(120);
/// Batas waktu membaca/menulis satu chunk atau frame kontrol saat transfer aktif.
pub const STREAM_IO_TIMEOUT: Duration = Duration::from_secs(15);

/// Parameter lengkap untuk menjalankan satu sesi pengiriman file.
pub struct SendTransferRequest {
    pub transfer_id: String,
    pub target_ip: IpAddr,
    pub target_port: u16,
    pub target_name: String,
    pub expected_fingerprint: Option<String>,
    pub files: Vec<SelectedFile>,
    pub local: LocalIdentity,
}

/// Menjalankan pengiriman satu atau banyak file secara asynchronous di atas TLS 1.3.
pub async fn run_send_transfer(
    req: SendTransferRequest,
    cancel_rx: watch::Receiver<bool>,
    event_tx: mpsc::UnboundedSender<TransferEvent>,
    repaint_ctx: Option<egui::Context>,
) {
    run_send_transfer_with_identity(req, None, cancel_rx, event_tx, repaint_ctx).await;
}

/// Menjalankan pengiriman file dengan menyajikan sertifikat klien TLS lokal untuk autentikasi peer.
pub async fn run_send_transfer_with_identity(
    req: SendTransferRequest,
    client_identity: Option<TlsIdentity>,
    mut cancel_rx: watch::Receiver<bool>,
    event_tx: mpsc::UnboundedSender<TransferEvent>,
    repaint_ctx: Option<egui::Context>,
) {
    let file_names: Vec<String> = req.files.iter().map(|f| f.name.clone()).collect();
    let summary_name = summarize_file_names(&file_names);
    let total_files = req.files.len();

    // Validasi & baca ukuran aktual file dari disk secara aman sebelum membuka koneksi.
    let mut validated_files: Vec<(SelectedFile, TransferFileMeta)> =
        Vec::with_capacity(total_files);
    let mut total_bytes: u64 = 0;

    for file in &req.files {
        let valid_name = match validate_file_name(&file.name) {
            Ok(n) => n,
            Err(err) => {
                emit_failed(
                    &event_tx,
                    &repaint_ctx,
                    &req.transfer_id,
                    &req.target_name,
                    &summary_name,
                    total_bytes,
                    format!("File '{}' cannot be sent: {err}", file.name),
                );
                return;
            }
        };

        let meta = match tokio::fs::metadata(&file.path).await {
            Ok(m) if m.is_file() => m,
            Ok(_) => {
                emit_failed(
                    &event_tx,
                    &repaint_ctx,
                    &req.transfer_id,
                    &req.target_name,
                    &summary_name,
                    total_bytes,
                    format!("'{}' is not a regular file.", file.name),
                );
                return;
            }
            Err(err) => {
                emit_failed(
                    &event_tx,
                    &repaint_ctx,
                    &req.transfer_id,
                    &req.target_name,
                    &summary_name,
                    total_bytes,
                    format!("Cannot read file '{}': {err}", file.name),
                );
                return;
            }
        };

        let size_bytes = meta.len();
        total_bytes = total_bytes.saturating_add(size_bytes);
        validated_files.push((
            file.clone(),
            TransferFileMeta {
                name: valid_name,
                size_bytes,
                relative_path: file.relative_path.clone(),
            },
        ));
    }

    if validated_files.is_empty() {
        emit_failed(
            &event_tx,
            &repaint_ctx,
            &req.transfer_id,
            &req.target_name,
            &summary_name,
            0,
            "No files selected to send.".to_string(),
        );
        return;
    }

    // 1. Connecting (TCP + TLS 1.3)
    emit_progress(
        &event_tx,
        &repaint_ctx,
        TransferProgressUpdate {
            transfer_id: req.transfer_id.clone(),
            direction: TransferDirection::Sent,
            peer_name: req.target_name.clone(),
            current_file_name: summary_name.clone(),
            current_file_index: 0,
            total_files,
            transferred_bytes: 0,
            total_bytes,
            speed_mb_s: 0.0,
            eta_seconds: None,
            status: TransferStatus::Connecting,
            detail_message: Some(format!(
                "Establishing TLS 1.3 connection to {}...",
                req.target_name
            )),
        },
    );

    if *cancel_rx.borrow() {
        emit_cancelled(
            &event_tx,
            &repaint_ctx,
            &req.transfer_id,
            &req.target_name,
            &summary_name,
            total_bytes,
            "Cancelled before connecting.".to_string(),
        );
        return;
    }

    let target_addr = SocketAddr::new(req.target_ip, req.target_port);
    crate::network::errors::log_security_or_net(
        "V1Sender",
        "tcp_connect_started",
        &[
            ("transfer_id", &req.transfer_id),
            ("target", &target_addr.to_string()),
            ("family", if req.target_ip.is_ipv4() { "IPv4" } else { "IPv6" }),
        ],
    );
    let tcp_stream = match timeout(CONNECT_TIMEOUT, TcpStream::connect(target_addr)).await {
        Ok(Ok(s)) => {
            let _ = s.set_nodelay(true);
            s
        }
        Ok(Err(err)) => {
            crate::network::errors::log_security_or_net(
                "V1Sender",
                "TCP_CONNECT_FAILURE",
                &[
                    ("transfer_id", &req.transfer_id),
                    ("target", &target_addr.to_string()),
                    ("kind", &format!("{:?}", err.kind())),
                    ("err", &err.to_string()),
                ],
            );
            emit_failed(
                &event_tx,
                &repaint_ctx,
                &req.transfer_id,
                &req.target_name,
                &summary_name,
                total_bytes,
                format!("Could not connect to {target_addr}: {err}"),
            );
            return;
        }
        Err(_) => {
            crate::network::errors::log_security_or_net(
                "V1Sender",
                "TCP_TIMEOUT",
                &[
                    ("transfer_id", &req.transfer_id),
                    ("target", &target_addr.to_string()),
                ],
            );
            emit_failed(
                &event_tx,
                &repaint_ctx,
                &req.transfer_id,
                &req.target_name,
                &summary_name,
                total_bytes,
                format!("Connection to {target_addr} timed out."),
            );
            return;
        }
    };

    let (connector, _captured_fp) = match build_tls_connector_with_client_auth(
        req.expected_fingerprint.clone(),
        client_identity.as_ref(),
    ) {
        Ok(c) => c,
        Err(err) => {
            emit_failed(
                &event_tx,
                &repaint_ctx,
                &req.transfer_id,
                &req.target_name,
                &summary_name,
                total_bytes,
                err,
            );
            return;
        }
    };

    let server_name = match ferrash_server_name() {
        Ok(sn) => sn,
        Err(err) => {
            emit_failed(
                &event_tx,
                &repaint_ctx,
                &req.transfer_id,
                &req.target_name,
                &summary_name,
                total_bytes,
                err,
            );
            return;
        }
    };

    let mut tls_stream = match timeout(
        HANDSHAKE_TIMEOUT,
        connector.connect(server_name, tcp_stream),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            emit_failed(
                &event_tx,
                &repaint_ctx,
                &req.transfer_id,
                &req.target_name,
                &summary_name,
                total_bytes,
                format!("TLS handshake failed: {err}"),
            );
            return;
        }
        Err(_) => {
            emit_failed(
                &event_tx,
                &repaint_ctx,
                &req.transfer_id,
                &req.target_name,
                &summary_name,
                total_bytes,
                "TLS handshake timed out.".to_string(),
            );
            return;
        }
    };

    // 2. Kirim TransferOffer dan tunggu keputusan eksplisit penerima
    let offer = ProtocolMessage::TransferOffer {
        transfer_id: req.transfer_id.clone(),
        sender_id: req.local.device_id.clone(),
        sender_name: req.local.device_name.clone(),
        sender_type: req.local.device_type,
        protocol_version: PROTOCOL_VERSION.to_string(),
        sender_fingerprint: Some(req.local.cert_fingerprint.clone()),
        files: validated_files.iter().map(|(_, m)| m.clone()).collect(),
    };

    if let Err(err) = timeout(HANDSHAKE_TIMEOUT, write_frame(&mut tls_stream, &offer)).await {
        emit_failed(
            &event_tx,
            &repaint_ctx,
            &req.transfer_id,
            &req.target_name,
            &summary_name,
            total_bytes,
            format!("Failed to send transfer offer: {err}"),
        );
        return;
    }

    emit_progress(
        &event_tx,
        &repaint_ctx,
        TransferProgressUpdate {
            transfer_id: req.transfer_id.clone(),
            direction: TransferDirection::Sent,
            peer_name: req.target_name.clone(),
            current_file_name: summary_name.clone(),
            current_file_index: 0,
            total_files,
            transferred_bytes: 0,
            total_bytes,
            speed_mb_s: 0.0,
            eta_seconds: None,
            status: TransferStatus::Waiting,
            detail_message: Some(format!("Waiting for {} to accept...", req.target_name)),
        },
    );

    let decision_msg = tokio::select! {
        changed = cancel_rx.changed() => {
            if changed.is_ok() && *cancel_rx.borrow() {
                let cancel = ProtocolMessage::TransferCancel {
                    transfer_id: req.transfer_id.clone(),
                    reason: "Cancelled by sender while waiting for approval.".to_string(),
                };
                let _ = timeout(Duration::from_secs(2), write_frame(&mut tls_stream, &cancel)).await;
                emit_cancelled(
                    &event_tx,
                    &repaint_ctx,
                    &req.transfer_id,
                    &req.target_name,
                    &summary_name,
                    total_bytes,
                    "Cancelled by sender.".to_string(),
                );
                return;
            }
            return;
        }
        res = timeout(APPROVAL_WAIT_TIMEOUT, read_frame(&mut tls_stream)) => {
            match res {
                Ok(Ok(m)) => m,
                Ok(Err(err)) => {
                    emit_failed(
                        &event_tx,
                        &repaint_ctx,
                        &req.transfer_id,
                        &req.target_name,
                        &summary_name,
                        total_bytes,
                        format!("Connection closed before approval: {err}"),
                    );
                    return;
                }
                Err(_) => {
                    emit_failed(
                        &event_tx,
                        &repaint_ctx,
                        &req.transfer_id,
                        &req.target_name,
                        &summary_name,
                        total_bytes,
                        "Receiver did not respond to transfer request in time.".to_string(),
                    );
                    return;
                }
            }
        }
    };

    match decision_msg {
        ProtocolMessage::TransferDecision { accepted: true, .. } => {}
        ProtocolMessage::TransferDecision {
            accepted: false,
            reason,
            ..
        } => {
            emit_cancelled(
                &event_tx,
                &repaint_ctx,
                &req.transfer_id,
                &req.target_name,
                &summary_name,
                total_bytes,
                reason.unwrap_or_else(|| format!("Transfer rejected by {}.", req.target_name)),
            );
            return;
        }
        ProtocolMessage::TransferCancel { reason, .. } => {
            emit_cancelled(
                &event_tx,
                &repaint_ctx,
                &req.transfer_id,
                &req.target_name,
                &summary_name,
                total_bytes,
                reason,
            );
            return;
        }
        ProtocolMessage::Error { message, .. } => {
            emit_failed(
                &event_tx,
                &repaint_ctx,
                &req.transfer_id,
                &req.target_name,
                &summary_name,
                total_bytes,
                message,
            );
            return;
        }
        _ => {
            emit_failed(
                &event_tx,
                &repaint_ctx,
                &req.transfer_id,
                &req.target_name,
                &summary_name,
                total_bytes,
                "Unexpected response from receiver.".to_string(),
            );
            return;
        }
    }

    // 3. Streaming file satu per satu dalam potongan 64 KB coalesced + SHA-256 streaming
    let mut tracker = SpeedTracker::start();
    let mut overall_sent: u64 = 0;
    let mut coalesced_buf = vec![0u8; 5 + CHUNK_SIZE];

    for (idx, (selected, meta)) in validated_files.iter().enumerate() {
        let file_start = ProtocolMessage::FileStart {
            transfer_id: req.transfer_id.clone(),
            file_index: idx as u32,
            file_name: meta.name.clone(),
            size_bytes: meta.size_bytes,
        };

        if let Err(err) =
            timeout(STREAM_IO_TIMEOUT, write_frame(&mut tls_stream, &file_start)).await
        {
            emit_failed(
                &event_tx,
                &repaint_ctx,
                &req.transfer_id,
                &req.target_name,
                &summary_name,
                total_bytes,
                format!("Failed to start file '{}': {err}", meta.name),
            );
            return;
        }

        let mut file = match File::open(&selected.path).await {
            Ok(f) => f,
            Err(err) => {
                emit_failed(
                    &event_tx,
                    &repaint_ctx,
                    &req.transfer_id,
                    &req.target_name,
                    &summary_name,
                    total_bytes,
                    format!("Cannot open '{}': {err}", meta.name),
                );
                return;
            }
        };

        let mut hasher = Sha256::new();
        let (speed, eta) = tracker.metrics(overall_sent, total_bytes);
        emit_progress(
            &event_tx,
            &repaint_ctx,
            TransferProgressUpdate {
                transfer_id: req.transfer_id.clone(),
                direction: TransferDirection::Sent,
                peer_name: req.target_name.clone(),
                current_file_name: meta.name.clone(),
                current_file_index: idx + 1,
                total_files,
                transferred_bytes: overall_sent,
                total_bytes,
                speed_mb_s: speed,
                eta_seconds: eta,
                status: TransferStatus::Transferring,
                detail_message: Some(format!("Sending file {} of {}...", idx + 1, total_files)),
            },
        );

        loop {
            if *cancel_rx.borrow() {
                let cancel = ProtocolMessage::TransferCancel {
                    transfer_id: req.transfer_id.clone(),
                    reason: "Transfer cancelled by sender.".to_string(),
                };
                let _ = timeout(
                    Duration::from_secs(2),
                    write_frame(&mut tls_stream, &cancel),
                )
                .await;
                let _ = tls_stream.shutdown().await;
                emit_cancelled(
                    &event_tx,
                    &repaint_ctx,
                    &req.transfer_id,
                    &req.target_name,
                    &summary_name,
                    total_bytes,
                    "Transfer cancelled by sender.".to_string(),
                );
                return;
            }

            let bytes_read = match file.read(&mut coalesced_buf[5..5 + CHUNK_SIZE]).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) => {
                    emit_failed(
                        &event_tx,
                        &repaint_ctx,
                        &req.transfer_id,
                        &req.target_name,
                        &summary_name,
                        total_bytes,
                        format!("Disk read error on '{}': {err}", meta.name),
                    );
                    return;
                }
            };

            hasher.update(&coalesced_buf[5..5 + bytes_read]);

            match timeout(
                STREAM_IO_TIMEOUT,
                write_chunk_frame_coalesced(&mut tls_stream, &mut coalesced_buf, bytes_read),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    emit_failed(
                        &event_tx,
                        &repaint_ctx,
                        &req.transfer_id,
                        &req.target_name,
                        &summary_name,
                        total_bytes,
                        format!(
                            "Connection interrupted while sending '{}': {err}",
                            meta.name
                        ),
                    );
                    return;
                }
                Err(_) => {
                    emit_failed(
                        &event_tx,
                        &repaint_ctx,
                        &req.transfer_id,
                        &req.target_name,
                        &summary_name,
                        total_bytes,
                        format!("Timed out writing data for '{}'.", meta.name),
                    );
                    return;
                }
            }

            overall_sent = overall_sent.saturating_add(bytes_read as u64);

            if tracker.should_emit() {
                let (speed_mb_s, eta_seconds) = tracker.metrics(overall_sent, total_bytes);
                emit_progress(
                    &event_tx,
                    &repaint_ctx,
                    TransferProgressUpdate {
                        transfer_id: req.transfer_id.clone(),
                        direction: TransferDirection::Sent,
                        peer_name: req.target_name.clone(),
                        current_file_name: meta.name.clone(),
                        current_file_index: idx + 1,
                        total_files,
                        transferred_bytes: overall_sent,
                        total_bytes,
                        speed_mb_s,
                        eta_seconds,
                        status: TransferStatus::Transferring,
                        detail_message: Some(format!(
                            "Sending file {} of {}...",
                            idx + 1,
                            total_files
                        )),
                    },
                );
            }
        }

        // Kirim FileDone + SHA-256 lalu tunggu verifikasi penerima
        let sha256_hex = digest_to_hex(&hasher.finalize());
        let file_done = ProtocolMessage::FileDone {
            transfer_id: req.transfer_id.clone(),
            file_index: idx as u32,
            sha256: sha256_hex,
        };

        let (speed_mb_s, _) = tracker.metrics(overall_sent, total_bytes);
        emit_progress(
            &event_tx,
            &repaint_ctx,
            TransferProgressUpdate {
                transfer_id: req.transfer_id.clone(),
                direction: TransferDirection::Sent,
                peer_name: req.target_name.clone(),
                current_file_name: meta.name.clone(),
                current_file_index: idx + 1,
                total_files,
                transferred_bytes: overall_sent,
                total_bytes,
                speed_mb_s,
                eta_seconds: Some(0),
                status: TransferStatus::Verifying,
                detail_message: Some(format!("Verifying SHA-256 for '{}'...", meta.name)),
            },
        );

        if let Err(err) = timeout(STREAM_IO_TIMEOUT, write_frame(&mut tls_stream, &file_done)).await
        {
            emit_failed(
                &event_tx,
                &repaint_ctx,
                &req.transfer_id,
                &req.target_name,
                &summary_name,
                total_bytes,
                format!("Failed to finalize '{}': {err}", meta.name),
            );
            return;
        }

        let verify_reply = match timeout(STREAM_IO_TIMEOUT, read_frame(&mut tls_stream)).await {
            Ok(Ok(m)) => m,
            Ok(Err(err)) => {
                emit_failed(
                    &event_tx,
                    &repaint_ctx,
                    &req.transfer_id,
                    &req.target_name,
                    &summary_name,
                    total_bytes,
                    format!("Connection lost during SHA-256 verification: {err}"),
                );
                return;
            }
            Err(_) => {
                emit_failed(
                    &event_tx,
                    &repaint_ctx,
                    &req.transfer_id,
                    &req.target_name,
                    &summary_name,
                    total_bytes,
                    "Timed out waiting for receiver SHA-256 verification.".to_string(),
                );
                return;
            }
        };

        match verify_reply {
            ProtocolMessage::FileVerified {
                file_index,
                ok: true,
                ..
            } if file_index as usize == idx => {}
            ProtocolMessage::FileVerified {
                file_index,
                ok: true,
                ..
            } => {
                graceful_tls_shutdown(&mut tls_stream).await;
                emit_failed(
                    &event_tx,
                    &repaint_ctx,
                    &req.transfer_id,
                    &req.target_name,
                    &summary_name,
                    total_bytes,
                    format!(
                        "FileVerified index mismatch for '{}': expected {idx}, got {file_index}.",
                        meta.name
                    ),
                );
                return;
            }
            ProtocolMessage::FileVerified {
                ok: false, message, ..
            } => {
                emit_failed(
                    &event_tx,
                    &repaint_ctx,
                    &req.transfer_id,
                    &req.target_name,
                    &summary_name,
                    total_bytes,
                    message.unwrap_or_else(|| {
                        format!(
                            "SHA-256 verification failed on receiver for '{}'.",
                            meta.name
                        )
                    }),
                );
                return;
            }
            ProtocolMessage::TransferCancel { reason, .. } => {
                emit_cancelled(
                    &event_tx,
                    &repaint_ctx,
                    &req.transfer_id,
                    &req.target_name,
                    &summary_name,
                    total_bytes,
                    reason,
                );
                return;
            }
            _ => {
                emit_failed(
                    &event_tx,
                    &repaint_ctx,
                    &req.transfer_id,
                    &req.target_name,
                    &summary_name,
                    total_bytes,
                    "Unexpected verification response from receiver.".to_string(),
                );
                return;
            }
        }
    }

    // 4. Seluruh file berhasil dikirim & lolos verifikasi SHA-256
    let complete = ProtocolMessage::TransferComplete {
        transfer_id: req.transfer_id.clone(),
    };
    let _ = timeout(
        Duration::from_secs(3),
        write_frame(&mut tls_stream, &complete),
    )
    .await;
    graceful_tls_shutdown(&mut tls_stream).await;

    let _ = event_tx.send(TransferEvent::Completed {
        transfer_id: req.transfer_id,
        direction: TransferDirection::Sent,
        peer_name: req.target_name,
        summary_name,
        total_bytes,
        saved_paths: Vec::new(),
    });
    if let Some(ctx) = repaint_ctx {
        ctx.request_repaint();
    }
}

fn emit_progress(
    tx: &mpsc::UnboundedSender<TransferEvent>,
    repaint_ctx: &Option<egui::Context>,
    update: TransferProgressUpdate,
) {
    let _ = tx.send(TransferEvent::Progress(update));
    if let Some(ctx) = repaint_ctx {
        ctx.request_repaint();
    }
}

fn emit_cancelled(
    tx: &mpsc::UnboundedSender<TransferEvent>,
    repaint_ctx: &Option<egui::Context>,
    transfer_id: &str,
    peer_name: &str,
    summary_name: &str,
    total_bytes: u64,
    reason: String,
) {
    let _ = tx.send(TransferEvent::Cancelled {
        transfer_id: transfer_id.to_string(),
        direction: TransferDirection::Sent,
        peer_name: peer_name.to_string(),
        summary_name: summary_name.to_string(),
        total_bytes,
        reason,
    });
    if let Some(ctx) = repaint_ctx {
        ctx.request_repaint();
    }
}

fn emit_failed(
    tx: &mpsc::UnboundedSender<TransferEvent>,
    repaint_ctx: &Option<egui::Context>,
    transfer_id: &str,
    peer_name: &str,
    summary_name: &str,
    total_bytes: u64,
    error: String,
) {
    let _ = tx.send(TransferEvent::Failed {
        transfer_id: transfer_id.to_string(),
        direction: TransferDirection::Sent,
        peer_name: peer_name.to_string(),
        summary_name: summary_name.to_string(),
        total_bytes,
        error,
    });
    if let Some(ctx) = repaint_ctx {
        ctx.request_repaint();
    }
}
