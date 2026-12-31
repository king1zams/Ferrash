//! Engine penerimaan file Ferrash (`receiver.rs`) — Persetujuan eksplisit, anti path-traversal,
//! streaming 64 KB ke file sementara `.part`, dan verifikasi SHA-256 sebelum commit final.

use crate::config::TrustCheckResult;
use crate::models::device::DeviceType;
use crate::models::transfer::{IncomingTransferRequest, TransferDirection, TransferStatus};
use crate::network::protocol::{
    read_wire_frame, read_wire_frame_into, write_frame, ProtocolMessage, TransferFileMeta,
    WireFrame, WireFrameRef, CHUNK_SIZE, MAX_FILE_SIZE_BYTES,
};
use crate::network::sender::{APPROVAL_WAIT_TIMEOUT, STREAM_IO_TIMEOUT};
use crate::network::tls::format_short_fingerprint;
use crate::network::transfer::{
    digest_to_hex, summarize_file_names, IncomingApproval, IncomingOfferHandle, SpeedTracker,
    TransferEvent, TransferProgressUpdate,
};
use crate::network::v2_engine::{graceful_tls_shutdown, ConnectionLimits, ReceivePolicy};
use crate::storage::file_manager::{
    check_sufficient_disk_space, cleanup_empty_created_dirs, find_existing_conflicts_with_relpaths,
    resolve_safe_destination, resolve_safe_subdirectory_tracking,
    validate_manifest_paths_and_collisions, ConflictResolution, TempFileGuard,
};
use std::sync::Arc;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::timeout;

/// Informasi offer masuk yang sudah divalidasi oleh listener.
pub struct IncomingOfferPayload {
    pub transfer_id: String,
    pub sender_id: String,
    pub sender_name: String,
    pub sender_type: DeviceType,
    pub sender_addr: SocketAddr,
    pub sender_fingerprint: Option<String>,
    /// Fingerprint SHA-256 yang diverifikasi kriptografis dari sertifikat klien TLS 1.3.
    pub authenticated_fingerprint: Option<String>,
    pub files: Vec<TransferFileMeta>,
}

/// Menangani seluruh siklus penerimaan file untuk satu `TransferOffer` di atas stream TLS.
///
/// Prinsip keamanan:
/// - **Tidak pernah** menulis satu byte pun sebelum menerima `IncomingApproval { accepted: true }`.
/// - **Tidak pernah** menimpa file lama kecuali pengguna memilih `ConflictResolution::Replace`.
/// - Menulis ke file `.part` sementara, memverifikasi SHA-256, dan menghapus `.part` bila gagal/batal.
#[allow(clippy::too_many_arguments)]
pub async fn handle_incoming_transfer<S>(
    stream: S,
    offer: IncomingOfferPayload,
    default_receive_dir: PathBuf,
    receive_ready: bool,
    cancel_rx: watch::Receiver<bool>,
    event_tx: mpsc::UnboundedSender<TransferEvent>,
    repaint_ctx: Option<egui::Context>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_incoming_transfer_with_policy(
        stream,
        offer,
        default_receive_dir,
        receive_ready,
        None,
        cancel_rx,
        event_tx,
        repaint_ctx,
    )
    .await;
}

/// Legacy v1 incoming transfer handler with optional background `ReceivePolicy` (fixes V1-06, V1-07, V1-10, V1-11, V1-14).
#[allow(clippy::too_many_arguments)]
pub async fn handle_incoming_transfer_with_policy<S>(
    stream: S,
    offer: IncomingOfferPayload,
    default_receive_dir: PathBuf,
    receive_ready: bool,
    policy: Option<Arc<ReceivePolicy>>,
    cancel_rx: watch::Receiver<bool>,
    event_tx: mpsc::UnboundedSender<TransferEvent>,
    repaint_ctx: Option<egui::Context>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_incoming_transfer_with_policy_and_limits(
        stream,
        offer,
        default_receive_dir,
        receive_ready,
        policy,
        None,
        cancel_rx,
        event_tx,
        repaint_ctx,
    )
    .await;
}

/// Watchdog configuration for legacy v1 streaming transfers (R6 — matches Protocol v2 F9 guarantees).
#[derive(Debug, Clone, Copy)]
pub struct V1WatchdogConfig {
    pub progress_window: Duration,
    pub min_bytes_per_window: u64,
}

impl Default for V1WatchdogConfig {
    fn default() -> Self {
        Self {
            progress_window: Duration::from_secs(15),
            min_bytes_per_window: 16 * 1024,
        }
    }
}

/// Legacy v1 incoming transfer handler enforcing `ConnectionLimits` (pending approval cap,
/// active transfer concurrency cap, and atomic concurrent disk space reservations — F1, F4, F6).
#[allow(clippy::too_many_arguments)]
pub async fn handle_incoming_transfer_with_policy_and_limits<S>(
    stream: S,
    offer: IncomingOfferPayload,
    default_receive_dir: PathBuf,
    receive_ready: bool,
    policy: Option<Arc<ReceivePolicy>>,
    limits: Option<ConnectionLimits>,
    cancel_rx: watch::Receiver<bool>,
    event_tx: mpsc::UnboundedSender<TransferEvent>,
    repaint_ctx: Option<egui::Context>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_incoming_transfer_with_watchdog(
        stream,
        offer,
        default_receive_dir,
        receive_ready,
        policy,
        limits,
        V1WatchdogConfig::default(),
        cancel_rx,
        event_tx,
        repaint_ctx,
    )
    .await;
}

/// Legacy v1 incoming transfer handler with explicit streaming progress watchdog (R6).
#[allow(clippy::too_many_arguments)]
pub async fn handle_incoming_transfer_with_watchdog<S>(
    mut stream: S,
    offer: IncomingOfferPayload,
    default_receive_dir: PathBuf,
    receive_ready: bool,
    policy: Option<Arc<ReceivePolicy>>,
    limits: Option<ConnectionLimits>,
    watchdog: V1WatchdogConfig,
    mut cancel_rx: watch::Receiver<bool>,
    event_tx: mpsc::UnboundedSender<TransferEvent>,
    repaint_ctx: Option<egui::Context>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let file_names: Vec<String> = offer.files.iter().map(|f| f.name.clone()).collect();
    let summary_name = summarize_file_names(&file_names);
    let total_files = offer.files.len();

    // Checked total size calculation (fixes F1 integer wrap / disk-check bypass).
    let mut total_bytes: u64 = 0;
    for f in &offer.files {
        if f.size_bytes > MAX_FILE_SIZE_BYTES {
            let reason = format!(
                "File '{}' size {} exceeds maximum allowed ({MAX_FILE_SIZE_BYTES} bytes).",
                f.name, f.size_bytes
            );
            let reject = ProtocolMessage::TransferDecision {
                transfer_id: offer.transfer_id.clone(),
                accepted: false,
                reason: Some(reason.clone()),
            };
            let _ = timeout(Duration::from_secs(3), write_frame(&mut stream, &reject)).await;
            graceful_tls_shutdown(&mut stream).await;
            emit_failed(
                &event_tx,
                &repaint_ctx,
                &offer.transfer_id,
                &offer.sender_name,
                &summary_name,
                0,
                reason,
            );
            return;
        }
        match total_bytes.checked_add(f.size_bytes) {
            Some(sum) => total_bytes = sum,
            None => {
                let reason = "Total transfer size overflows 64-bit integer.".to_string();
                let reject = ProtocolMessage::TransferDecision {
                    transfer_id: offer.transfer_id.clone(),
                    accepted: false,
                    reason: Some(reason.clone()),
                };
                let _ = timeout(Duration::from_secs(3), write_frame(&mut stream, &reject)).await;
                graceful_tls_shutdown(&mut stream).await;
                emit_failed(
                    &event_tx,
                    &repaint_ctx,
                    &offer.transfer_id,
                    &offer.sender_name,
                    &summary_name,
                    0,
                    reason,
                );
                return;
            }
        }
    }

    let effective_ready = policy.as_ref().map(|p| p.receive_ready).unwrap_or(receive_ready);
    let effective_dir = policy
        .as_ref()
        .map(|p| p.receive_folder.clone())
        .unwrap_or(default_receive_dir);

    if !effective_ready {
        let reject = ProtocolMessage::TransferDecision {
            transfer_id: offer.transfer_id.clone(),
            accepted: false,
            reason: Some("Receiver is currently paused.".to_string()),
        };
        let _ = timeout(Duration::from_secs(3), write_frame(&mut stream, &reject)).await;
        graceful_tls_shutdown(&mut stream).await;
        return;
    }

    // Background trust & Auto Accept evaluation when ReceivePolicy is supplied (fixes V1-06).
    let background_approval: Option<IncomingApproval> = if let Some(pol) = policy.as_ref() {
        let trust = pol.verify_trusted_identity(
            &offer.sender_id,
            offer.authenticated_fingerprint.as_deref(),
        );
        if let TrustCheckResult::FingerprintMismatch { .. } = trust {
            let reason = "Trusted device certificate fingerprint mismatch.".to_string();
            let reject = ProtocolMessage::TransferDecision {
                transfer_id: offer.transfer_id.clone(),
                accepted: false,
                reason: Some(reason.clone()),
            };
            let _ = timeout(Duration::from_secs(3), write_frame(&mut stream, &reject)).await;
            graceful_tls_shutdown(&mut stream).await;
            emit_cancelled(
                &event_tx,
                &repaint_ctx,
                &offer.transfer_id,
                &offer.sender_name,
                &summary_name,
                total_bytes,
                reason,
            );
            return;
        }
        if pol.auto_accept_enabled && trust == TrustCheckResult::Trusted {
            Some(IncomingApproval {
                accepted: true,
                conflict_resolution: pol.auto_accept_conflict_resolution,
                save_dir: pol.receive_folder.clone(),
                reason: None,
            })
        } else {
            None
        }
    } else {
        None
    };

    let rel_entries: Vec<(String, Option<String>)> = offer
        .files
        .iter()
        .map(|f| (f.name.clone(), f.relative_path.clone()))
        .collect();

    // Pre-approval manifest collision, Unicode normalization, file-vs-dir, and path length check (F12).
    if let Err(err) = validate_manifest_paths_and_collisions(&effective_dir, &rel_entries) {
        let reject = ProtocolMessage::TransferDecision {
            transfer_id: offer.transfer_id.clone(),
            accepted: false,
            reason: Some(err.to_string()),
        };
        let _ = timeout(Duration::from_secs(3), write_frame(&mut stream, &reject)).await;
        graceful_tls_shutdown(&mut stream).await;
        emit_failed(
            &event_tx,
            &repaint_ctx,
            &offer.transfer_id,
            &offer.sender_name,
            &summary_name,
            total_bytes,
            err.to_string(),
        );
        return;
    }

    // Disk space pre-check before approval (accounts for concurrent reservations when limits present).
    let pre_disk_check = match limits.as_ref() {
        Some(lim) => lim.check_disk_space_with_reservations(&effective_dir, total_bytes),
        None => check_sufficient_disk_space(&effective_dir, total_bytes),
    };
    if let Err(err) = pre_disk_check {
        let reject = ProtocolMessage::TransferDecision {
            transfer_id: offer.transfer_id.clone(),
            accepted: false,
            reason: Some(err.to_string()),
        };
        let _ = timeout(Duration::from_secs(3), write_frame(&mut stream, &reject)).await;
        graceful_tls_shutdown(&mut stream).await;
        emit_failed(
            &event_tx,
            &repaint_ctx,
            &offer.transfer_id,
            &offer.sender_name,
            &summary_name,
            total_bytes,
            err.to_string(),
        );
        return;
    }

    // 1. Jika tidak di-Auto-Accept di background, minta persetujuan eksplisit GUI
    let approval = if let Some(app) = background_approval {
        app
    } else {
        // Enforce pending approval cap identically to v2 (F6).
        let _approval_permit = if let Some(lim) = limits.as_ref() {
            match lim.try_acquire_pending_approval() {
                Some(permit) => Some(permit),
                None => {
                    let reason = "Too many pending transfer approval requests.".to_string();
                    let reject = ProtocolMessage::TransferDecision {
                        transfer_id: offer.transfer_id.clone(),
                        accepted: false,
                        reason: Some(reason.clone()),
                    };
                    let _ = timeout(Duration::from_secs(3), write_frame(&mut stream, &reject)).await;
                    graceful_tls_shutdown(&mut stream).await;
                    emit_cancelled(
                        &event_tx,
                        &repaint_ctx,
                        &offer.transfer_id,
                        &offer.sender_name,
                        &summary_name,
                        total_bytes,
                        reason,
                    );
                    return;
                }
            }
        } else {
            None
        };

        let conflicting_files = find_existing_conflicts_with_relpaths(&effective_dir, &rel_entries);
        // Never display attacker-claimed JSON sender_fingerprint as verification code (fixes F4).
        let short_fp = offer
            .authenticated_fingerprint
            .as_deref()
            .map(format_short_fingerprint)
            .unwrap_or_else(|| "UNVERIFIED".to_string());

        let ui_request = IncomingTransferRequest {
            id: offer.transfer_id.clone(),
            sender_id: offer.sender_id.clone(),
            sender_name: offer.sender_name.clone(),
            sender_type: offer.sender_type,
            sender_ip: offer.sender_addr.ip().to_string(),
            sender_fingerprint: short_fp,
            authenticated_fingerprint: offer.authenticated_fingerprint.clone(),
            files: offer
                .files
                .iter()
                .map(|f| {
                    (
                        f.relative_path.clone().unwrap_or_else(|| f.name.clone()),
                        f.size_bytes,
                    )
                })
                .collect(),
            conflicting_files,
            selected_conflict_resolution: ConflictResolution::Rename,
            trust_sender: false,
        };

        let (decision_tx, decision_rx) = oneshot::channel::<IncomingApproval>();
        if event_tx
            .send(TransferEvent::IncomingOffer(IncomingOfferHandle {
                request: ui_request,
                decision_tx,
            }))
            .is_err()
        {
            graceful_tls_shutdown(&mut stream).await;
            return;
        }
        if let Some(ctx) = &repaint_ctx {
            ctx.request_repaint();
        }

        // 2. Tunggu keputusan eksplisit pengguna (Accept / Reject) atau cancel dari pengirim
        tokio::select! {
            res = timeout(APPROVAL_WAIT_TIMEOUT, decision_rx) => {
                match res {
                    Ok(Ok(app)) => app,
                    Ok(Err(_)) => {
                        let reject = ProtocolMessage::TransferDecision {
                            transfer_id: offer.transfer_id.clone(),
                            accepted: false,
                            reason: Some("Transfer request dismissed.".to_string()),
                        };
                        let _ = timeout(Duration::from_secs(2), write_frame(&mut stream, &reject)).await;
                        graceful_tls_shutdown(&mut stream).await;
                        return;
                    }
                    Err(_) => {
                        let reject = ProtocolMessage::TransferDecision {
                            transfer_id: offer.transfer_id.clone(),
                            accepted: false,
                            reason: Some("Transfer approval timed out.".to_string()),
                        };
                        let _ = timeout(Duration::from_secs(2), write_frame(&mut stream, &reject)).await;
                        graceful_tls_shutdown(&mut stream).await;
                        emit_cancelled(
                            &event_tx,
                            &repaint_ctx,
                            &offer.transfer_id,
                            &offer.sender_name,
                            &summary_name,
                            total_bytes,
                            "Incoming transfer request timed out.".to_string(),
                        );
                        return;
                    }
                }
            }
            incoming_frame = read_wire_frame(&mut stream) => {
                let reason = match incoming_frame {
                    Ok(WireFrame::Json(ProtocolMessage::TransferCancel { reason, .. })) => reason,
                    _ => "Sender disconnected before approval.".to_string(),
                };
                graceful_tls_shutdown(&mut stream).await;
                emit_cancelled(
                    &event_tx,
                    &repaint_ctx,
                    &offer.transfer_id,
                    &offer.sender_name,
                    &summary_name,
                    total_bytes,
                    reason,
                );
                return;
            }
        }
    };

    if !approval.accepted {
        let reason = approval
            .reason
            .unwrap_or_else(|| "Transfer rejected by receiver.".to_string());
        let reject = ProtocolMessage::TransferDecision {
            transfer_id: offer.transfer_id.clone(),
            accepted: false,
            reason: Some(reason.clone()),
        };
        let _ = timeout(Duration::from_secs(3), write_frame(&mut stream, &reject)).await;
        graceful_tls_shutdown(&mut stream).await;
        emit_cancelled(
            &event_tx,
            &repaint_ctx,
            &offer.transfer_id,
            &offer.sender_name,
            &summary_name,
            total_bytes,
            reason,
        );
        return;
    }

    // Jika pengguna memilih Accept tetapi konflik diset Cancel dan konflik memang ada -> batalkan aman!
    if approval.conflict_resolution == ConflictResolution::Cancel {
        let live_conflicts = find_existing_conflicts_with_relpaths(&approval.save_dir, &rel_entries);
        if !live_conflicts.is_empty() {
            let reason = format!(
                "Cancelled because '{}' already exists in destination folder.",
                live_conflicts[0]
            );
            let reject = ProtocolMessage::TransferDecision {
                transfer_id: offer.transfer_id.clone(),
                accepted: false,
                reason: Some(reason.clone()),
            };
            let _ = timeout(Duration::from_secs(3), write_frame(&mut stream, &reject)).await;
            graceful_tls_shutdown(&mut stream).await;
            emit_cancelled(
                &event_tx,
                &repaint_ctx,
                &offer.transfer_id,
                &offer.sender_name,
                &summary_name,
                total_bytes,
                reason,
            );
            return;
        }
    }

    // Enforce active transfer concurrency permit & atomic disk reservation identically to v2 (F6).
    let _active_transfer_permit = if let Some(lim) = limits.as_ref() {
        match lim.try_acquire_active_transfer() {
            Some(permit) => Some(permit),
            None => {
                let reason = "Receiver busy: maximum concurrent transfers reached.".to_string();
                let reject = ProtocolMessage::TransferDecision {
                    transfer_id: offer.transfer_id.clone(),
                    accepted: false,
                    reason: Some(reason.clone()),
                };
                let _ = timeout(Duration::from_secs(3), write_frame(&mut stream, &reject)).await;
                graceful_tls_shutdown(&mut stream).await;
                emit_cancelled(
                    &event_tx,
                    &repaint_ctx,
                    &offer.transfer_id,
                    &offer.sender_name,
                    &summary_name,
                    total_bytes,
                    reason,
                );
                return;
            }
        }
    } else {
        None
    };

    let _disk_guard = if let Some(lim) = limits.as_ref() {
        match lim.try_reserve_disk_space(&approval.save_dir, total_bytes) {
            Ok(g) => Some(g),
            Err(err) => {
                let reason = err.to_string();
                let reject = ProtocolMessage::TransferDecision {
                    transfer_id: offer.transfer_id.clone(),
                    accepted: false,
                    reason: Some(reason.clone()),
                };
                let _ = timeout(Duration::from_secs(3), write_frame(&mut stream, &reject)).await;
                graceful_tls_shutdown(&mut stream).await;
                emit_failed(
                    &event_tx,
                    &repaint_ctx,
                    &offer.transfer_id,
                    &offer.sender_name,
                    &summary_name,
                    total_bytes,
                    reason,
                );
                return;
            }
        }
    } else {
        if let Err(err) = check_sufficient_disk_space(&approval.save_dir, total_bytes) {
            let reason = err.to_string();
            let reject = ProtocolMessage::TransferDecision {
                transfer_id: offer.transfer_id.clone(),
                accepted: false,
                reason: Some(reason.clone()),
            };
            let _ = timeout(Duration::from_secs(3), write_frame(&mut stream, &reject)).await;
            graceful_tls_shutdown(&mut stream).await;
            emit_failed(
                &event_tx,
                &repaint_ctx,
                &offer.transfer_id,
                &offer.sender_name,
                &summary_name,
                total_bytes,
                reason,
            );
            return;
        }
        None
    };

    // 3. Kirim persetujuan Accept ke pengirim
    let accept_msg = ProtocolMessage::TransferDecision {
        transfer_id: offer.transfer_id.clone(),
        accepted: true,
        reason: None,
    };
    if let Err(err) = timeout(STREAM_IO_TIMEOUT, write_frame(&mut stream, &accept_msg)).await {
        emit_failed(
            &event_tx,
            &repaint_ctx,
            &offer.transfer_id,
            &offer.sender_name,
            &summary_name,
            total_bytes,
            format!("Failed to send transfer acceptance: {err}"),
        );
        return;
    }

    // 4. Terima setiap file secara streaming 64 KB ke TempFileGuard + hitung SHA-256
    let mut tracker = SpeedTracker::start();
    let mut overall_received: u64 = 0;
    let mut saved_paths: Vec<PathBuf> = Vec::with_capacity(total_files);
    struct CreatedDirsGuard {
        dirs: Vec<PathBuf>,
        disarmed: bool,
    }
    impl Drop for CreatedDirsGuard {
        fn drop(&mut self) {
            if !self.disarmed && !self.dirs.is_empty() {
                cleanup_empty_created_dirs(&self.dirs);
            }
        }
    }
    let mut created_dirs_guard = CreatedDirsGuard {
        dirs: Vec::new(),
        disarmed: false,
    };

    for (expected_idx, expected_meta) in offer.files.iter().enumerate() {
        let start_frame = match wait_next_frame(&mut stream, &mut cancel_rx).await {
            NextFrameOutcome::Frame(WireFrame::Json(ProtocolMessage::FileStart {
                file_index,
                file_name,
                size_bytes,
                ..
            })) => (file_index, file_name, size_bytes),
            NextFrameOutcome::Frame(WireFrame::Json(ProtocolMessage::TransferCancel {
                reason,
                ..
            })) => {
                emit_cancelled(
                    &event_tx,
                    &repaint_ctx,
                    &offer.transfer_id,
                    &offer.sender_name,
                    &summary_name,
                    total_bytes,
                    reason,
                );
                return;
            }
            NextFrameOutcome::LocalCancelled => {
                send_cancel(
                    &mut stream,
                    &offer.transfer_id,
                    "Transfer cancelled by receiver.",
                )
                .await;
                emit_cancelled(
                    &event_tx,
                    &repaint_ctx,
                    &offer.transfer_id,
                    &offer.sender_name,
                    &summary_name,
                    total_bytes,
                    "Transfer cancelled by receiver.".to_string(),
                );
                return;
            }
            NextFrameOutcome::Error(err) => {
                emit_failed(
                    &event_tx,
                    &repaint_ctx,
                    &offer.transfer_id,
                    &offer.sender_name,
                    &summary_name,
                    total_bytes,
                    err,
                );
                return;
            }
            NextFrameOutcome::Frame(_) => {
                emit_failed(
                    &event_tx,
                    &repaint_ctx,
                    &offer.transfer_id,
                    &offer.sender_name,
                    &summary_name,
                    total_bytes,
                    "Protocol mismatch: expected FileStart frame.".to_string(),
                );
                return;
            }
        };

        let (file_index, file_name, size_bytes) = start_frame;
        if file_index as usize != expected_idx
            || file_name != expected_meta.name
            || size_bytes != expected_meta.size_bytes
        {
            emit_failed(
                &event_tx,
                &repaint_ctx,
                &offer.transfer_id,
                &offer.sender_name,
                &summary_name,
                total_bytes,
                "File metadata mismatch against approved transfer offer.".to_string(),
            );
            return;
        }

        // Tentukan folder & nama file tujuan aman (dengan verifikasi symlink/junction pada subfolder)
        let (target_dir, target_file_name) = match expected_meta.relative_path.as_deref() {
            Some(rel_raw) => match resolve_safe_subdirectory_tracking(
                &approval.save_dir,
                rel_raw,
                &mut created_dirs_guard.dirs,
            ) {
                Ok(pair) => pair,
                Err(err) => {
                    send_cancel(&mut stream, &offer.transfer_id, &err.to_string()).await;
                    emit_cancelled(
                        &event_tx,
                        &repaint_ctx,
                        &offer.transfer_id,
                        &offer.sender_name,
                        &summary_name,
                        total_bytes,
                        err.to_string(),
                    );
                    return;
                }
            },
            None => (approval.save_dir.clone(), file_name.clone()),
        };

        let destination = match resolve_safe_destination(
            &target_dir,
            &target_file_name,
            approval.conflict_resolution,
        ) {
            Ok(p) => p,
            Err(err) => {
                send_cancel(&mut stream, &offer.transfer_id, &err.to_string()).await;
                emit_cancelled(
                    &event_tx,
                    &repaint_ctx,
                    &offer.transfer_id,
                    &offer.sender_name,
                    &summary_name,
                    total_bytes,
                    err.to_string(),
                );
                return;
            }
        };

                let temp_guard = match TempFileGuard::new_in(&target_dir) {
            Ok(g) => g,
            Err(err) => {
                emit_failed(
                    &event_tx,
                    &repaint_ctx,
                    &offer.transfer_id,
                    &offer.sender_name,
                    &summary_name,
                    total_bytes,
                    err.to_string(),
                );
                return;
            }
        };
        let mut temp_file = match File::create(temp_guard.path()).await {
            Ok(f) => f,
            Err(err) => {
                temp_guard.abort();
                emit_failed(
                    &event_tx,
                    &repaint_ctx,
                    &offer.transfer_id,
                    &offer.sender_name,
                    &summary_name,
                    total_bytes,
                    format!("Cannot create temporary file on disk: {err}"),
                );
                return;
            }
        };

        let mut hasher = Sha256::new();
        let mut file_received: u64 = 0;

        let (speed, eta) = tracker.metrics(overall_received, total_bytes);
        emit_progress(
            &event_tx,
            &repaint_ctx,
            TransferProgressUpdate {
                transfer_id: offer.transfer_id.clone(),
                direction: TransferDirection::Received,
                peer_name: offer.sender_name.clone(),
                current_file_name: file_name.clone(),
                current_file_index: expected_idx + 1,
                total_files,
                transferred_bytes: overall_received,
                total_bytes,
                speed_mb_s: speed,
                eta_seconds: eta,
                status: TransferStatus::Transferring,
                detail_message: Some(format!(
                    "Receiving file {} of {}...",
                    expected_idx + 1,
                    total_files
                )),
            },
        );

        let mut chunk_buf = vec![0u8; CHUNK_SIZE];
        let expected_sha256: String;
        let mut progress_window_start = tokio::time::Instant::now();
        let mut progress_window_bytes: u64 = 0;
        loop {
            let elapsed = progress_window_start.elapsed();
            if size_bytes > 0
                && file_received < size_bytes
                && elapsed >= watchdog.progress_window
                && progress_window_bytes < watchdog.min_bytes_per_window
            {
                drop(temp_file);
                temp_guard.abort();
                graceful_tls_shutdown(&mut stream).await;
                emit_failed(
                    &event_tx,
                    &repaint_ctx,
                    &offer.transfer_id,
                    &offer.sender_name,
                    &summary_name,
                    total_bytes,
                    "Transfer stalled: insufficient data progress within deadline.".to_string(),
                );
                return;
            }
            let remaining_window = watchdog
                .progress_window
                .saturating_sub(elapsed)
                .max(Duration::from_millis(1));
            let frame_timeout = STREAM_IO_TIMEOUT.min(remaining_window);
            match wait_next_frame_into_timeout(&mut stream, &mut chunk_buf, &mut cancel_rx, frame_timeout).await {
                NextFrameRefOutcome::Frame(WireFrameRef::Chunk(n)) => {
                    let bytes = &chunk_buf[..n];
                    file_received = file_received.saturating_add(n as u64);
                    if file_received > size_bytes {
                        drop(temp_file);
                        temp_guard.abort();
                        graceful_tls_shutdown(&mut stream).await;
                        emit_failed(
                            &event_tx,
                            &repaint_ctx,
                            &offer.transfer_id,
                            &offer.sender_name,
                            &summary_name,
                            total_bytes,
                            format!("Received more bytes than declared for '{file_name}'."),
                        );
                        return;
                    }

                    progress_window_bytes = progress_window_bytes.saturating_add(n as u64);
                    if progress_window_bytes >= watchdog.min_bytes_per_window {
                        progress_window_start = tokio::time::Instant::now();
                        progress_window_bytes = 0;
                    } else if progress_window_start.elapsed() >= watchdog.progress_window
                        && file_received < size_bytes
                    {
                        drop(temp_file);
                        temp_guard.abort();
                        graceful_tls_shutdown(&mut stream).await;
                        emit_failed(
                            &event_tx,
                            &repaint_ctx,
                            &offer.transfer_id,
                            &offer.sender_name,
                            &summary_name,
                            total_bytes,
                            "Transfer stalled: slow-drip progress below minimum rate.".to_string(),
                        );
                        return;
                    }

                    hasher.update(bytes);
                    if let Err(err) = temp_file.write_all(bytes).await {
                        drop(temp_file);
                        temp_guard.abort();
                        graceful_tls_shutdown(&mut stream).await;
                        emit_failed(
                            &event_tx,
                            &repaint_ctx,
                            &offer.transfer_id,
                            &offer.sender_name,
                            &summary_name,
                            total_bytes,
                            format!("Disk write error while saving '{file_name}': {err}"),
                        );
                        return;
                    }

                    overall_received = overall_received.saturating_add(n as u64);
                    if tracker.should_emit() {
                        let (speed_mb_s, eta_seconds) =
                            tracker.metrics(overall_received, total_bytes);
                        emit_progress(
                            &event_tx,
                            &repaint_ctx,
                            TransferProgressUpdate {
                                transfer_id: offer.transfer_id.clone(),
                                direction: TransferDirection::Received,
                                peer_name: offer.sender_name.clone(),
                                current_file_name: file_name.clone(),
                                current_file_index: expected_idx + 1,
                                total_files,
                                transferred_bytes: overall_received,
                                total_bytes,
                                speed_mb_s,
                                eta_seconds,
                                status: TransferStatus::Transferring,
                                detail_message: Some(format!(
                                    "Receiving file {} of {}...",
                                    expected_idx + 1,
                                    total_files
                                )),
                            },
                        );
                    }
                }
                NextFrameRefOutcome::Frame(WireFrameRef::Json(ProtocolMessage::FileDone {
                    file_index,
                    sha256,
                    ..
                })) => {
                    if file_index as usize != expected_idx {
                        drop(temp_file);
                        temp_guard.abort();
                        graceful_tls_shutdown(&mut stream).await;
                        emit_failed(
                            &event_tx,
                            &repaint_ctx,
                            &offer.transfer_id,
                            &offer.sender_name,
                            &summary_name,
                            total_bytes,
                            format!("FileDone index mismatch: expected {expected_idx}, got {file_index}."),
                        );
                        return;
                    }
                    expected_sha256 = sha256;
                    break;
                }
                NextFrameRefOutcome::Frame(WireFrameRef::Json(ProtocolMessage::TransferCancel {
                    reason,
                    ..
                })) => {
                    drop(temp_file);
                    temp_guard.abort();
                    graceful_tls_shutdown(&mut stream).await;
                    emit_cancelled(
                        &event_tx,
                        &repaint_ctx,
                        &offer.transfer_id,
                        &offer.sender_name,
                        &summary_name,
                        total_bytes,
                        reason,
                    );
                    return;
                }
                NextFrameRefOutcome::LocalCancelled => {
                    drop(temp_file);
                    temp_guard.abort();
                    send_cancel(
                        &mut stream,
                        &offer.transfer_id,
                        "Transfer cancelled by receiver.",
                    )
                    .await;
                    emit_cancelled(
                        &event_tx,
                        &repaint_ctx,
                        &offer.transfer_id,
                        &offer.sender_name,
                        &summary_name,
                        total_bytes,
                        "Transfer cancelled by receiver.".to_string(),
                    );
                    return;
                }
                NextFrameRefOutcome::Error(err) => {
                    drop(temp_file);
                    temp_guard.abort();
                    graceful_tls_shutdown(&mut stream).await;
                    emit_failed(
                        &event_tx,
                        &repaint_ctx,
                        &offer.transfer_id,
                        &offer.sender_name,
                        &summary_name,
                        total_bytes,
                        err,
                    );
                    return;
                }
                NextFrameRefOutcome::Frame(_) => {
                    drop(temp_file);
                    temp_guard.abort();
                    graceful_tls_shutdown(&mut stream).await;
                    emit_failed(
                        &event_tx,
                        &repaint_ctx,
                        &offer.transfer_id,
                        &offer.sender_name,
                        &summary_name,
                        total_bytes,
                        "Unexpected control message while receiving file chunks.".to_string(),
                    );
                    return;
                }
            }
        }

        // Flush & tutup handle file sementara sebelum verifikasi + rename (wajib di Windows!)
        if let Err(err) = temp_file.flush().await {
            drop(temp_file);
            temp_guard.abort();
            emit_failed(
                &event_tx,
                &repaint_ctx,
                &offer.transfer_id,
                &offer.sender_name,
                &summary_name,
                total_bytes,
                format!("Failed to flush file '{file_name}': {err}"),
            );
            return;
        }
        drop(temp_file);

        // Verifikasi ukuran & integritas SHA-256 SEBELUM menandai Completed atau menyentuh file final
        let (speed_mb_s, _) = tracker.metrics(overall_received, total_bytes);
        emit_progress(
            &event_tx,
            &repaint_ctx,
            TransferProgressUpdate {
                transfer_id: offer.transfer_id.clone(),
                direction: TransferDirection::Received,
                peer_name: offer.sender_name.clone(),
                current_file_name: file_name.clone(),
                current_file_index: expected_idx + 1,
                total_files,
                transferred_bytes: overall_received,
                total_bytes,
                speed_mb_s,
                eta_seconds: Some(0),
                status: TransferStatus::Verifying,
                detail_message: Some(format!("Verifying SHA-256 for '{file_name}'...")),
            },
        );

        let actual_sha256 = digest_to_hex(&hasher.finalize());
        if file_received != size_bytes || !actual_sha256.eq_ignore_ascii_case(&expected_sha256) {
            temp_guard.abort();
            let reason = if file_received != size_bytes {
                format!(
                    "Incomplete transfer for '{file_name}': expected {size_bytes} bytes, received {file_received}."
                )
            } else {
                format!(
                    "SHA-256 integrity check failed for '{file_name}'. Temporary file discarded."
                )
            };

            let fail_ack = ProtocolMessage::FileVerified {
                transfer_id: offer.transfer_id.clone(),
                file_index: expected_idx as u32,
                ok: false,
                message: Some(reason.clone()),
            };
            let _ = timeout(Duration::from_secs(2), write_frame(&mut stream, &fail_ack)).await;

            emit_failed(
                &event_tx,
                &repaint_ctx,
                &offer.transfer_id,
                &offer.sender_name,
                &summary_name,
                total_bytes,
                reason,
            );
            return;
        }

        // SHA-256 cocok -> commit file sementara ke tujuan akhir
        let allow_replace = approval.conflict_resolution == ConflictResolution::Replace;
        if let Err(err) = temp_guard.commit_to(&destination, allow_replace) {
            let fail_ack = ProtocolMessage::FileVerified {
                transfer_id: offer.transfer_id.clone(),
                file_index: expected_idx as u32,
                ok: false,
                message: Some(err.to_string()),
            };
            let _ = timeout(Duration::from_secs(2), write_frame(&mut stream, &fail_ack)).await;

            emit_failed(
                &event_tx,
                &repaint_ctx,
                &offer.transfer_id,
                &offer.sender_name,
                &summary_name,
                total_bytes,
                err.to_string(),
            );
            return;
        }

        saved_paths.push(destination);

        let ok_ack = ProtocolMessage::FileVerified {
            transfer_id: offer.transfer_id.clone(),
            file_index: expected_idx as u32,
            ok: true,
            message: None,
        };
        if let Err(err) = timeout(STREAM_IO_TIMEOUT, write_frame(&mut stream, &ok_ack)).await {
            emit_failed(
                &event_tx,
                &repaint_ctx,
                &offer.transfer_id,
                &offer.sender_name,
                &summary_name,
                total_bytes,
                format!("Failed to confirm file verification: {err}"),
            );
            return;
        }
    }

    // All files committed safely — disarm empty-directory cleanup guard.
    created_dirs_guard.disarmed = true;

    // Tunggu sinyal TransferComplete singkat lalu lakukan graceful TLS shutdown
    let _ = timeout(Duration::from_secs(3), read_wire_frame(&mut stream)).await;
    graceful_tls_shutdown(&mut stream).await;

    let _ = event_tx.send(TransferEvent::Completed {
        transfer_id: offer.transfer_id,
        direction: TransferDirection::Received,
        peer_name: offer.sender_name,
        summary_name,
        total_bytes,
        saved_paths,
    });
    if let Some(ctx) = repaint_ctx {
        ctx.request_repaint();
    }
}

enum NextFrameOutcome {
    Frame(WireFrame),
    LocalCancelled,
    Error(String),
}

async fn wait_next_frame<S: AsyncRead + Unpin>(
    stream: &mut S,
    cancel_rx: &mut watch::Receiver<bool>,
) -> NextFrameOutcome {
    if *cancel_rx.borrow() {
        return NextFrameOutcome::LocalCancelled;
    }

    tokio::select! {
        changed = cancel_rx.changed() => {
            if changed.is_ok() && *cancel_rx.borrow() {
                NextFrameOutcome::LocalCancelled
            } else {
                NextFrameOutcome::Error("Transfer cancellation channel closed.".to_string())
            }
        }
        res = timeout(STREAM_IO_TIMEOUT, read_wire_frame(stream)) => {
            match res {
                Ok(Ok(frame)) => NextFrameOutcome::Frame(frame),
                Ok(Err(err)) => NextFrameOutcome::Error(format!("Connection interrupted: {err}")),
                Err(_) => NextFrameOutcome::Error("Timed out waiting for file data from sender.".to_string()),
            }
        }
    }
}

enum NextFrameRefOutcome {
    Frame(WireFrameRef),
    LocalCancelled,
    Error(String),
}

async fn wait_next_frame_into_timeout<S: AsyncRead + Unpin>(
    stream: &mut S,
    chunk_buf: &mut [u8],
    cancel_rx: &mut watch::Receiver<bool>,
    io_timeout: Duration,
) -> NextFrameRefOutcome {
    if *cancel_rx.borrow() {
        return NextFrameRefOutcome::LocalCancelled;
    }

    tokio::select! {
        changed = cancel_rx.changed() => {
            if changed.is_ok() && *cancel_rx.borrow() {
                NextFrameRefOutcome::LocalCancelled
            } else {
                NextFrameRefOutcome::Error("Transfer cancellation channel closed.".to_string())
            }
        }
        res = timeout(io_timeout, read_wire_frame_into(stream, chunk_buf)) => {
            match res {
                Ok(Ok(frame)) => NextFrameRefOutcome::Frame(frame),
                Ok(Err(err)) => NextFrameRefOutcome::Error(format!("Connection interrupted: {err}")),
                Err(_) => NextFrameRefOutcome::Error("Timed out waiting for file data from sender.".to_string()),
            }
        }
    }
}

async fn send_cancel<S: AsyncWrite + Unpin>(stream: &mut S, transfer_id: &str, reason: &str) {
    let msg = ProtocolMessage::TransferCancel {
        transfer_id: transfer_id.to_string(),
        reason: reason.to_string(),
    };
    let _ = timeout(Duration::from_secs(2), write_frame(stream, &msg)).await;
    graceful_tls_shutdown(stream).await;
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
        direction: TransferDirection::Received,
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
        direction: TransferDirection::Received,
        peer_name: peer_name.to_string(),
        summary_name: summary_name.to_string(),
        total_bytes,
        error,
    });
    if let Some(ctx) = repaint_ctx {
        ctx.request_repaint();
    }
}
