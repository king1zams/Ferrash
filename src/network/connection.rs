//! Manajemen koneksi TLS 1.3 & handshake protokol Ferrash.
//!
//! Arsitektur keamanan:
//! - Seluruh koneksi TCP masuk dan keluar dibungkus dengan **TLS 1.3** (`tokio-rustls`).
//! - Listener tunggal menerima baik `Hello` (handshake identitas) maupun `TransferOffer` (transfer file masuk).
//! - Klien memverifikasi tanda tangan TLS 1.3 dan menegakkan TOFU fingerprint pinning bila peer sudah dikenal.

use crate::config::{AppConfig, PROTOCOL_VERSION};
use crate::models::device::{ConnectionStatus, Device, DeviceType};
use crate::network::errors::log_security_or_net;
use crate::network::protocol::{
    is_compatible_protocol, read_frame, sanitize_device_name, validate_device_id, write_frame,
    ProtocolError, ProtocolMessage, STAGE3_CAPABILITIES,
};
use crate::network::protocol_v2::{ALPN_V2, PREFERRED_CHUNK_BYTES};
use crate::network::receiver::{
    handle_incoming_transfer_with_policy_and_limits, IncomingOfferPayload,
};
use crate::network::resume::ResumeStore;
use crate::network::tls::{
    build_tls_connector_with_client_auth, compute_cert_fingerprint, ferrash_server_name,
    TlsIdentity,
};
use crate::network::transfer::TransferEvent;
use crate::network::v2_engine::{
    bind_dual_stack_tcp_listener, graceful_tls_shutdown, handle_incoming_v2_stream,
    CompositeCancelRegistry, ConnectionLimits, ReceivePolicy, V2ServerContext,
};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::timeout;

/// Timeout saat mencoba membuka koneksi TCP ke perangkat tujuan.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
/// Timeout saat menunggu TLS handshake & pertukaran pesan `Hello` / `HelloAck`.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(4);

/// Identitas perangkat lokal (termasuk SHA-256 fingerprint sertifikat TLS sesi ini).
#[derive(Debug, Clone)]
pub struct LocalIdentity {
    pub device_id: String,
    pub device_name: String,
    pub device_type: DeviceType,
    pub listen_port: u16,
    pub cert_fingerprint: String,
    pub receive_folder: PathBuf,
    pub receive_ready: bool,
}

/// Peta token pembatalan aktif untuk transfer keluar maupun masuk.
pub type CancelRegistry = Arc<Mutex<HashMap<String, watch::Sender<bool>>>>;

/// Event hasil TCP/TLS listener dan percobaan handshake yang dikirim ke UI thread.
#[derive(Debug, Clone)]
pub enum ConnectionEvent {
    ListenerStarted {
        port: u16,
    },
    ListenerFailed {
        port: u16,
        error: String,
    },
    IncomingPeerVerified {
        device: Device,
    },
    HandshakeCompleted {
        target_key: String,
        target_ip: String,
        target_port: u16,
        is_manual: bool,
        result: Result<Device, String>,
        diagnostic: Option<Box<crate::network::diagnostics::ConnectionDiagnostic>>,
    },
    DiagnosticsCompleted {
        target_key: Option<String>,
        diagnostic: Box<crate::network::diagnostics::ConnectionDiagnostic>,
    },
}

/// Handle returned by `spawn_dual_protocol_listener` allowing awaited clean shutdown (prevents EADDRINUSE).
pub struct ListenerHandle {
    pub shutdown_tx: watch::Sender<bool>,
    pub stopped_rx: oneshot::Receiver<()>,
}

/// Menjalankan TLS 1.3 dual-stack listener (IPv6+IPv4) dengan batas koneksi, ALPN dispatch v2 vs v1,
/// background `ReceivePolicy`, composite cancel registry, dan persisted `ResumeStore`.
#[allow(clippy::too_many_arguments)]
pub fn spawn_dual_protocol_listener(
    runtime: &Handle,
    bind_port: u16,
    tls_identity: TlsIdentity,
    identity_rx: watch::Receiver<LocalIdentity>,
    policy_rx: watch::Receiver<Arc<ReceivePolicy>>,
    limits: ConnectionLimits,
    cancel_registry: CancelRegistry,
    composite_cancel: CompositeCancelRegistry,
    resume_store: ResumeStore,
    conn_event_tx: mpsc::UnboundedSender<ConnectionEvent>,
    transfer_event_tx: mpsc::UnboundedSender<TransferEvent>,
    repaint_ctx: Option<egui::Context>,
) -> ListenerHandle {
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let (stopped_tx, stopped_rx) = oneshot::channel();

    runtime.spawn(async move {
        let listener = match bind_dual_stack_tcp_listener(bind_port).await {
            Ok(l) => {
                let bound_port = l.local_addr().map(|a| a.port()).unwrap_or(bind_port);
                log_security_or_net(
                    "Listener",
                    "started",
                    &[("port", &bound_port.to_string())],
                );
                let _ = conn_event_tx.send(ConnectionEvent::ListenerStarted { port: bound_port });
                if let Some(ctx) = &repaint_ctx {
                    ctx.request_repaint();
                }
                l
            }
            Err(err) => {
                log_security_or_net(
                    "Listener",
                    "bind_failed",
                    &[("port", &bind_port.to_string()), ("err", &err.to_string())],
                );
                let _ = conn_event_tx.send(ConnectionEvent::ListenerFailed {
                    port: bind_port,
                    error: format_bind_error(bind_port, &err),
                });
                if let Some(ctx) = &repaint_ctx {
                    ctx.request_repaint();
                }
                let _ = stopped_tx.send(());
                return;
            }
        };

        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((tcp_stream, peer_addr)) = accepted else {
                        continue;
                    };
                    let _ = tcp_stream.set_nodelay(true);

                    // Enforce global incoming connection & per-IP limits (V1-05).
                    let Some((_conn_permit, _ip_guard)) = limits.try_acquire_connection(peer_addr.ip()) else {
                        log_security_or_net(
                            "Listener",
                            "connection_limit_rejected",
                            &[("peer_ip", &peer_addr.ip().to_string())],
                        );
                        drop(tcp_stream);
                        continue;
                    };

                    let acceptor = tls_identity.acceptor.clone();
                    let local_identity = identity_rx.borrow().clone();
                    let pol_rx = policy_rx.clone();
                    let lim = limits.clone();
                    let c_tx = conn_event_tx.clone();
                    let t_tx = transfer_event_tx.clone();
                    let legacy_registry = cancel_registry.clone();
                    let comp_registry = composite_cancel.clone();
                    let r_store = resume_store.clone();
                    let ctx = repaint_ctx.clone();

                    tokio::spawn(async move {
                        let _keep_conn = (_conn_permit, _ip_guard);
                        let Some(hs_permit) = lim.try_acquire_handshake() else {
                            log_security_or_net(
                                "Listener",
                                "handshake_limit_rejected",
                                &[("peer_ip", &peer_addr.ip().to_string())],
                            );
                            return;
                        };

                        let tls_stream = match timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp_stream)).await {
                            Ok(Ok(s)) => s,
                            Ok(Err(err)) => {
                                log_security_or_net(
                                    "Listener",
                                    "tls_handshake_failed",
                                    &[("peer_ip", &peer_addr.ip().to_string()), ("err", &err.to_string())],
                                );
                                return;
                            }
                            Err(_) => {
                                log_security_or_net(
                                    "Listener",
                                    "tls_handshake_timeout",
                                    &[("peer_ip", &peer_addr.ip().to_string())],
                                );
                                return;
                            }
                        };
                        drop(hs_permit);

                        let authenticated_peer_fp = tls_stream
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|certs| certs.first())
                            .map(|cert| compute_cert_fingerprint(cert.as_ref()));

                        let negotiated_alpn = tls_stream.get_ref().1.alpn_protocol().map(|b| b.to_vec());

                        // Unambiguous ALPN protocol dispatch: never parse v1 and v2 ambiguously!
                        if negotiated_alpn.as_deref() == Some(ALPN_V2) {
                            let v2_ctx = V2ServerContext {
                                local: local_identity,
                                policy_rx: pol_rx,
                                limits: lim,
                                cancel_registry: comp_registry,
                                resume_store: r_store,
                                transfer_event_tx: t_tx,
                                repaint_ctx: ctx.clone(),
                                preferred_chunk_bytes: PREFERRED_CHUNK_BYTES as u32,
                            };
                            if let Some(verified_dev) = handle_incoming_v2_stream(
                                tls_stream,
                                peer_addr,
                                authenticated_peer_fp,
                                v2_ctx,
                            )
                            .await
                            {
                                let _ = c_tx.send(ConnectionEvent::IncomingPeerVerified {
                                    device: verified_dev,
                                });
                                if let Some(c) = ctx {
                                    c.request_repaint();
                                }
                            }
                        } else {
                            let current_pol = pol_rx.borrow().clone();
                            dispatch_incoming_tls_stream_with_policy_and_limits(
                                tls_stream,
                                peer_addr,
                                authenticated_peer_fp,
                                &local_identity,
                                Some(current_pol),
                                Some(lim),
                                legacy_registry,
                                c_tx,
                                t_tx,
                                ctx,
                            )
                            .await;
                        }
                    });
                }
            }
        }
        drop(listener);
        let _ = stopped_tx.send(());
    });

    ListenerHandle {
        shutdown_tx,
        stopped_rx,
    }
}

/// Menjalankan TLS 1.3 listener di background Tokio runtime (backward-compatible wrapper untuk tes v1).
#[allow(clippy::too_many_arguments)]
pub fn spawn_tls_listener(
    runtime: &Handle,
    bind_port: u16,
    tls_identity: TlsIdentity,
    identity_rx: watch::Receiver<LocalIdentity>,
    cancel_registry: CancelRegistry,
    conn_event_tx: mpsc::UnboundedSender<ConnectionEvent>,
    transfer_event_tx: mpsc::UnboundedSender<TransferEvent>,
    repaint_ctx: Option<egui::Context>,
) -> watch::Sender<bool> {
    let initial_id = identity_rx.borrow().clone();
    let default_policy = Arc::new(ReceivePolicy {
        receive_ready: initial_id.receive_ready,
        auto_accept_enabled: false,
        trusted_devices: Vec::new(),
        receive_folder: initial_id.receive_folder,
        auto_accept_conflict_resolution: crate::storage::file_manager::ConflictResolution::Rename,
        max_concurrent_transfers: 3,
    });
    let (_policy_tx, policy_rx) = watch::channel(default_policy);
    let temp_resume = ResumeStore::new(std::env::temp_dir().join("ferrash-test-resume"));
    let handle = spawn_dual_protocol_listener(
        runtime,
        bind_port,
        tls_identity,
        identity_rx,
        policy_rx,
        ConnectionLimits::new(3),
        cancel_registry,
        CompositeCancelRegistry::new(),
        temp_resume,
        conn_event_tx,
        transfer_event_tx,
        repaint_ctx,
    );
    handle.shutdown_tx
}

/// Membaca pesan pertama di atas stream TLS masuk (kompatibel dengan pengujian lama).
pub async fn dispatch_incoming_tls_stream<S>(
    stream: S,
    peer_addr: SocketAddr,
    local: &LocalIdentity,
    cancel_registry: CancelRegistry,
    conn_event_tx: mpsc::UnboundedSender<ConnectionEvent>,
    transfer_event_tx: mpsc::UnboundedSender<TransferEvent>,
    repaint_ctx: Option<egui::Context>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    dispatch_incoming_tls_stream_with_peer_fp(
        stream,
        peer_addr,
        None,
        local,
        cancel_registry,
        conn_event_tx,
        transfer_event_tx,
        repaint_ctx,
    )
    .await;
}

/// Membaca pesan pertama di atas stream TLS masuk beserta fingerprint klien terautentikasi TLS.
#[allow(clippy::too_many_arguments)]
pub async fn dispatch_incoming_tls_stream_with_peer_fp<S>(
    stream: S,
    peer_addr: SocketAddr,
    authenticated_peer_fp: Option<String>,
    local: &LocalIdentity,
    cancel_registry: CancelRegistry,
    conn_event_tx: mpsc::UnboundedSender<ConnectionEvent>,
    transfer_event_tx: mpsc::UnboundedSender<TransferEvent>,
    repaint_ctx: Option<egui::Context>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    dispatch_incoming_tls_stream_with_policy(
        stream,
        peer_addr,
        authenticated_peer_fp,
        local,
        None,
        cancel_registry,
        conn_event_tx,
        transfer_event_tx,
        repaint_ctx,
    )
    .await;
}

/// Legacy v1 stream dispatcher with optional background `ReceivePolicy`, duplicate transfer_id
/// rejection, and graceful TLS shutdown.
#[allow(clippy::too_many_arguments)]
pub async fn dispatch_incoming_tls_stream_with_policy<S>(
    stream: S,
    peer_addr: SocketAddr,
    authenticated_peer_fp: Option<String>,
    local: &LocalIdentity,
    policy: Option<Arc<ReceivePolicy>>,
    cancel_registry: CancelRegistry,
    conn_event_tx: mpsc::UnboundedSender<ConnectionEvent>,
    transfer_event_tx: mpsc::UnboundedSender<TransferEvent>,
    repaint_ctx: Option<egui::Context>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    dispatch_incoming_tls_stream_with_policy_and_limits(
        stream,
        peer_addr,
        authenticated_peer_fp,
        local,
        policy,
        None,
        cancel_registry,
        conn_event_tx,
        transfer_event_tx,
        repaint_ctx,
    )
    .await;
}

/// Legacy v1 stream dispatcher enforcing shared `ConnectionLimits` (F6).
#[allow(clippy::too_many_arguments)]
pub async fn dispatch_incoming_tls_stream_with_policy_and_limits<S>(
    mut stream: S,
    peer_addr: SocketAddr,
    authenticated_peer_fp: Option<String>,
    local: &LocalIdentity,
    policy: Option<Arc<ReceivePolicy>>,
    limits: Option<ConnectionLimits>,
    cancel_registry: CancelRegistry,
    conn_event_tx: mpsc::UnboundedSender<ConnectionEvent>,
    transfer_event_tx: mpsc::UnboundedSender<TransferEvent>,
    repaint_ctx: Option<egui::Context>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let first_msg = match timeout(HANDSHAKE_TIMEOUT, read_frame(&mut stream)).await {
        Ok(Ok(m)) => m,
        Ok(Err(err)) => {
            let err_msg = ProtocolMessage::Error {
                code: "invalid_frame".to_string(),
                message: err.to_string(),
            };
            let _ = timeout(HANDSHAKE_TIMEOUT, write_frame(&mut stream, &err_msg)).await;
            graceful_tls_shutdown(&mut stream).await;
            return;
        }
        Err(_) => {
            graceful_tls_shutdown(&mut stream).await;
            return;
        }
    };

    match first_msg {
        ProtocolMessage::Hello {
            device_id,
            device_name,
            device_type,
            protocol_version,
            listen_port,
            ..
        } => {
            if let Ok(Some(device)) = reply_to_hello(
                &mut stream,
                peer_addr,
                local,
                device_id,
                device_name,
                device_type,
                protocol_version,
                listen_port,
                authenticated_peer_fp,
            )
            .await
            {
                let _ = conn_event_tx.send(ConnectionEvent::IncomingPeerVerified { device });
                if let Some(c) = repaint_ctx {
                    c.request_repaint();
                }
            }
            graceful_tls_shutdown(&mut stream).await;
        }
        ProtocolMessage::TransferOffer {
            transfer_id,
            sender_id,
            sender_name,
            sender_type,
            sender_fingerprint,
            files,
            ..
        } => {
            if sender_id == local.device_id {
                let reject = ProtocolMessage::TransferDecision {
                    transfer_id,
                    accepted: false,
                    reason: Some("Cannot transfer files to the same device.".to_string()),
                };
                let _ = timeout(HANDSHAKE_TIMEOUT, write_frame(&mut stream, &reject)).await;
                graceful_tls_shutdown(&mut stream).await;
                return;
            }

            // Composite key prevents a different peer from colliding with/overwriting an active transfer_id!
            let scoped_key = format!(
                "{}:{}",
                authenticated_peer_fp
                    .as_deref()
                    .unwrap_or(&peer_addr.ip().to_string()),
                transfer_id
            );
            let (cancel_tx, cancel_rx) = watch::channel(false);
            let duplicate = if let Ok(mut guard) = cancel_registry.lock() {
                if guard.contains_key(&scoped_key) || guard.contains_key(&transfer_id) {
                    true
                } else {
                    guard.insert(scoped_key.clone(), cancel_tx);
                    false
                }
            } else {
                false
            };

            if duplicate {
                let reject = ProtocolMessage::TransferDecision {
                    transfer_id,
                    accepted: false,
                    reason: Some("Duplicate transfer ID is already active.".to_string()),
                };
                let _ = timeout(HANDSHAKE_TIMEOUT, write_frame(&mut stream, &reject)).await;
                graceful_tls_shutdown(&mut stream).await;
                return;
            }

            let offer = IncomingOfferPayload {
                transfer_id: transfer_id.clone(),
                sender_id,
                sender_name,
                sender_type,
                sender_addr: peer_addr,
                sender_fingerprint,
                authenticated_fingerprint: authenticated_peer_fp,
                files,
            };

            handle_incoming_transfer_with_policy_and_limits(
                stream,
                offer,
                local.receive_folder.clone(),
                local.receive_ready,
                policy,
                limits,
                cancel_rx,
                transfer_event_tx,
                repaint_ctx,
            )
            .await;

            if let Ok(mut guard) = cancel_registry.lock() {
                guard.remove(&scoped_key);
            }
        }
        _ => {
            let err_msg = ProtocolMessage::Error {
                code: "unexpected_message".to_string(),
                message: "Expected 'hello' or 'transfer_offer' as initial message.".to_string(),
            };
            let _ = timeout(HANDSHAKE_TIMEOUT, write_frame(&mut stream, &err_msg)).await;
            graceful_tls_shutdown(&mut stream).await;
        }
    }
}

/// Menangani handshake `Hello` -> `HelloAck` pada stream yang sudah terenkripsi TLS (test-only helper).
/// Tidak pernah mengisi `cert_fingerprint` dari klaim JSON yang tidak terautentikasi (F15 / R10).
#[cfg(test)]
async fn handle_incoming_handshake<S>(
    mut stream: S,
    peer_addr: SocketAddr,
    local: &LocalIdentity,
) -> Result<Option<Device>, ProtocolError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let msg = match timeout(HANDSHAKE_TIMEOUT, read_frame(&mut stream)).await {
        Ok(Ok(m)) => m,
        Ok(Err(err)) => {
            let err_msg = ProtocolMessage::Error {
                code: "invalid_handshake".to_string(),
                message: err.to_string(),
            };
            let _ = timeout(HANDSHAKE_TIMEOUT, write_frame(&mut stream, &err_msg)).await;
            return Err(err);
        }
        Err(_) => return Ok(None),
    };

    let ProtocolMessage::Hello {
        device_id,
        device_name,
        device_type,
        protocol_version,
        listen_port,
        ..
    } = msg
    else {
        let err_msg = ProtocolMessage::Error {
            code: "unexpected_message".to_string(),
            message: "Expected 'hello' handshake message.".to_string(),
        };
        let _ = timeout(HANDSHAKE_TIMEOUT, write_frame(&mut stream, &err_msg)).await;
        return Ok(None);
    };

    reply_to_hello(
        &mut stream,
        peer_addr,
        local,
        device_id,
        device_name,
        device_type,
        protocol_version,
        listen_port,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn reply_to_hello<S>(
    stream: &mut S,
    peer_addr: SocketAddr,
    local: &LocalIdentity,
    device_id: String,
    device_name: String,
    device_type: DeviceType,
    protocol_version: String,
    listen_port: u16,
    cert_fingerprint: Option<String>,
) -> Result<Option<Device>, ProtocolError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let valid_id = validate_device_id(&device_id)?;
    let valid_name = sanitize_device_name(&device_name)?;

    let (accepted, reason) = if valid_id == local.device_id {
        (
            false,
            Some("Cannot handshake with the same device.".to_string()),
        )
    } else if !is_compatible_protocol(&protocol_version) {
        (
            false,
            Some(format!(
                "Protocol v{protocol_version} is not compatible with v{PROTOCOL_VERSION}."
            )),
        )
    } else {
        (true, None)
    };

    let ack = ProtocolMessage::HelloAck {
        device_id: local.device_id.clone(),
        device_name: local.device_name.clone(),
        device_type: local.device_type,
        protocol_version: PROTOCOL_VERSION.to_string(),
        accepted,
        reason,
        cert_fingerprint: Some(local.cert_fingerprint.clone()),
        capabilities: STAGE3_CAPABILITIES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    };

    let _ = timeout(HANDSHAKE_TIMEOUT, write_frame(stream, &ack)).await;

    if !accepted {
        return Ok(None);
    }

    Ok(Some(Device {
        id: valid_id,
        name: valid_name,
        device_type,
        ip_address: peer_addr.ip().to_string(),
        candidate_ips: vec![peer_addr.ip().to_string()],
        port: listen_port,
        protocol_version,
        status: ConnectionStatus::Connected,
        is_manual: false,
        mdns_fullname: None,
        last_error: None,
        cert_fingerprint,
        receive_ready: true,
    }))
}

/// Membuka koneksi TCP + TLS 1.3 ke `(ip, port)` dan melakukan handshake protokol Ferrash.
/// Menangkap SHA-256 fingerprint sertifikat TLS peer untuk TOFU pinning pada transfer berikutnya.
pub async fn connect_and_handshake(
    ip: IpAddr,
    port: u16,
    local: &LocalIdentity,
    is_manual: bool,
    expected_fingerprint: Option<String>,
) -> Result<Device, String> {
    connect_and_handshake_with_identity(ip, port, local, is_manual, expected_fingerprint, None)
        .await
}

/// Membuka koneksi TCP + TLS 1.3 dengan opsional client certificate auth untuk mutual identity.
pub async fn connect_and_handshake_with_identity(
    ip: IpAddr,
    port: u16,
    local: &LocalIdentity,
    is_manual: bool,
    expected_fingerprint: Option<String>,
    client_identity: Option<&TlsIdentity>,
) -> Result<Device, String> {
    if !AppConfig::is_valid_port(port) {
        return Err("Port must be between 1024 and 65535.".to_string());
    }

    let target = SocketAddr::new(ip, port);
    let tcp_stream = match timeout(CONNECT_TIMEOUT, TcpStream::connect(target)).await {
        Ok(Ok(s)) => {
            let _ = s.set_nodelay(true);
            s
        }
        Ok(Err(err)) => return Err(format_connect_error(target, &err)),
        Err(_) => {
            return Err(format!(
                "Connection to {target} timed out. Ensure the target runs Ferrash on the same LAN and allows port {port} in Windows Firewall."
            ));
        }
    };

    let (connector, captured_fp) =
        build_tls_connector_with_client_auth(expected_fingerprint, client_identity)?;
    let server_name = ferrash_server_name()?;

    let mut tls_stream = match timeout(
        HANDSHAKE_TIMEOUT,
        connector.connect(server_name, tcp_stream),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            return Err(format!(
                "TLS 1.3 security handshake failed with {target}: {err}"
            ));
        }
        Err(_) => {
            return Err(format!("TLS 1.3 handshake with {target} timed out."));
        }
    };

    let hello = ProtocolMessage::Hello {
        device_id: local.device_id.clone(),
        device_name: local.device_name.clone(),
        device_type: local.device_type,
        protocol_version: PROTOCOL_VERSION.to_string(),
        listen_port: local.listen_port,
        cert_fingerprint: Some(local.cert_fingerprint.clone()),
        capabilities: STAGE3_CAPABILITIES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    };

    match timeout(HANDSHAKE_TIMEOUT, write_frame(&mut tls_stream, &hello)).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return Err(format!("Failed to send handshake to {target}: {err}")),
        Err(_) => return Err(format!("Timed out sending handshake to {target}.")),
    }

    let reply = match timeout(HANDSHAKE_TIMEOUT, read_frame(&mut tls_stream)).await {
        Ok(Ok(msg)) => msg,
        Ok(Err(err)) => return Err(format!("Invalid handshake response from {target}: {err}")),
        Err(_) => {
            return Err(format!(
                "Device at {target} did not reply to Ferrash handshake within {}s.",
                HANDSHAKE_TIMEOUT.as_secs()
            ));
        }
    };

    match reply {
        ProtocolMessage::HelloAck {
            device_id,
            device_name,
            device_type,
            protocol_version,
            accepted,
            reason,
            cert_fingerprint,
            ..
        } => {
            if !accepted {
                return Err(reason.unwrap_or_else(|| {
                    format!("Device at {target} rejected the connection handshake.")
                }));
            }

            if device_id == local.device_id {
                return Err("This address belongs to your own computer.".to_string());
            }

            let safe_name = sanitize_device_name(&device_name).map_err(|e| e.to_string())?;
            let safe_id = validate_device_id(&device_id).map_err(|e| e.to_string())?;

            // Prioritaskan fingerprint yang langsung diamati dari sertifikat TLS 1.3 peer.
            let verified_fp = captured_fp.get().or(cert_fingerprint);

            Ok(Device {
                id: safe_id,
                name: safe_name,
                device_type,
                ip_address: ip.to_string(),
                candidate_ips: vec![ip.to_string()],
                port,
                protocol_version,
                status: ConnectionStatus::Connected,
                is_manual,
                mdns_fullname: None,
                last_error: None,
                cert_fingerprint: verified_fp,
                receive_ready: true,
            })
        }
        ProtocolMessage::Error { message, .. } => {
            Err(format!("Remote device returned error: {message}"))
        }
        _ => Err(format!("Unexpected handshake response from {target}.")),
    }
}

fn format_connect_error(target: SocketAddr, err: &std::io::Error) -> String {
    match err.kind() {
        ErrorKind::ConnectionRefused => format!(
            "Connection refused by {target}. Make sure Ferrash is running on that device and listening on port {}.",
            target.port()
        ),
        ErrorKind::TimedOut => format!(
            "Connection to {target} timed out. Check Wi-Fi/LAN connectivity and Windows Firewall."
        ),
        ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable => format!(
            "Cannot reach {target}. Verify both devices are connected to the same local network."
        ),
        ErrorKind::AddrNotAvailable => {
            format!("The address {target} is not available from this computer.")
        }
        _ => format!("Could not connect to {target}: {err}"),
    }
}

fn format_bind_error(port: u16, err: &std::io::Error) -> String {
    match err.kind() {
        ErrorKind::AddrInUse => format!(
            "Port {port} is already in use by another application. Choose another port in Settings."
        ),
        ErrorKind::PermissionDenied => format!(
            "Permission denied when opening port {port}. Try a port between 1024 and 65535."
        ),
        _ => format!("Failed to listen on port {port}: {err}"),
    }
}

#[cfg(test)]
mod r10_handshake_tests {
    use super::*;
    use crate::models::device::DeviceType;
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::PathBuf;

    #[tokio::test]
    async fn r10_handle_incoming_handshake_private_and_never_trusts_json_fingerprint() {
        let (mut client, server) = tokio::io::duplex(8192);
        let local = LocalIdentity {
            device_id: "srv-r10-hs".to_string(),
            device_name: "LocalSrv".to_string(),
            device_type: DeviceType::Windows,
            listen_port: 53317,
            cert_fingerprint: "C".repeat(64),
            receive_folder: PathBuf::from("."),
            receive_ready: true,
        };
        let peer_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 55555);

        let srv_task = tokio::spawn(async move {
            handle_incoming_handshake(server, peer_addr, &local).await
        });

        let spoofed_hello = ProtocolMessage::Hello {
            device_id: "spoof-1".to_string(),
            device_name: "SpoofPeer".to_string(),
            device_type: DeviceType::Android,
            protocol_version: "1.0".to_string(),
            listen_port: 53317,
            cert_fingerprint: Some("D".repeat(64)),
            capabilities: vec![],
        };
        write_frame(&mut client, &spoofed_hello).await.unwrap();
        let device = srv_task
            .await
            .unwrap()
            .expect("handshake succeeds")
            .expect("peer device");
        assert_eq!(
            device.cert_fingerprint, None,
            "handle_incoming_handshake must NEVER populate cert_fingerprint from untrusted JSON"
        );
    }
}
