//! Ferrash Protocol v2 — Complete Transfer, Background Policy, Flow Control, and Resume Engine.
//!
//! Covers:
//! - `ReceivePolicy` evaluated in background Tokio tasks (independent of GUI `eframe::App::update()`).
//! - Explicit connection, handshake, per-IP, pending-approval, and active-transfer limits (V1-05).
//! - Composite `(authenticated_peer_fp, transfer_id)` cancellation & duplicate transfer protection (V1-04).
//! - Paginated `MANIFEST_PAGE` support up to 2,000 files / 2 MiB (V1-01).
//! - Pre-approval path/relative_path/disk-space/manifest_sha256 validation (V1-03).
//! - Graceful bounded TLS shutdown (`close_notify`) on all exit paths (V1-07).
//! - Credit-based `WINDOW_UPDATE` flow control (`2 MiB` initial / `4 MiB` max) + reusable chunk buffers.
//! - Complete 5-message authenticated Resume (`RESUME_REQUEST`..`RESUME_COMPLETE`) with SHA-256 prefix check.
//! - Dual-stack IPv6+IPv4 TCP listener (`[::]` with `IPV6_V6ONLY = false`, fallback `0.0.0.0`).

use crate::config::{AppConfig, TrustCheckResult, TrustedDevice};
use crate::models::device::{ConnectionStatus, Device};
use crate::models::transfer::{
    IncomingTransferRequest, SelectedFile, TransferDirection, TransferStatus,
};
use crate::network::connection::{LocalIdentity, CONNECT_TIMEOUT, HANDSHAKE_TIMEOUT};
use crate::network::errors::{log_security_or_net, ErrorCode, FerrashError};
use crate::network::protocol_v2::{
    compute_manifest_sha256, compute_transfer_sha256, negotiate_chunk_size, paginate_manifest,
    read_v2_frame_into, validate_file_entry, write_v2_chunk_in_place, write_v2_json,
    write_v2_ping_pong, write_v2_window_update, ErrorV2, FileDoneV2, FileEntryV2, FileStartV2,
    FileVerifiedV2, MsgType, ResumeAcceptV2, ResumeCompleteV2, ResumeRejectV2, ResumeRequestV2,
    ResumeStatusV2, SessionAck, SessionClose, SessionHello, TransferCancelV2,
    TransferCompleteAckV2, TransferCompleteV2, TransferDecisionV2, TransferOfferV2, V2FrameBody,
    ALPN_V1, ALPN_V2, CHUNK_SUBHEADER_LEN, DEFAULT_CHUNK_BYTES, FLAG_END_STREAM, FLAG_PRIORITY,
    FRAME_HEADER_LEN, INITIAL_CREDIT_WINDOW, MAX_CHUNK_BYTES, MAX_CREDIT_WINDOW,
    MAX_MANIFEST_PAGES, MAX_MANIFEST_TOTAL_BYTES, MIN_CHUNK_BYTES, PREFERRED_CHUNK_BYTES,
    PROTOCOL_V2_MINOR, V2_CAPABILITIES,
};
use crate::network::resume::{
    compute_file_prefix_sha256, now_unix_secs, CompositeTransferKey, OutboundResumeStatus,
    OutboundResumeStore, PersistedOutboundFile, PersistedOutboundResume, ResumeStore,
    RESUME_TTL_SECS,
};
use crate::network::sender::{APPROVAL_WAIT_TIMEOUT, STREAM_IO_TIMEOUT};
use crate::network::state_machine::{TransferStateMachine, V2TransferState};
use crate::network::tls::{
    build_tls_connector_with_alpn, ferrash_server_name, format_short_fingerprint,
    generate_csprng_hex_256, TlsIdentity,
};
use crate::network::transfer::{
    digest_to_hex, summarize_file_names, IncomingApproval, IncomingOfferHandle, SpeedTracker,
    TransferEvent, TransferProgressUpdate,
};
use crate::storage::file_manager::{
    check_sufficient_disk_space_with_reserved, cleanup_empty_created_dirs, ensure_receive_dir,
    find_existing_conflicts_with_relpaths, open_fresh_part_file, open_resume_part_file,
    resolve_safe_destination, resolve_safe_subdirectory, resolve_safe_subdirectory_tracking,
    safe_commit_part_file, validate_file_name, validate_manifest_paths_and_collisions,
    ConflictResolution, FileSecurityError, TempFileGuard,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;
use uuid::Uuid;

/// Hard resource limits enforced by `ConnectionLimits` (`PROTOCOL.md` §6).
pub const MAX_INCOMING_CONNECTIONS: usize = 16;
pub const MAX_CONCURRENT_HANDSHAKES: usize = 8;
pub const MAX_CONNECTIONS_PER_PEER_IP: usize = 4;
pub const MAX_PENDING_APPROVALS: usize = 8;
pub const TLS_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);
pub const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Absolute phase deadlines & progress watchdogs preventing slow-drip pinning (F9).
pub const MANIFEST_PHASE_DEADLINE: Duration = Duration::from_secs(30);
pub const TRANSFER_PROGRESS_WINDOW: Duration = Duration::from_secs(15);
pub const MIN_PROGRESS_BYTES_PER_WINDOW: u64 = 16 * 1024;
pub const MAX_SESSION_PINGS: usize = 16;
pub const MAX_CONSECUTIVE_NON_DATA_FRAMES: usize = 16;
pub const WINDOW_WAIT_DEADLINE: Duration = Duration::from_secs(30);
pub const MIN_USEFUL_WINDOW_CREDIT: u32 = 4 * 1024;
pub const MAX_CONSECUTIVE_TINY_CREDITS: usize = 8;

/// Immutable background receiving policy published atomically via `watch::Sender<Arc<ReceivePolicy>>`.
/// Enables Auto Accept & security rejections without waiting for `eframe::App::update()` (fixes V1-06).
#[derive(Debug, Clone)]
pub struct ReceivePolicy {
    pub receive_ready: bool,
    pub auto_accept_enabled: bool,
    pub trusted_devices: Vec<TrustedDevice>,
    pub receive_folder: PathBuf,
    pub auto_accept_conflict_resolution: ConflictResolution,
    pub max_concurrent_transfers: u8,
}

impl ReceivePolicy {
    pub fn from_config(cfg: &AppConfig) -> Self {
        let resolution = match cfg.conflict_behavior {
            crate::config::FileConflictBehavior::Ask
            | crate::config::FileConflictBehavior::Rename => ConflictResolution::Rename,
            crate::config::FileConflictBehavior::Replace => ConflictResolution::Replace,
            crate::config::FileConflictBehavior::Skip => ConflictResolution::Cancel,
        };
        Self {
            receive_ready: cfg.receive_ready,
            auto_accept_enabled: cfg.auto_accept_enabled,
            trusted_devices: cfg.trusted_devices.clone(),
            receive_folder: cfg.receive_folder.clone(),
            auto_accept_conflict_resolution: resolution,
            max_concurrent_transfers: cfg.max_concurrent_transfers.clamp(1, 8),
        }
    }

    pub fn verify_trusted_identity(
        &self,
        device_id: &str,
        authenticated_fp: Option<&str>,
    ) -> TrustCheckResult {
        let Some(entry) = self
            .trusted_devices
            .iter()
            .find(|d| d.device_id == device_id)
        else {
            return TrustCheckResult::Untrusted;
        };
        match authenticated_fp {
            Some(fp)
                if fp.len() == 64 && entry.cert_fingerprint.eq_ignore_ascii_case(fp) =>
            {
                TrustCheckResult::Trusted
            }
            actual => TrustCheckResult::FingerprintMismatch {
                expected: entry.cert_fingerprint.clone(),
                actual: actual.map(|s| s.to_string()),
            },
        }
    }

    pub fn is_fingerprint_trusted(&self, authenticated_fp: &str) -> bool {
        self.trusted_devices.iter().any(|d| {
            d.cert_fingerprint.len() == 64
                && d.cert_fingerprint.eq_ignore_ascii_case(authenticated_fp)
        })
    }
}

/// Resource limiter guarding incoming TCP connections, TLS handshakes, per-IP caps,
/// pending approvals, and concurrent active transfers (fixes V1-05).
#[derive(Clone)]
pub struct ConnectionLimits {
    pub incoming_connections: Arc<Semaphore>,
    pub concurrent_handshakes: Arc<Semaphore>,
    pub pending_approvals: Arc<Semaphore>,
    pub active_transfers: Arc<Semaphore>,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    reserved_disk_bytes: Arc<Mutex<u64>>,
}

impl ConnectionLimits {
    pub fn new(max_active_transfers: usize) -> Self {
        Self {
            incoming_connections: Arc::new(Semaphore::new(MAX_INCOMING_CONNECTIONS)),
            concurrent_handshakes: Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES)),
            pending_approvals: Arc::new(Semaphore::new(MAX_PENDING_APPROVALS)),
            active_transfers: Arc::new(Semaphore::new(max_active_transfers.clamp(1, 8))),
            per_ip: Arc::new(Mutex::new(HashMap::new())),
            reserved_disk_bytes: Arc::new(Mutex::new(0)),
        }
    }

    pub fn try_acquire_connection(
        &self,
        peer_ip: IpAddr,
    ) -> Option<(OwnedSemaphorePermit, PerIpGuard)> {
        let conn_permit = self.incoming_connections.clone().try_acquire_owned().ok()?;
        let mut guard = self.per_ip.lock().ok()?;
        let count = guard.entry(peer_ip).or_insert(0);
        if *count >= MAX_CONNECTIONS_PER_PEER_IP {
            return None;
        }
        *count += 1;
        Some((
            conn_permit,
            PerIpGuard {
                ip: peer_ip,
                per_ip: self.per_ip.clone(),
            },
        ))
    }

    pub fn try_acquire_handshake(&self) -> Option<OwnedSemaphorePermit> {
        self.concurrent_handshakes.clone().try_acquire_owned().ok()
    }

    pub fn try_acquire_pending_approval(&self) -> Option<OwnedSemaphorePermit> {
        self.pending_approvals.clone().try_acquire_owned().ok()
    }

    pub fn try_acquire_active_transfer(&self) -> Option<OwnedSemaphorePermit> {
        self.active_transfers.clone().try_acquire_owned().ok()
    }

    /// Pre-checks disk space accounting for bytes already reserved by concurrent active transfers.
    pub fn check_disk_space_with_reservations(
        &self,
        dir: &Path,
        required_bytes: u64,
    ) -> Result<(), FileSecurityError> {
        let already_reserved = self
            .reserved_disk_bytes
            .lock()
            .map(|g| *g)
            .map_err(|_| FileSecurityError::Io("disk reservation lock poisoned".to_string()))?;
        check_sufficient_disk_space_with_reserved(dir, required_bytes, already_reserved)
    }

    /// Atomically verifies available disk space minus concurrent reservations and reserves `required_bytes`
    /// until the returned `DiskSpaceGuard` is dropped (prevents concurrent overcommit across v1 & v2).
    pub fn try_reserve_disk_space(
        &self,
        dir: &Path,
        required_bytes: u64,
    ) -> Result<DiskSpaceGuard, FileSecurityError> {
        let mut guard = self
            .reserved_disk_bytes
            .lock()
            .map_err(|_| FileSecurityError::Io("disk reservation lock poisoned".to_string()))?;
        check_sufficient_disk_space_with_reserved(dir, required_bytes, *guard)?;
        let next = guard.checked_add(required_bytes).ok_or_else(|| {
            FileSecurityError::Io(
                "insufficient storage: concurrent reservation overflow".to_string(),
            )
        })?;
        *guard = next;
        Ok(DiskSpaceGuard {
            bytes: required_bytes,
            reserved_disk_bytes: self.reserved_disk_bytes.clone(),
        })
    }

    pub fn current_reserved_disk_bytes(&self) -> u64 {
        self.reserved_disk_bytes
            .lock()
            .map(|g| *g)
            .unwrap_or(u64::MAX)
    }
}

/// RAII guard that releases reserved disk bytes when an active transfer completes, fails, or cancels.
pub struct DiskSpaceGuard {
    bytes: u64,
    reserved_disk_bytes: Arc<Mutex<u64>>,
}

impl Drop for DiskSpaceGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.reserved_disk_bytes.lock() {
            *guard = guard.saturating_sub(self.bytes);
        }
    }
}

pub struct PerIpGuard {
    ip: IpAddr,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Drop for PerIpGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.per_ip.lock() {
            if let Some(c) = guard.get_mut(&self.ip) {
                if *c <= 1 {
                    guard.remove(&self.ip);
                } else {
                    *c -= 1;
                }
            }
        }
    }
}

/// Composite cancellation registry keyed by `(authenticated_peer_fp, transfer_id)` (fixes V1-04).
/// Rejects inserting duplicate active keys instead of overwriting an active transfer handle.
#[derive(Clone, Default)]
pub struct CompositeCancelRegistry {
    inner: Arc<Mutex<HashMap<CompositeTransferKey, watch::Sender<bool>>>>,
}

impl CompositeCancelRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a cancellation handle for `key`. Returns `Err(DuplicateTransfer)` if `key` is already active.
    pub fn try_register(
        &self,
        key: CompositeTransferKey,
    ) -> Result<watch::Receiver<bool>, FerrashError> {
        let mut guard = self.inner.lock().map_err(|_| {
            FerrashError::new(ErrorCode::StorageIoError, "Cancel registry lock poisoned")
        })?;
        if guard.contains_key(&key) {
            return Err(FerrashError::new(
                ErrorCode::DuplicateTransfer,
                format!("Transfer '{}' is already active for this peer.", key.transfer_id),
            ));
        }
        let (tx, rx) = watch::channel(false);
        guard.insert(key, tx);
        Ok(rx)
    }

    pub fn remove(&self, key: &CompositeTransferKey) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.remove(key);
        }
    }

    /// Cancels all active transfers matching `transfer_id` (used by UI cancel action).
    pub fn cancel_by_transfer_id(&self, transfer_id: &str) {
        if let Ok(guard) = self.inner.lock() {
            for (k, tx) in guard.iter() {
                if k.transfer_id == transfer_id {
                    let _ = tx.send(true);
                }
            }
        }
    }

    /// Cancels all active transfers belonging to a revoked peer fingerprint.
    pub fn cancel_by_peer(&self, peer_fingerprint: &str) {
        if let Ok(guard) = self.inner.lock() {
            for (k, tx) in guard.iter() {
                if k.peer_fingerprint.eq_ignore_ascii_case(peer_fingerprint) {
                    let _ = tx.send(true);
                }
            }
        }
    }

    pub fn cancel_all(&self) {
        if let Ok(guard) = self.inner.lock() {
            for tx in guard.values() {
                let _ = tx.send(true);
            }
        }
    }
}

/// Performs a bounded graceful TLS shutdown (`close_notify`) without waiting indefinitely (fixes V1-07).
pub async fn graceful_tls_shutdown<S: AsyncWrite + Unpin>(stream: &mut S) {
    let _ = timeout(TLS_SHUTDOWN_TIMEOUT, stream.flush()).await;
    let _ = timeout(TLS_SHUTDOWN_TIMEOUT, stream.shutdown()).await;
}

/// Binds a dual-stack IPv6+IPv4 TCP listener (`[::]:port` with `IPV6_V6ONLY = false`) when
/// supported by the host OS, falling back cleanly to IPv4 `0.0.0.0:port` (fixes V1-13).
pub async fn bind_dual_stack_tcp_listener(port: u16) -> std::io::Result<TcpListener> {
    if let Ok(std_listener) = bind_dual_stack_std(port) {
        std_listener.set_nonblocking(true)?;
        return TcpListener::from_std(std_listener);
    }
    TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], port))).await
}

#[cfg(windows)]
fn bind_dual_stack_std(port: u16) -> std::io::Result<std::net::TcpListener> {
    use std::os::windows::io::FromRawSocket;

    #[link(name = "ws2_32")]
    extern "system" {
        fn socket(af: i32, sock_type: i32, protocol: i32) -> usize;
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
        fn bind(s: usize, name: *const SockAddrIn6, namelen: i32) -> i32;
        fn listen(s: usize, backlog: i32) -> i32;
        fn closesocket(s: usize) -> i32;
        fn WSAGetLastError() -> i32;
    }

    #[repr(C)]
    struct SockAddrIn6 {
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    // Ensure Winsock is initialized via std before calling raw WinSock functions.
    let _ = std::net::UdpSocket::bind("127.0.0.1:0");

    const AF_INET6: i32 = 23;
    const SOCK_STREAM: i32 = 1;
    const IPPROTO_TCP: i32 = 6;
    const IPPROTO_IPV6: i32 = 41;
    const IPV6_V6ONLY: i32 = 27;
    const SOL_SOCKET: i32 = 0xFFFF;
    const SO_REUSEADDR: i32 = 0x0004;
    const INVALID_SOCKET: usize = !0usize;

    unsafe {
        let sock = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
        if sock == INVALID_SOCKET {
            return Err(std::io::Error::from_raw_os_error(WSAGetLastError()));
        }

        let v6_only: i32 = 0;
        if setsockopt(
            sock,
            IPPROTO_IPV6,
            IPV6_V6ONLY,
            (&v6_only as *const i32).cast::<u8>(),
            std::mem::size_of::<i32>() as i32,
        ) != 0
        {
            let err = WSAGetLastError();
            closesocket(sock);
            return Err(std::io::Error::from_raw_os_error(err));
        }

        let reuse: i32 = 1;
        let _ = setsockopt(
            sock,
            SOL_SOCKET,
            SO_REUSEADDR,
            (&reuse as *const i32).cast::<u8>(),
            std::mem::size_of::<i32>() as i32,
        );

        let addr = SockAddrIn6 {
            sin6_family: AF_INET6 as u16,
            sin6_port: port.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: [0u8; 16], // ::
            sin6_scope_id: 0,
        };
        if bind(sock, &addr, std::mem::size_of::<SockAddrIn6>() as i32) != 0 {
            let err = WSAGetLastError();
            closesocket(sock);
            return Err(std::io::Error::from_raw_os_error(err));
        }
        if listen(sock, 128) != 0 {
            let err = WSAGetLastError();
            closesocket(sock);
            return Err(std::io::Error::from_raw_os_error(err));
        }

        Ok(std::net::TcpListener::from_raw_socket(sock as u64))
    }
}

#[cfg(not(windows))]
fn bind_dual_stack_std(port: u16) -> std::io::Result<std::net::TcpListener> {
    std::net::TcpListener::bind(SocketAddr::from(([0u16; 8], port)))
}

/// Resumable client handle returned when a v2 send transfer is interrupted cleanly.
#[derive(Debug, Clone)]
pub struct ClientResumeHandle {
    pub transfer_id: String,
    pub resume_token: String,
    pub manifest_sha256: String,
    pub target_ip: IpAddr,
    pub target_port: u16,
    pub target_name: String,
    pub expected_fingerprint: Option<String>,
    pub files: Vec<(SelectedFile, FileEntryV2)>,
}

/// Result of running a v2 outgoing transfer (allows callers/tests to inspect exact state & resume handle).
#[derive(Debug)]
pub struct V2SendOutcome {
    pub final_state: V2TransferState,
    pub transfer_id: String,
    pub negotiated_chunk_bytes: usize,
    pub resume_handle: Option<ClientResumeHandle>,
    pub error: Option<FerrashError>,
}

/// Context passed into the v2 server handler for one ALPN-negotiated `"ferrash/2"` stream.
#[derive(Clone)]
pub struct V2ServerContext {
    pub local: LocalIdentity,
    pub policy_rx: watch::Receiver<Arc<ReceivePolicy>>,
    pub limits: ConnectionLimits,
    pub cancel_registry: CompositeCancelRegistry,
    pub resume_store: ResumeStore,
    pub transfer_event_tx: mpsc::UnboundedSender<TransferEvent>,
    pub repaint_ctx: Option<egui::Context>,
    pub preferred_chunk_bytes: u32,
}

/// Handles a single incoming TLS 1.3 connection where ALPN negotiated `"ferrash/2"`.
pub async fn handle_incoming_v2_stream<S>(
    mut stream: S,
    peer_addr: SocketAddr,
    authenticated_peer_fp: Option<String>,
    ctx: V2ServerContext,
) -> Option<Device>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut chunk_buf = vec![0u8; MAX_CHUNK_BYTES];
    let mut next_msg_id: u32 = 1;
    let mut alloc_msg_id = || {
        let id = next_msg_id;
        next_msg_id = next_msg_id.wrapping_add(1).max(1);
        id
    };

    // 1. Read mandatory SESSION_HELLO
    let hello_frame = match timeout(
        HANDSHAKE_TIMEOUT,
        read_v2_frame_into(&mut stream, &mut chunk_buf, DEFAULT_CHUNK_BYTES),
    )
    .await
    {
        Ok(Ok(frame)) => frame,
        Ok(Err(err)) => {
            send_v2_error(&mut stream, 0, alloc_msg_id(), &err).await;
            graceful_tls_shutdown(&mut stream).await;
            return None;
        }
        Err(_) => {
            graceful_tls_shutdown(&mut stream).await;
            return None;
        }
    };

    let V2FrameBody::SessionHello(hello) = hello_frame.body else {
        let err = FerrashError::new(
            ErrorCode::UnexpectedMessage,
            "Expected SESSION_HELLO as first v2 message.",
        );
        send_v2_error(&mut stream, 0, alloc_msg_id(), &err).await;
        graceful_tls_shutdown(&mut stream).await;
        return None;
    };

    let policy = ctx.policy_rx.borrow().clone();
    let session_id = format!("ses-{}", Uuid::new_v4().simple());

    // Self-connection or trusted fingerprint mismatch rejection at session boundary.
    if hello.device_id == ctx.local.device_id {
        let ack = SessionAck {
            in_reply_to: hello_frame.header.msg_id,
            protocol_minor: PROTOCOL_V2_MINOR,
            accepted: false,
            device_id: ctx.local.device_id.clone(),
            device_name: ctx.local.device_name.clone(),
            device_type: ctx.local.device_type,
            server_nonce: generate_csprng_hex_256(),
            session_id,
            negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES as u32,
            receive_ready: policy.receive_ready,
            capabilities: V2_CAPABILITIES.iter().map(|s| (*s).to_string()).collect(),
            error_code: Some(ErrorCode::AuthFailed.as_u16()),
            reason: Some("Cannot connect to the same device.".to_string()),
        };
        let _ = timeout(
            HANDSHAKE_TIMEOUT,
            write_v2_json(&mut stream, MsgType::SessionAck, FLAG_END_STREAM, 0, alloc_msg_id(), &ack),
        )
        .await;
        graceful_tls_shutdown(&mut stream).await;
        return None;
    }

    let trust_state =
        policy.verify_trusted_identity(&hello.device_id, authenticated_peer_fp.as_deref());
    if let TrustCheckResult::FingerprintMismatch { .. } = trust_state {
        log_security_or_net(
            "V2Server",
            "fingerprint_mismatch_rejected",
            &[("peer_id", &hello.device_id)],
        );
        let ack = SessionAck {
            in_reply_to: hello_frame.header.msg_id,
            protocol_minor: PROTOCOL_V2_MINOR,
            accepted: false,
            device_id: ctx.local.device_id.clone(),
            device_name: ctx.local.device_name.clone(),
            device_type: ctx.local.device_type,
            server_nonce: generate_csprng_hex_256(),
            session_id,
            negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES as u32,
            receive_ready: policy.receive_ready,
            capabilities: V2_CAPABILITIES.iter().map(|s| (*s).to_string()).collect(),
            error_code: Some(ErrorCode::FingerprintMismatch.as_u16()),
            reason: Some("Trusted device certificate fingerprint mismatch.".to_string()),
        };
        let _ = timeout(
            HANDSHAKE_TIMEOUT,
            write_v2_json(&mut stream, MsgType::SessionAck, FLAG_END_STREAM, 0, alloc_msg_id(), &ack),
        )
        .await;
        graceful_tls_shutdown(&mut stream).await;
        return None;
    }

    let negotiated_chunk = match negotiate_chunk_size(
        hello.min_chunk_bytes,
        hello.preferred_chunk_bytes,
        hello.max_chunk_bytes,
        MIN_CHUNK_BYTES as u32,
        ctx.preferred_chunk_bytes.clamp(MIN_CHUNK_BYTES as u32, MAX_CHUNK_BYTES as u32),
        MAX_CHUNK_BYTES as u32,
    ) {
        Ok(c) => c,
        Err(err) => {
            send_v2_error(&mut stream, 0, alloc_msg_id(), &err).await;
            graceful_tls_shutdown(&mut stream).await;
            return None;
        }
    };

    let ack = SessionAck {
        in_reply_to: hello_frame.header.msg_id,
        protocol_minor: PROTOCOL_V2_MINOR,
        accepted: true,
        device_id: ctx.local.device_id.clone(),
        device_name: ctx.local.device_name.clone(),
        device_type: ctx.local.device_type,
        server_nonce: generate_csprng_hex_256(),
        session_id,
        negotiated_chunk_bytes: negotiated_chunk,
        receive_ready: policy.receive_ready,
        capabilities: V2_CAPABILITIES.iter().map(|s| (*s).to_string()).collect(),
        error_code: None,
        reason: None,
    };

    if timeout(
        HANDSHAKE_TIMEOUT,
        write_v2_json(&mut stream, MsgType::SessionAck, 0, 0, alloc_msg_id(), &ack),
    )
    .await
    .is_err()
    {
        graceful_tls_shutdown(&mut stream).await;
        return None;
    }

    let verified_device = Device {
        id: hello.device_id.clone(),
        name: hello.device_name.clone(),
        device_type: hello.device_type,
        ip_address: peer_addr.ip().to_string(),
        candidate_ips: vec![peer_addr.ip().to_string()],
        port: hello.listen_port,
        protocol_version: "2.0".to_string(),
        status: ConnectionStatus::Connected,
        is_manual: false,
        mdns_fullname: None,
        last_error: None,
        cert_fingerprint: authenticated_peer_fp.clone(),
        receive_ready: true,
    };

    let mut last_peer_msg_id: u32 = hello_frame.header.msg_id;
    let idle_deadline = tokio::time::Instant::now() + SESSION_IDLE_TIMEOUT;
    let mut ping_count: usize = 0;

    // 2. Session command loop: absolute deadline not reset by PING (F9) + monotonic msg_id (F15).
    loop {
        let next = match tokio::time::timeout_at(
            idle_deadline,
            read_v2_frame_into(&mut stream, &mut chunk_buf, negotiated_chunk as usize),
        )
        .await
        {
            Ok(Ok(f)) => f,
            Ok(Err(err)) => {
                // Clean peer EOF after handshake-only probe is normal.
                if err.code != ErrorCode::TransferInterrupted {
                    send_v2_error(&mut stream, 0, alloc_msg_id(), &err).await;
                }
                graceful_tls_shutdown(&mut stream).await;
                return Some(verified_device);
            }
            Err(_) => {
                graceful_tls_shutdown(&mut stream).await;
                return Some(verified_device);
            }
        };

        if let Err(err) = check_monotonic_peer_msg_id(&mut last_peer_msg_id, next.header.msg_id) {
            send_v2_error(&mut stream, next.header.stream_id, alloc_msg_id(), &err).await;
            graceful_tls_shutdown(&mut stream).await;
            return Some(verified_device);
        }

        match next.body {
            V2FrameBody::Ping(data) => {
                ping_count += 1;
                if ping_count > MAX_SESSION_PINGS {
                    let err = FerrashError::new(
                        ErrorCode::MalformedFrame,
                        "Too many PING frames on idle v2 session.",
                    );
                    send_v2_error(&mut stream, 0, alloc_msg_id(), &err).await;
                    graceful_tls_shutdown(&mut stream).await;
                    return Some(verified_device);
                }
                let _ = timeout(
                    HANDSHAKE_TIMEOUT,
                    write_v2_ping_pong(&mut stream, true, alloc_msg_id(), &data),
                )
                .await;
            }
            V2FrameBody::SessionClose(_) => {
                graceful_tls_shutdown(&mut stream).await;
                return Some(verified_device);
            }
            V2FrameBody::TransferOffer(offer) => {
                handle_v2_incoming_offer(
                    &mut stream,
                    next.header.stream_id,
                    offer,
                    &hello,
                    peer_addr,
                    authenticated_peer_fp.as_deref(),
                    negotiated_chunk as usize,
                    &mut chunk_buf,
                    &mut next_msg_id,
                    &mut last_peer_msg_id,
                    &ctx,
                )
                .await;
                graceful_tls_shutdown(&mut stream).await;
                return Some(verified_device);
            }
            V2FrameBody::ResumeRequest(req) => {
                handle_v2_incoming_resume(
                    &mut stream,
                    next.header.stream_id,
                    req,
                    &hello,
                    authenticated_peer_fp.as_deref(),
                    negotiated_chunk as usize,
                    &mut chunk_buf,
                    &mut next_msg_id,
                    &mut last_peer_msg_id,
                    &ctx,
                )
                .await;
                graceful_tls_shutdown(&mut stream).await;
                return Some(verified_device);
            }
            _ => {
                let err = FerrashError::new(
                    ErrorCode::UnexpectedMessage,
                    "Unexpected message on idle v2 session.",
                );
                send_v2_error(&mut stream, next.header.stream_id, alloc_msg_id(), &err).await;
                graceful_tls_shutdown(&mut stream).await;
                return Some(verified_device);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_v2_incoming_offer<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    stream_id: u32,
    offer: TransferOfferV2,
    peer_hello: &SessionHello,
    peer_addr: SocketAddr,
    authenticated_peer_fp: Option<&str>,
    negotiated_chunk: usize,
    chunk_buf: &mut [u8],
    next_msg_id: &mut u32,
    last_peer_msg_id: &mut u32,
    ctx: &V2ServerContext,
) {
    let mut alloc_id = || {
        let id = *next_msg_id;
        *next_msg_id = next_msg_id.wrapping_add(1).max(1);
        id
    };

    let mut sm = TransferStateMachine::new(V2TransferState::Authenticating);
    let _ = sm.transition(V2TransferState::OfferSent);

    // 1. Assemble full manifest under an absolute manifest phase deadline (F9) BEFORE approval/disk ops.
    let manifest_deadline = tokio::time::Instant::now() + MANIFEST_PHASE_DEADLINE;
    let files: Vec<FileEntryV2> = if offer.manifest_pages == 0 {
        offer.files.clone()
    } else {
        let mut collected = Vec::with_capacity(offer.total_files as usize);
        let mut total_manifest_bytes = 0usize;
        for expected_page in 0..offer.manifest_pages {
            let page_frame = match tokio::time::timeout_at(
                manifest_deadline,
                read_v2_frame_into(stream, chunk_buf, negotiated_chunk),
            )
            .await
            {
                Ok(Ok(f)) => f,
                Ok(Err(err)) => {
                    send_v2_error(stream, stream_id, alloc_id(), &err).await;
                    return;
                }
                Err(_) => {
                    let err = FerrashError::new(
                        ErrorCode::TransferInterrupted,
                        "Timed out receiving MANIFEST_PAGE.",
                    );
                    send_v2_error(stream, stream_id, alloc_id(), &err).await;
                    return;
                }
            };
            if let Err(err) = check_monotonic_peer_msg_id(last_peer_msg_id, page_frame.header.msg_id) {
                send_v2_error(stream, stream_id, alloc_id(), &err).await;
                return;
            }
            total_manifest_bytes += page_frame.header.payload_len as usize;
            if total_manifest_bytes > MAX_MANIFEST_TOTAL_BYTES
                || (expected_page as usize) >= MAX_MANIFEST_PAGES
            {
                let err = FerrashError::new(
                    ErrorCode::MalformedFrame,
                    "Paginated manifest exceeds aggregate byte limit.",
                );
                send_v2_error(stream, stream_id, alloc_id(), &err).await;
                return;
            }
            match page_frame.body {
                V2FrameBody::ManifestPage(page)
                    if page.transfer_id == offer.transfer_id
                        && page.page_index == expected_page
                        && page.total_pages == offer.manifest_pages =>
                {
                    // Reject manifest entry amplification immediately before materializing excess entries (F5).
                    if collected.len().saturating_add(page.files.len())
                        > offer.total_files as usize
                    {
                        let err = FerrashError::new(
                            ErrorCode::MalformedFrame,
                            "Paginated manifest entries exceed declared total_files.",
                        );
                        send_v2_error(stream, stream_id, alloc_id(), &err).await;
                        return;
                    }
                    collected.extend(page.files);
                }
                _ => {
                    let err = FerrashError::new(
                        ErrorCode::UnexpectedMessage,
                        "Expected ordered MANIFEST_PAGE frame.",
                    );
                    send_v2_error(stream, stream_id, alloc_id(), &err).await;
                    return;
                }
            }
        }
        if collected.len() != offer.total_files as usize {
            let err = FerrashError::new(
                ErrorCode::MalformedFrame,
                "Assembled manifest file count does not match total_files.",
            );
            send_v2_error(stream, stream_id, alloc_id(), &err).await;
            return;
        }
        let mut byte_sum: u64 = 0;
        for (i, entry) in collected.iter().enumerate() {
            if entry.index as usize != i {
                let err = FerrashError::new(
                    ErrorCode::MalformedFrame,
                    "Non-contiguous file_index in paginated manifest.",
                );
                send_v2_error(stream, stream_id, alloc_id(), &err).await;
                return;
            }
            if let Err(err) = validate_file_entry(entry) {
                send_v2_error(stream, stream_id, alloc_id(), &err).await;
                return;
            }
            let Some(next_sum) = byte_sum.checked_add(entry.size_bytes) else {
                let err = FerrashError::new(ErrorCode::MalformedFrame, "Manifest size overflow.");
                send_v2_error(stream, stream_id, alloc_id(), &err).await;
                return;
            };
            byte_sum = next_sum;
        }
        if byte_sum != offer.total_bytes {
            let err = FerrashError::new(
                ErrorCode::MalformedFrame,
                "Paginated manifest total_bytes mismatch.",
            );
            send_v2_error(stream, stream_id, alloc_id(), &err).await;
            return;
        }
        let computed_digest = compute_manifest_sha256(&collected);
        if !computed_digest.eq_ignore_ascii_case(&offer.manifest_sha256) {
            let err = FerrashError::new(
                ErrorCode::IntegrityMismatch,
                "Paginated manifest_sha256 digest mismatch.",
            );
            send_v2_error(stream, stream_id, alloc_id(), &err).await;
            return;
        }
        collected
    };

    let file_names: Vec<String> = files.iter().map(|f| f.name.clone()).collect();
    let summary_name = summarize_file_names(&file_names);
    let total_bytes = offer.total_bytes;

    // 2. Evaluate background ReceivePolicy BEFORE touching GUI (fixes V1-06!).
    let policy = ctx.policy_rx.borrow().clone();
    if !policy.receive_ready {
        let _ = sm.transition(V2TransferState::Rejected);
        send_v2_reject(
            stream,
            stream_id,
            alloc_id(),
            &offer.transfer_id,
            ErrorCode::ReceiverUnavailable,
            "Receiver is currently paused.",
        )
        .await;
        log_security_or_net(
            "V2Receiver",
            "rejected_while_paused",
            &[("transfer_id", &offer.transfer_id)],
        );
        return;
    }

    // Check active transfer limit (V1-05)
    let Some(_transfer_permit) = ctx.limits.try_acquire_active_transfer() else {
        let _ = sm.transition(V2TransferState::Rejected);
        send_v2_reject(
            stream,
            stream_id,
            alloc_id(),
            &offer.transfer_id,
            ErrorCode::ReceiverUnavailable,
            "Receiver active transfer limit reached.",
        )
        .await;
        return;
    };

    // Check composite transfer_id collision (V1-04)
    let peer_fp_key = authenticated_peer_fp
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_else(|| format!("UNAUTH:{}", peer_addr.ip()));
    let composite_key = CompositeTransferKey::new(peer_fp_key.clone(), offer.transfer_id.clone());
    let mut cancel_rx = match ctx.cancel_registry.try_register(composite_key.clone()) {
        Ok(rx) => rx,
        Err(err) => {
            let _ = sm.transition(V2TransferState::Rejected);
            send_v2_reject(
                stream,
                stream_id,
                alloc_id(),
                &offer.transfer_id,
                err.code,
                &err.message,
            )
            .await;
            return;
        }
    };

    let trust_state = policy.verify_trusted_identity(&peer_hello.device_id, authenticated_peer_fp);
    if let TrustCheckResult::FingerprintMismatch { .. } = trust_state {
        ctx.cancel_registry.remove(&composite_key);
        let _ = sm.transition(V2TransferState::Rejected);
        send_v2_reject(
            stream,
            stream_id,
            alloc_id(),
            &offer.transfer_id,
            ErrorCode::FingerprintMismatch,
            "Trusted device certificate fingerprint mismatch.",
        )
        .await;
        return;
    }

    let rel_entries: Vec<(String, Option<String>)> = files
        .iter()
        .map(|f| (f.name.clone(), f.relative_path.clone()))
        .collect();

    // Pre-approval manifest collision, Unicode normalization, file-vs-dir, and path length validation (F12).
    if let Err(err) = validate_manifest_paths_and_collisions(&policy.receive_folder, &rel_entries) {
        ctx.cancel_registry.remove(&composite_key);
        let _ = sm.transition(V2TransferState::Rejected);
        send_v2_reject(
            stream,
            stream_id,
            alloc_id(),
            &offer.transfer_id,
            ErrorCode::InvalidPathOrFilename,
            &err.to_string(),
        )
        .await;
        return;
    }

    // Disk space pre-check BEFORE approval (accounting for concurrent active reservations).
    if let Err(err) = ctx
        .limits
        .check_disk_space_with_reservations(&policy.receive_folder, total_bytes)
    {
        ctx.cancel_registry.remove(&composite_key);
        let _ = sm.transition(V2TransferState::Rejected);
        send_v2_reject(
            stream,
            stream_id,
            alloc_id(),
            &offer.transfer_id,
            ErrorCode::InsufficientStorage,
            &err.to_string(),
        )
        .await;
        return;
    }

    // 3. Decide approval: Background Auto Accept if trusted+enabled, otherwise request GUI consent.
    let approval = if policy.auto_accept_enabled && trust_state == TrustCheckResult::Trusted {
        log_security_or_net(
            "V2Receiver",
            "auto_accepted_in_background",
            &[("transfer_id", &offer.transfer_id)],
        );
        IncomingApproval {
            accepted: true,
            conflict_resolution: policy.auto_accept_conflict_resolution,
            save_dir: policy.receive_folder.clone(),
            reason: None,
        }
    } else {
        let Some(_approval_permit) = ctx.limits.try_acquire_pending_approval() else {
            ctx.cancel_registry.remove(&composite_key);
            let _ = sm.transition(V2TransferState::Rejected);
            send_v2_reject(
                stream,
                stream_id,
                alloc_id(),
                &offer.transfer_id,
                ErrorCode::ReceiverUnavailable,
                "Too many pending transfer approval requests.",
            )
            .await;
            return;
        };

        let _ = sm.transition(V2TransferState::WaitingForApproval);
        let conflicts = find_existing_conflicts_with_relpaths(&policy.receive_folder, &rel_entries);
        let short_fp = authenticated_peer_fp
            .map(format_short_fingerprint)
            .unwrap_or_else(|| "UNVERIFIED".to_string());

        let ui_request = IncomingTransferRequest {
            id: offer.transfer_id.clone(),
            sender_id: peer_hello.device_id.clone(),
            sender_name: peer_hello.device_name.clone(),
            sender_type: peer_hello.device_type,
            sender_ip: peer_addr.ip().to_string(),
            sender_fingerprint: short_fp,
            authenticated_fingerprint: authenticated_peer_fp.map(|s| s.to_string()),
            files: files
                .iter()
                .map(|f| {
                    (
                        f.relative_path.clone().unwrap_or_else(|| f.name.clone()),
                        f.size_bytes,
                    )
                })
                .collect(),
            conflicting_files: conflicts,
            selected_conflict_resolution: ConflictResolution::Rename,
            trust_sender: false,
        };

        let (decision_tx, decision_rx) = oneshot::channel::<IncomingApproval>();
        if ctx
            .transfer_event_tx
            .send(TransferEvent::IncomingOffer(IncomingOfferHandle {
                request: ui_request,
                decision_tx,
            }))
            .is_err()
        {
            ctx.cancel_registry.remove(&composite_key);
            return;
        }
        if let Some(c) = &ctx.repaint_ctx {
            c.request_repaint();
        }

        tokio::select! {
            res = timeout(APPROVAL_WAIT_TIMEOUT, decision_rx) => {
                match res {
                    Ok(Ok(app)) => app,
                    Ok(Err(_)) => {
                        ctx.cancel_registry.remove(&composite_key);
                        let _ = sm.transition(V2TransferState::Rejected);
                        send_v2_reject(stream, stream_id, alloc_id(), &offer.transfer_id, ErrorCode::ReceiverRejected, "Transfer request dismissed.").await;
                        return;
                    }
                    Err(_) => {
                        ctx.cancel_registry.remove(&composite_key);
                        let _ = sm.transition(V2TransferState::Expired);
                        send_v2_reject(stream, stream_id, alloc_id(), &offer.transfer_id, ErrorCode::ApprovalTimeout, "Transfer approval timed out.").await;
                        emit_v2_cancelled(&ctx.transfer_event_tx, &ctx.repaint_ctx, TransferDirection::Received, &offer.transfer_id, &peer_hello.device_name, &summary_name, total_bytes, "Incoming transfer request timed out.".to_string());
                        return;
                    }
                }
            }
            incoming = read_v2_frame_into(stream, chunk_buf, negotiated_chunk) => {
                ctx.cancel_registry.remove(&composite_key);
                let _ = sm.cancel();
                let reason = match incoming {
                    Ok(f) => match f.body {
                        V2FrameBody::TransferCancel(c) => c.reason,
                        _ => "Sender disconnected before approval.".to_string(),
                    },
                    Err(_) => "Sender disconnected before approval.".to_string(),
                };
                emit_v2_cancelled(&ctx.transfer_event_tx, &ctx.repaint_ctx, TransferDirection::Received, &offer.transfer_id, &peer_hello.device_name, &summary_name, total_bytes, reason);
                return;
            }
        }
    };

    if !approval.accepted {
        ctx.cancel_registry.remove(&composite_key);
        let _ = sm.transition(V2TransferState::Rejected);
        let reason = approval
            .reason
            .unwrap_or_else(|| "Transfer rejected by receiver.".to_string());
        send_v2_reject(
            stream,
            stream_id,
            alloc_id(),
            &offer.transfer_id,
            ErrorCode::ReceiverRejected,
            &reason,
        )
        .await;
        emit_v2_cancelled(
            &ctx.transfer_event_tx,
            &ctx.repaint_ctx,
            TransferDirection::Received,
            &offer.transfer_id,
            &peer_hello.device_name,
            &summary_name,
            total_bytes,
            reason,
        );
        return;
    }

    // Atomically reserve disk space on chosen `approval.save_dir` so concurrent transfers cannot overcommit.
    let _disk_guard = match ctx
        .limits
        .try_reserve_disk_space(&approval.save_dir, total_bytes)
    {
        Ok(g) => g,
        Err(err) => {
            ctx.cancel_registry.remove(&composite_key);
            let _ = sm.transition(V2TransferState::Rejected);
            send_v2_reject(
                stream,
                stream_id,
                alloc_id(),
                &offer.transfer_id,
                ErrorCode::InsufficientStorage,
                &err.to_string(),
            )
            .await;
            return;
        }
    };

    // Re-validate manifest path lengths against user-selected `approval.save_dir` if different (F12).
    if approval.save_dir != policy.receive_folder {
        if let Err(err) = validate_manifest_paths_and_collisions(&approval.save_dir, &rel_entries) {
            ctx.cancel_registry.remove(&composite_key);
            let _ = sm.transition(V2TransferState::Rejected);
            send_v2_reject(
                stream,
                stream_id,
                alloc_id(),
                &offer.transfer_id,
                ErrorCode::InvalidPathOrFilename,
                &err.to_string(),
            )
            .await;
            return;
        }
    }

    // Prepare unpredictable CSPRNG per-file temp `.part` paths (fixes F3 deterministic collision/symlink risk)
    // and track newly created subdirectories so empty trees are cleaned up on fail/cancel (F12).
    let mut part_paths: Vec<PathBuf> = Vec::with_capacity(files.len());
    let mut created_dirs: Vec<PathBuf> = Vec::new();
    for entry in &files {
        let target_dir = match entry.relative_path.as_deref() {
            Some(rel) => {
                match resolve_safe_subdirectory_tracking(&approval.save_dir, rel, &mut created_dirs)
                {
                    Ok((dir, _)) => dir,
                    Err(err) => {
                        cleanup_empty_created_dirs(&created_dirs);
                        ctx.cancel_registry.remove(&composite_key);
                        send_v2_reject(
                            stream,
                            stream_id,
                            alloc_id(),
                            &offer.transfer_id,
                            ErrorCode::InvalidPathOrFilename,
                            &err.to_string(),
                        )
                        .await;
                        return;
                    }
                }
            }
            None => match ensure_receive_dir(&approval.save_dir) {
                Ok(dir) => dir,
                Err(err) => {
                    cleanup_empty_created_dirs(&created_dirs);
                    ctx.cancel_registry.remove(&composite_key);
                    send_v2_reject(
                        stream,
                        stream_id,
                        alloc_id(),
                        &offer.transfer_id,
                        ErrorCode::StorageIoError,
                        &err.to_string(),
                    )
                    .await;
                    return;
                }
            },
        };
        let part_name = format!(".ferrash-{}.part", Uuid::new_v4());
        part_paths.push(target_dir.join(part_name));
    }

    // Issue resume token ONLY for cryptographically authenticated mTLS peers!
    let resume_session = if authenticated_peer_fp.is_some() {
        ctx.resume_store
            .create_session(
                &composite_key,
                offer.manifest_sha256.clone(),
                approval.save_dir.clone(),
                approval.conflict_resolution,
                &files,
                &part_paths,
            )
            .ok()
    } else {
        None
    };

    let _ = sm.transition(V2TransferState::Accepted);
    let decision = TransferDecisionV2 {
        transfer_id: offer.transfer_id.clone(),
        accepted: true,
        initial_window_bytes: INITIAL_CREDIT_WINDOW,
        max_in_flight_files: 1,
        resume_token: resume_session.as_ref().map(|r| r.resume_token.clone()),
        resume_expires_unix: resume_session.as_ref().map(|r| r.expires_at_unix),
        error_code: None,
        reason: None,
    };
    if timeout(
        STREAM_IO_TIMEOUT,
        write_v2_json(
            stream,
            MsgType::TransferDecision,
            0,
            stream_id,
            alloc_id(),
            &decision,
        ),
    )
    .await
    .is_err()
    {
        ctx.cancel_registry.remove(&composite_key);
        ctx.resume_store.discard_session(&composite_key, true);
        cleanup_empty_created_dirs(&created_dirs);
        return;
    }

    // 4. Receive all files with credit-based flow control (`WINDOW_UPDATE`), SHA-256, & atomic commit.
    let _ = sm.transition(V2TransferState::Transferring);
    let mut tracker = SpeedTracker::start();
    let mut overall_received: u64 = 0;
    let mut saved_paths: Vec<PathBuf> = Vec::with_capacity(files.len());
    let mut completed_hashes: Vec<(u32, String)> = Vec::with_capacity(files.len());

    for (expected_idx, entry) in files.iter().enumerate() {
        let part_path = &part_paths[expected_idx];
        match receive_single_v2_file(
            stream,
            stream_id,
            &offer.transfer_id,
            &peer_hello.device_name,
            &summary_name,
            total_bytes,
            files.len(),
            entry,
            &approval.save_dir,
            approval.conflict_resolution,
            part_path,
            0,
            Sha256::new(),
            negotiated_chunk,
            chunk_buf,
            &mut cancel_rx,
            &mut tracker,
            &mut overall_received,
            next_msg_id,
            last_peer_msg_id,
            &ctx.transfer_event_tx,
            &ctx.repaint_ctx,
        )
        .await
        {
            FileReceiveOutcome::Committed { saved_path, sha256 } => {
                let _ = ctx.resume_store.mark_file_completed(
                    &composite_key,
                    entry.index,
                    saved_path.clone(),
                    sha256.clone(),
                );
                saved_paths.push(saved_path);
                completed_hashes.push((entry.index, sha256));
            }
            FileReceiveOutcome::Cancelled {
                reason,
                keep_partial,
            } => {
                let _ = sm.cancel();
                ctx.cancel_registry.remove(&composite_key);
                if !keep_partial {
                    ctx.resume_store.discard_session(&composite_key, true);
                    cleanup_empty_created_dirs(&created_dirs);
                }
                emit_v2_cancelled(
                    &ctx.transfer_event_tx,
                    &ctx.repaint_ctx,
                    TransferDirection::Received,
                    &offer.transfer_id,
                    &peer_hello.device_name,
                    &summary_name,
                    total_bytes,
                    reason,
                );
                return;
            }
            FileReceiveOutcome::Interrupted { error } => {
                // Keep partial `.part` file & resume session on disk for safe v2 resume!
                let _ = sm.transition(V2TransferState::Interrupted);
                ctx.cancel_registry.remove(&composite_key);
                emit_v2_failed(
                    &ctx.transfer_event_tx,
                    &ctx.repaint_ctx,
                    TransferDirection::Received,
                    &offer.transfer_id,
                    &peer_hello.device_name,
                    &summary_name,
                    total_bytes,
                    error.to_string(),
                );
                return;
            }
            FileReceiveOutcome::FatalFailed { error } => {
                let _ = sm.transition(V2TransferState::Failed);
                ctx.cancel_registry.remove(&composite_key);
                ctx.resume_store.discard_session(&composite_key, true);
                cleanup_empty_created_dirs(&created_dirs);
                emit_v2_failed(
                    &ctx.transfer_event_tx,
                    &ctx.repaint_ctx,
                    TransferDirection::Received,
                    &offer.transfer_id,
                    &peer_hello.device_name,
                    &summary_name,
                    total_bytes,
                    error.to_string(),
                );
                return;
            }
        }
    }

    // 5. Verify transfer-level manifest/batch SHA-256 (`TRANSFER_COMPLETE` -> `TRANSFER_COMPLETE_ACK`).
    let expected_transfer_sha = compute_transfer_sha256(&completed_hashes);
    if let Ok(Ok(frame)) = timeout(
        STREAM_IO_TIMEOUT,
        read_v2_frame_into(stream, chunk_buf, negotiated_chunk),
    )
    .await
    {
        if let Err(err) = check_monotonic_peer_msg_id(last_peer_msg_id, frame.header.msg_id) {
            send_v2_error(stream, stream_id, alloc_msg_id(next_msg_id), &err).await;
            ctx.cancel_registry.remove(&composite_key);
            ctx.resume_store.discard_session(&composite_key, true);
            cleanup_empty_created_dirs(&created_dirs);
            return;
        }
        if let V2FrameBody::TransferComplete(tc) = frame.body {
            let ok = tc.transfer_id == offer.transfer_id
                && tc.files_sent as usize == files.len()
                && tc.transfer_sha256.eq_ignore_ascii_case(&expected_transfer_sha);
            let ack = TransferCompleteAckV2 {
                transfer_id: offer.transfer_id.clone(),
                verified_files: completed_hashes.len() as u32,
                ok,
                error_code: if ok {
                    None
                } else {
                    Some(ErrorCode::IntegrityMismatch.as_u16())
                },
            };
            let _ = timeout(
                Duration::from_secs(3),
                write_v2_json(
                    stream,
                    MsgType::TransferCompleteAck,
                    FLAG_END_STREAM,
                    stream_id,
                    alloc_msg_id(next_msg_id),
                    &ack,
                ),
            )
            .await;
            if !ok {
                ctx.cancel_registry.remove(&composite_key);
                ctx.resume_store.discard_session(&composite_key, true);
                cleanup_empty_created_dirs(&created_dirs);
                emit_v2_failed(
                    &ctx.transfer_event_tx,
                    &ctx.repaint_ctx,
                    TransferDirection::Received,
                    &offer.transfer_id,
                    &peer_hello.device_name,
                    &summary_name,
                    total_bytes,
                    "Transfer-level integrity digest mismatch.".to_string(),
                );
                return;
            }
        }
    }

    let _ = sm.transition(V2TransferState::Verifying);
    let _ = sm.transition(V2TransferState::Committing);
    let _ = sm.transition(V2TransferState::Completed);
    ctx.cancel_registry.remove(&composite_key);
    // Invalidate resume token & metadata now that all files are committed.
    ctx.resume_store.discard_session(&composite_key, false);

    let _ = ctx.transfer_event_tx.send(TransferEvent::Completed {
        transfer_id: offer.transfer_id,
        direction: TransferDirection::Received,
        peer_name: peer_hello.device_name.clone(),
        summary_name,
        total_bytes,
        saved_paths,
    });
    if let Some(c) = &ctx.repaint_ctx {
        c.request_repaint();
    }
}

/// Handles an incoming `RESUME_REQUEST` over an authenticated v2 TLS 1.3 session (`PROTOCOL.md` §5).
#[allow(clippy::too_many_arguments)]
async fn handle_v2_incoming_resume<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    stream_id: u32,
    req: ResumeRequestV2,
    peer_hello: &SessionHello,
    authenticated_peer_fp: Option<&str>,
    negotiated_chunk: usize,
    chunk_buf: &mut [u8],
    next_msg_id: &mut u32,
    last_peer_msg_id: &mut u32,
    ctx: &V2ServerContext,
) {
    let mut alloc_id = || {
        let id = *next_msg_id;
        *next_msg_id = next_msg_id.wrapping_add(1).max(1);
        id
    };

    let Some(auth_fp) = authenticated_peer_fp else {
        let reject = ResumeRejectV2 {
            transfer_id: req.transfer_id,
            file_index: req.file_index,
            error_code: ErrorCode::AuthFailed.as_u16(),
            reason: "Resume requires mTLS client certificate authentication.".to_string(),
        };
        let _ = write_v2_json(
            stream,
            MsgType::ResumeReject,
            FLAG_END_STREAM,
            stream_id,
            alloc_id(),
            &reject,
        )
        .await;
        return;
    };

    let policy = ctx.policy_rx.borrow().clone();
    if !policy.receive_ready {
        let reject = ResumeRejectV2 {
            transfer_id: req.transfer_id,
            file_index: req.file_index,
            error_code: ErrorCode::ReceiverUnavailable.as_u16(),
            reason: "Receiver is currently paused.".to_string(),
        };
        let _ = write_v2_json(
            stream,
            MsgType::ResumeReject,
            FLAG_END_STREAM,
            stream_id,
            alloc_id(),
            &reject,
        )
        .await;
        return;
    }

    let key = CompositeTransferKey::new(auth_fp, &req.transfer_id);

    // Check revocation: if peer is in trusted_devices with mismatched fp OR if session existed
    // for a trusted peer that was explicitly revoked.
    let trust = policy.verify_trusted_identity(&peer_hello.device_id, Some(auth_fp));
    let peer_revoked = matches!(trust, TrustCheckResult::FingerprintMismatch { .. });

    // Enforce active transfer concurrency permit identically to new transfers (R5 / F6).
    let _active_transfer_permit = match ctx.limits.try_acquire_active_transfer() {
        Some(p) => p,
        None => {
            let reject = ResumeRejectV2 {
                transfer_id: req.transfer_id,
                file_index: req.file_index,
                error_code: ErrorCode::ReceiverUnavailable.as_u16(),
                reason: "Receiver has reached maximum concurrent transfers.".to_string(),
            };
            let _ = write_v2_json(
                stream,
                MsgType::ResumeReject,
                FLAG_END_STREAM,
                stream_id,
                alloc_id(),
                &reject,
            )
            .await;
            return;
        }
    };

    // Acquire exclusive resume lock (prevents simultaneous resume race -> E5004).
    let _resume_lock = match ctx.resume_store.acquire_resume_lock(&key) {
        Ok(l) => l,
        Err(err) => {
            let reject = ResumeRejectV2 {
                transfer_id: req.transfer_id,
                file_index: req.file_index,
                error_code: err.code.as_u16(),
                reason: err.message,
            };
            let _ = write_v2_json(
                stream,
                MsgType::ResumeReject,
                FLAG_END_STREAM,
                stream_id,
                alloc_id(),
                &reject,
            )
            .await;
            return;
        }
    };

    let verified = match ctx.resume_store.validate_and_hash_partial_in_root(
        &key,
        &req.resume_token,
        &req.manifest_sha256,
        req.file_index,
        req.expected_size_bytes,
        peer_revoked,
        &policy.receive_folder,
    ) {
        Ok(v) => v,
        Err(err) => {
            let reject = ResumeRejectV2 {
                transfer_id: req.transfer_id,
                file_index: req.file_index,
                error_code: err.code.as_u16(),
                reason: err.message,
            };
            let _ = write_v2_json(
                stream,
                MsgType::ResumeReject,
                FLAG_END_STREAM,
                stream_id,
                alloc_id(),
                &reject,
            )
            .await;
            return;
        }
    };

    // Atomically reserve disk space ONLY for remaining unwritten bytes (avoid double-counting prefix — R5).
    let remaining_bytes = verified
        .file_entry
        .expected_size
        .saturating_sub(verified.resume_offset);
    let _disk_guard = match ctx
        .limits
        .try_reserve_disk_space(&verified.record.save_dir, remaining_bytes)
    {
        Ok(g) => g,
        Err(err) => {
            let reject = ResumeRejectV2 {
                transfer_id: req.transfer_id,
                file_index: req.file_index,
                error_code: ErrorCode::InsufficientStorage.as_u16(),
                reason: err.to_string(),
            };
            let _ = write_v2_json(
                stream,
                MsgType::ResumeReject,
                FLAG_END_STREAM,
                stream_id,
                alloc_id(),
                &reject,
            )
            .await;
            return;
        }
    };

    // Send RESUME_ACCEPT with exact resume_offset and verified prefix_sha256.
    let accept_msg_id = alloc_id();
    let accept = ResumeAcceptV2 {
        transfer_id: req.transfer_id.clone(),
        file_index: req.file_index,
        resume_offset: verified.resume_offset,
        prefix_sha256: verified.prefix_sha256.clone(),
        initial_window_bytes: INITIAL_CREDIT_WINDOW,
    };
    if timeout(
        STREAM_IO_TIMEOUT,
        write_v2_json(stream, MsgType::ResumeAccept, 0, stream_id, accept_msg_id, &accept),
    )
    .await
    .is_err()
    {
        return;
    }

    // Await sender's RESUME_STATUS confirming local source prefix matches.
    let status_frame = match timeout(
        STREAM_IO_TIMEOUT,
        read_v2_frame_into(stream, chunk_buf, negotiated_chunk),
    )
    .await
    {
        Ok(Ok(f)) => f,
        _ => return,
    };

    if let Err(err) = check_monotonic_peer_msg_id(last_peer_msg_id, status_frame.header.msg_id) {
        send_v2_error(stream, stream_id, alloc_id(), &err).await;
        return;
    }

    let V2FrameBody::ResumeStatus(status) = status_frame.body else {
        let err = FerrashError::new(
            ErrorCode::UnexpectedMessage,
            "Expected RESUME_STATUS after RESUME_ACCEPT.",
        );
        send_v2_error(stream, stream_id, alloc_id(), &err).await;
        return;
    };

    // Compatible R10 check: if peer sends `in_reply_to`, it MUST match our `RESUME_ACCEPT` msg_id.
    if let Some(reply_to) = status.in_reply_to {
        if reply_to != accept_msg_id {
            let err = FerrashError::new(
                ErrorCode::UnexpectedMessage,
                "RESUME_STATUS in_reply_to does not match RESUME_ACCEPT msg_id.",
            );
            send_v2_error(stream, stream_id, alloc_id(), &err).await;
            return;
        }
    }

    if status.transfer_id != req.transfer_id
        || status.file_index != req.file_index
        || !status.prefix_matched
        || status.resume_offset != verified.resume_offset
    {
        // Source file changed or partial file corrupted -> discard stale partial safely!
        crate::network::resume::safe_delete_temp_part(
            &policy.receive_folder,
            &verified.file_entry.temp_part_path,
        );
        ctx.resume_store.discard_session(&key, true);
        let reject = ResumeRejectV2 {
            transfer_id: req.transfer_id,
            file_index: req.file_index,
            error_code: ErrorCode::ResumePrefixMismatch.as_u16(),
            reason: "Prefix SHA-256 mismatch; partial file discarded for fresh restart."
                .to_string(),
        };
        let _ = write_v2_json(
            stream,
            MsgType::ResumeReject,
            FLAG_END_STREAM,
            stream_id,
            alloc_id(),
            &reject,
        )
        .await;
        return;
    }

    let mut cancel_rx = match ctx.cancel_registry.try_register(key.clone()) {
        Ok(rx) => rx,
        Err(err) => {
            send_v2_error(stream, stream_id, alloc_id(), &err).await;
            return;
        }
    };

    let entry_v2 = FileEntryV2 {
        index: verified.file_entry.file_index,
        name: verified.file_entry.name.clone(),
        size_bytes: verified.file_entry.expected_size,
        relative_path: verified.file_entry.relative_path.clone(),
    };
    let total_bytes: u64 = match verified
        .record
        .files
        .iter()
        .try_fold(0u64, |acc, f| acc.checked_add(f.expected_size))
    {
        Some(total) => total,
        None => {
            let err = FerrashError::new(
                ErrorCode::ResumeManifestMismatch,
                "Resumed transfer total size overflow.",
            );
            send_v2_error(stream, stream_id, alloc_id(), &err).await;
            return;
        }
    };
    let total_files = verified.record.files.len();
    let summary_name = verified.file_entry.name.clone();
    let mut tracker = SpeedTracker::start();
    let mut overall_received = verified.resume_offset;

    let outcome = receive_single_v2_file(
        stream,
        stream_id,
        &req.transfer_id,
        &peer_hello.device_name,
        &summary_name,
        total_bytes,
        total_files,
        &entry_v2,
        &verified.record.save_dir,
        verified.record.conflict_policy.into(),
        &verified.file_entry.temp_part_path,
        verified.resume_offset,
        verified.prefix_hasher,
        negotiated_chunk,
        chunk_buf,
        &mut cancel_rx,
        &mut tracker,
        &mut overall_received,
        next_msg_id,
        last_peer_msg_id,
        &ctx.transfer_event_tx,
        &ctx.repaint_ctx,
    )
    .await;

    ctx.cancel_registry.remove(&key);

    match outcome {
        FileReceiveOutcome::Committed { saved_path, sha256 } => {
            if let Ok(Some(updated)) = ctx.resume_store.mark_file_completed(
                &key,
                req.file_index,
                saved_path.clone(),
                sha256,
            ) {
                let all_done = updated.files.iter().all(|f| f.completed);
                let completed_hashes: Vec<(u32, String)> = updated
                    .files
                    .iter()
                    .filter_map(|f| f.file_sha256.clone().map(|h| (f.file_index, h)))
                    .collect();
                let transfer_sha = compute_transfer_sha256(&completed_hashes);
                let complete = ResumeCompleteV2 {
                    transfer_id: req.transfer_id.clone(),
                    verified_files: completed_hashes.len() as u32,
                    transfer_sha256: transfer_sha,
                    ok: true,
                };
                let _ = write_v2_json(
                    stream,
                    MsgType::ResumeComplete,
                    if all_done { FLAG_END_STREAM } else { 0 },
                    stream_id,
                    alloc_msg_id(next_msg_id),
                    &complete,
                )
                .await;

                if all_done {
                    let saved_paths: Vec<PathBuf> = updated
                        .files
                        .iter()
                        .filter_map(|f| f.saved_path.clone())
                        .collect();
                    ctx.resume_store.discard_session(&key, false);
                    let _ = ctx.transfer_event_tx.send(TransferEvent::Completed {
                        transfer_id: req.transfer_id,
                        direction: TransferDirection::Received,
                        peer_name: peer_hello.device_name.clone(),
                        summary_name,
                        total_bytes,
                        saved_paths,
                    });
                    if let Some(c) = &ctx.repaint_ctx {
                        c.request_repaint();
                    }
                }
            }
        }
        FileReceiveOutcome::Cancelled {
            reason,
            keep_partial,
        } => {
            if !keep_partial {
                ctx.resume_store.discard_session(&key, true);
            }
            emit_v2_cancelled(
                &ctx.transfer_event_tx,
                &ctx.repaint_ctx,
                TransferDirection::Received,
                &req.transfer_id,
                &peer_hello.device_name,
                &summary_name,
                total_bytes,
                reason,
            );
        }
        FileReceiveOutcome::Interrupted { error } => {
            emit_v2_failed(
                &ctx.transfer_event_tx,
                &ctx.repaint_ctx,
                TransferDirection::Received,
                &req.transfer_id,
                &peer_hello.device_name,
                &summary_name,
                total_bytes,
                error.to_string(),
            );
        }
        FileReceiveOutcome::FatalFailed { error } => {
            ctx.resume_store.discard_session(&key, true);
            emit_v2_failed(
                &ctx.transfer_event_tx,
                &ctx.repaint_ctx,
                TransferDirection::Received,
                &req.transfer_id,
                &peer_hello.device_name,
                &summary_name,
                total_bytes,
                error.to_string(),
            );
        }
    }
}

enum FileReceiveOutcome {
    Committed { saved_path: PathBuf, sha256: String },
    Cancelled { reason: String, keep_partial: bool },
    Interrupted { error: FerrashError },
    FatalFailed { error: FerrashError },
}

/// Receives one file (fresh `start_offset == 0` OR resumed `start_offset > 0`), writes buffered
/// bytes to `part_path`, enforces `WINDOW_UPDATE` credit replenishment, verifies full SHA-256,
/// syncs disk, and performs safe atomic commit BEFORE replying `FILE_VERIFIED(ok=true)`.
#[allow(clippy::too_many_arguments)]
async fn receive_single_v2_file<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    stream_id: u32,
    transfer_id: &str,
    peer_name: &str,
    _summary_name: &str,
    total_bytes: u64,
    total_files: usize,
    entry: &FileEntryV2,
    save_dir: &Path,
    conflict_resolution: ConflictResolution,
    part_path: &Path,
    expected_start_offset: u64,
    mut hasher: Sha256,
    negotiated_chunk: usize,
    chunk_buf: &mut [u8],
    cancel_rx: &mut watch::Receiver<bool>,
    tracker: &mut SpeedTracker,
    overall_received: &mut u64,
    next_msg_id: &mut u32,
    last_peer_msg_id: &mut u32,
    event_tx: &mpsc::UnboundedSender<TransferEvent>,
    repaint_ctx: &Option<egui::Context>,
) -> FileReceiveOutcome {
    let mut alloc_id = || {
        let id = *next_msg_id;
        *next_msg_id = next_msg_id.wrapping_add(1).max(1);
        id
    };

    // 1. Expect FILE_START
    let start_frame = match wait_v2_frame(stream, chunk_buf, negotiated_chunk, cancel_rx).await {
        WaitOutcome::Frame(f) => f,
        WaitOutcome::Cancelled => {
            send_v2_cancel(stream, stream_id, alloc_id(), transfer_id, false, "Cancelled by receiver.").await;
            return FileReceiveOutcome::Cancelled {
                reason: "Transfer cancelled by receiver.".to_string(),
                keep_partial: false,
            };
        }
        WaitOutcome::Error(err) => return FileReceiveOutcome::Interrupted { error: err },
    };

    if let Err(err) = check_monotonic_peer_msg_id(last_peer_msg_id, start_frame.header.msg_id) {
        send_v2_error(stream, stream_id, alloc_id(), &err).await;
        return FileReceiveOutcome::FatalFailed { error: err };
    }

    match start_frame.body {
        V2FrameBody::FileStart(fs) => {
            if fs.transfer_id != transfer_id
                || fs.file_index != entry.index
                || fs.size_bytes != entry.size_bytes
                || fs.start_offset != expected_start_offset
            {
                let err = FerrashError::new(
                    ErrorCode::UnexpectedMessage,
                    "FILE_START metadata does not match approved manifest or resume offset.",
                );
                send_v2_error(stream, stream_id, alloc_id(), &err).await;
                return FileReceiveOutcome::FatalFailed { error: err };
            }
        }
        V2FrameBody::TransferCancel(c) => {
            return FileReceiveOutcome::Cancelled {
                reason: c.reason,
                keep_partial: c.keep_partial_for_resume,
            };
        }
        _ => {
            let err = FerrashError::new(
                ErrorCode::UnexpectedMessage,
                "Expected FILE_START frame.",
            );
            send_v2_error(stream, stream_id, alloc_id(), &err).await;
            return FileReceiveOutcome::FatalFailed { error: err };
        }
    }

    // 2. Resolve destination safely (including symlink/junction check on subdirectories)
    let (target_dir, target_file_name) = match entry.relative_path.as_deref() {
        Some(rel) => match resolve_safe_subdirectory(save_dir, rel) {
            Ok(pair) => pair,
            Err(err) => {
                let ferr = FerrashError::new(ErrorCode::InvalidPathOrFilename, err.to_string());
                send_v2_error(stream, stream_id, alloc_id(), &ferr).await;
                return FileReceiveOutcome::FatalFailed { error: ferr };
            }
        },
        None => match ensure_receive_dir(save_dir) {
            Ok(dir) => (dir, entry.name.clone()),
            Err(err) => {
                let ferr = FerrashError::new(ErrorCode::StorageIoError, err.to_string());
                send_v2_error(stream, stream_id, alloc_id(), &ferr).await;
                return FileReceiveOutcome::FatalFailed { error: ferr };
            }
        },
    };

    let destination =
        match resolve_safe_destination(&target_dir, &target_file_name, conflict_resolution) {
            Ok(p) => p,
            Err(err) => {
                let reason = err.to_string();
                send_v2_cancel(stream, stream_id, alloc_id(), transfer_id, false, &reason).await;
                return FileReceiveOutcome::Cancelled {
                    reason,
                    keep_partial: false,
                };
            }
        };

    // 3. Open partial file safely: create_new(O_EXCL) on fresh start, no symlink/reparse follow on fresh or resume (F3).
    let std_file = if expected_start_offset == 0 {
        open_fresh_part_file(save_dir, part_path)
    } else {
        open_resume_part_file(save_dir, part_path, expected_start_offset)
    };

    let mut file_writer = match std_file {
        Ok(f) => std::io::BufWriter::with_capacity(256 * 1024, f),
        Err(err) => {
            let ferr = FerrashError::new(
                ErrorCode::StorageIoError,
                format!("Cannot open partial file: {err}"),
            );
            send_v2_error(stream, stream_id, alloc_id(), &ferr).await;
            return FileReceiveOutcome::FatalFailed { error: ferr };
        }
    };

    let mut file_offset: u64 = expected_start_offset;
    let mut uncredited_bytes: u32 = 0;
    let replenish_threshold: u32 = INITIAL_CREDIT_WINDOW / 2;
    // Progress-based watchdog preventing slow-drip pinning and infinite Ping loops (F9).
    let mut progress_window_start = tokio::time::Instant::now();
    let mut bytes_in_window: u64 = 0;
    let mut consecutive_non_data: usize = 0;

    let expected_sha256: String;
    loop {
        let now = tokio::time::Instant::now();
        let frame_deadline = if file_offset < entry.size_bytes {
            (progress_window_start + TRANSFER_PROGRESS_WINDOW).min(now + STREAM_IO_TIMEOUT)
        } else {
            now + STREAM_IO_TIMEOUT
        };
        match wait_v2_frame_until(stream, chunk_buf, negotiated_chunk, cancel_rx, frame_deadline).await {
            WaitOutcome::Frame(frame) => {
                if let Err(err) = check_monotonic_peer_msg_id(last_peer_msg_id, frame.header.msg_id) {
                    let _ = file_writer.flush();
                    send_v2_error(stream, stream_id, alloc_id(), &err).await;
                    return FileReceiveOutcome::FatalFailed { error: err };
                }
                match frame.body {
                V2FrameBody::FileChunk {
                    file_index,
                    byte_offset,
                    data_len,
                } => {
                    consecutive_non_data = 0;
                    if file_index != entry.index || byte_offset != file_offset {
                        let err = FerrashError::new(
                            ErrorCode::MalformedFrame,
                            format!(
                                "Out-of-order chunk: expected idx={} off={}, got idx={} off={}",
                                entry.index, file_offset, file_index, byte_offset
                            ),
                        );
                        send_v2_error(stream, stream_id, alloc_id(), &err).await;
                        return FileReceiveOutcome::FatalFailed { error: err };
                    }
                    let next_offset = file_offset.saturating_add(data_len as u64);
                    if next_offset > entry.size_bytes {
                        let err = FerrashError::new(
                            ErrorCode::MalformedFrame,
                            format!("Received bytes exceed declared size for '{}'.", entry.name),
                        );
                        send_v2_error(stream, stream_id, alloc_id(), &err).await;
                        return FileReceiveOutcome::FatalFailed { error: err };
                    }

                    let slice = &chunk_buf[..data_len];
                    hasher.update(slice);
                    if let Err(err) = file_writer.write_all(slice) {
                        let ferr = FerrashError::new(
                            ErrorCode::StorageIoError,
                            format!("Disk write error: {err}"),
                        );
                        send_v2_error(stream, stream_id, alloc_id(), &ferr).await;
                        return FileReceiveOutcome::FatalFailed { error: ferr };
                    }

                    file_offset = next_offset;
                    *overall_received = overall_received.saturating_add(data_len as u64);
                    uncredited_bytes = uncredited_bytes.saturating_add(data_len as u32);
                    bytes_in_window = bytes_in_window.saturating_add(data_len as u64);
                    if bytes_in_window >= MIN_PROGRESS_BYTES_PER_WINDOW {
                        progress_window_start = tokio::time::Instant::now();
                        bytes_in_window = 0;
                    } else if progress_window_start.elapsed() >= TRANSFER_PROGRESS_WINDOW
                        && file_offset < entry.size_bytes
                    {
                        let _ = file_writer.flush();
                        let ferr = FerrashError::new(
                            ErrorCode::TransferInterrupted,
                            "Transfer stalled below minimum progress rate.",
                        );
                        send_v2_error(stream, stream_id, alloc_id(), &ferr).await;
                        return FileReceiveOutcome::Interrupted { error: ferr };
                    }

                    if uncredited_bytes >= replenish_threshold {
                        if let Err(err) = file_writer.flush() {
                            let ferr = FerrashError::new(ErrorCode::StorageIoError, err.to_string());
                            return FileReceiveOutcome::FatalFailed { error: ferr };
                        }
                        let grant = uncredited_bytes.min(MAX_CREDIT_WINDOW);
                        uncredited_bytes = 0;
                        let _ = timeout(
                            STREAM_IO_TIMEOUT,
                            write_v2_window_update(stream, stream_id, alloc_id(), grant),
                        )
                        .await;
                    }

                    if tracker.should_emit() {
                        let (speed, eta) = tracker.metrics(*overall_received, total_bytes);
                        emit_v2_progress(
                            event_tx,
                            repaint_ctx,
                            TransferProgressUpdate {
                                transfer_id: transfer_id.to_string(),
                                direction: TransferDirection::Received,
                                peer_name: peer_name.to_string(),
                                current_file_name: entry.name.clone(),
                                current_file_index: entry.index as usize + 1,
                                total_files,
                                transferred_bytes: *overall_received,
                                total_bytes,
                                speed_mb_s: speed,
                                eta_seconds: eta,
                                status: TransferStatus::Transferring,
                                detail_message: Some(format!(
                                    "Receiving file {} of {}...",
                                    entry.index + 1,
                                    total_files
                                )),
                            },
                        );
                    }
                }
                V2FrameBody::FileDone(fd) => {
                    if fd.transfer_id != transfer_id || fd.file_index != entry.index {
                        let err = FerrashError::new(
                            ErrorCode::UnexpectedMessage,
                            "FILE_DONE file_index/transfer_id mismatch.",
                        );
                        send_v2_error(stream, stream_id, alloc_id(), &err).await;
                        return FileReceiveOutcome::FatalFailed { error: err };
                    }
                    expected_sha256 = fd.sha256;
                    break;
                }
                V2FrameBody::TransferCancel(c) => {
                    let _ = file_writer.flush();
                    return FileReceiveOutcome::Cancelled {
                        reason: c.reason,
                        keep_partial: c.keep_partial_for_resume,
                    };
                }
                V2FrameBody::Ping(data) => {
                    consecutive_non_data += 1;
                    if consecutive_non_data > MAX_CONSECUTIVE_NON_DATA_FRAMES
                        || (progress_window_start.elapsed() >= TRANSFER_PROGRESS_WINDOW
                            && bytes_in_window < MIN_PROGRESS_BYTES_PER_WINDOW
                            && file_offset < entry.size_bytes)
                    {
                        let _ = file_writer.flush();
                        let err = FerrashError::new(
                            ErrorCode::TransferInterrupted,
                            "Too many non-data frames without transfer progress.",
                        );
                        send_v2_error(stream, stream_id, alloc_id(), &err).await;
                        return FileReceiveOutcome::Interrupted { error: err };
                    }
                    let _ = write_v2_ping_pong(stream, true, alloc_id(), &data).await;
                }
                _ => {
                    let err = FerrashError::new(
                        ErrorCode::UnexpectedMessage,
                        "Unexpected message during FILE_CHUNK streaming.",
                    );
                    send_v2_error(stream, stream_id, alloc_id(), &err).await;
                    return FileReceiveOutcome::FatalFailed { error: err };
                }
                }
            }
            WaitOutcome::Cancelled => {
                let _ = file_writer.flush();
                send_v2_cancel(
                    stream,
                    stream_id,
                    alloc_id(),
                    transfer_id,
                    false,
                    "Transfer cancelled by receiver.",
                )
                .await;
                return FileReceiveOutcome::Cancelled {
                    reason: "Transfer cancelled by receiver.".to_string(),
                    keep_partial: false,
                };
            }
            WaitOutcome::Error(err) => {
                // Flush partial data to disk so resume can recover cleanly!
                let _ = file_writer.flush();
                return FileReceiveOutcome::Interrupted { error: err };
            }
        }
    }

    // 4. Flush, sync_data, close file handle before SHA-256 verification and atomic commit.
    if let Err(err) = file_writer.flush() {
        return FileReceiveOutcome::FatalFailed {
            error: FerrashError::new(ErrorCode::StorageIoError, format!("Flush failed: {err}")),
        };
    }
    if let Ok(inner_file) = file_writer.into_inner() {
        let _ = inner_file.sync_data();
        drop(inner_file);
    }

    // Refund any remaining uncredited bytes (< replenish_threshold) so multi-file batches of
    // small files never leak window credit across files!
    if uncredited_bytes > 0 {
        let grant = uncredited_bytes.min(MAX_CREDIT_WINDOW);
        let _ = timeout(
            STREAM_IO_TIMEOUT,
            write_v2_window_update(stream, stream_id, alloc_id(), grant),
        )
        .await;
    }

    let actual_sha256 = digest_to_hex(&hasher.finalize());
    if file_offset != entry.size_bytes || !actual_sha256.eq_ignore_ascii_case(&expected_sha256) {
        let _ = std::fs::remove_file(part_path);
        let reason = if file_offset != entry.size_bytes {
            format!(
                "Incomplete file '{}': expected {} bytes, got {}.",
                entry.name, entry.size_bytes, file_offset
            )
        } else {
            format!("SHA-256 integrity mismatch for '{}'.", entry.name)
        };
        let fail_ack = FileVerifiedV2 {
            transfer_id: transfer_id.to_string(),
            file_index: entry.index,
            ok: false,
            error_code: Some(ErrorCode::IntegrityMismatch.as_u16()),
            message: Some(reason.clone()),
        };
        let _ = timeout(
            Duration::from_secs(2),
            write_v2_json(stream, MsgType::FileVerified, 0, stream_id, alloc_id(), &fail_ack),
        )
        .await;
        return FileReceiveOutcome::FatalFailed {
            error: FerrashError::new(ErrorCode::IntegrityMismatch, reason),
        };
    }

    // 5. Re-validate containment, symlinks/junctions, and conflict policy right before atomic commit (F3).
    let allow_replace = conflict_resolution == ConflictResolution::Replace;
    if let Err(err) = safe_commit_part_file(save_dir, part_path, &destination, allow_replace) {
        let _ = std::fs::remove_file(part_path);
        let fail_ack = FileVerifiedV2 {
            transfer_id: transfer_id.to_string(),
            file_index: entry.index,
            ok: false,
            error_code: Some(ErrorCode::StorageIoError.as_u16()),
            message: Some(err.to_string()),
        };
        let _ = timeout(
            Duration::from_secs(2),
            write_v2_json(stream, MsgType::FileVerified, 0, stream_id, alloc_id(), &fail_ack),
        )
        .await;
        return FileReceiveOutcome::FatalFailed {
            error: FerrashError::new(ErrorCode::StorageIoError, err.to_string()),
        };
    }

    // 6. Report FILE_VERIFIED(ok=true) ONLY AFTER integrity verification AND atomic commit succeeded!
    let ok_ack = FileVerifiedV2 {
        transfer_id: transfer_id.to_string(),
        file_index: entry.index,
        ok: true,
        error_code: None,
        message: None,
    };
    if let Err(err) = timeout(
        STREAM_IO_TIMEOUT,
        write_v2_json(stream, MsgType::FileVerified, 0, stream_id, alloc_id(), &ok_ack),
    )
    .await
    .map_err(|_| FerrashError::new(ErrorCode::TransferInterrupted, "Timeout sending FILE_VERIFIED"))
    .and_then(|r| r)
    {
        return FileReceiveOutcome::Interrupted { error: err };
    }

    // Keep unused import TempFileGuard clean if referenced elsewhere
    let _ = std::mem::size_of::<TempFileGuard>();

    FileReceiveOutcome::Committed {
        saved_path: destination,
        sha256: actual_sha256,
    }
}

/// Runs a complete outgoing Protocol v2 transfer (with ALPN `"ferrash/2"`), paginated manifest,
/// credit-based flow control, reusable coalesced chunk buffer, and graceful TLS shutdown.
#[allow(clippy::too_many_arguments)]
pub async fn run_v2_send_transfer(
    transfer_id: String,
    target_ip: IpAddr,
    target_port: u16,
    target_name: String,
    expected_fingerprint: Option<String>,
    files: Vec<SelectedFile>,
    local: LocalIdentity,
    client_identity: Option<TlsIdentity>,
    preferred_chunk_bytes: u32,
    cancel_rx: watch::Receiver<bool>,
    event_tx: mpsc::UnboundedSender<TransferEvent>,
    repaint_ctx: Option<egui::Context>,
) -> V2SendOutcome {
    run_v2_send_transfer_with_store(
        transfer_id,
        target_ip,
        target_port,
        target_name,
        expected_fingerprint,
        files,
        local,
        client_identity,
        preferred_chunk_bytes,
        cancel_rx,
        event_tx,
        repaint_ctx,
        None,
        None,
        vec![target_ip.to_string()],
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_v2_send_transfer_with_store(
    transfer_id: String,
    target_ip: IpAddr,
    target_port: u16,
    target_name: String,
    expected_fingerprint: Option<String>,
    files: Vec<SelectedFile>,
    local: LocalIdentity,
    client_identity: Option<TlsIdentity>,
    preferred_chunk_bytes: u32,
    mut cancel_rx: watch::Receiver<bool>,
    event_tx: mpsc::UnboundedSender<TransferEvent>,
    repaint_ctx: Option<egui::Context>,
    outbound_store: Option<OutboundResumeStore>,
    target_device_id: Option<String>,
    candidate_ips: Vec<String>,
) -> V2SendOutcome {
    let mut sm = TransferStateMachine::new(V2TransferState::Connecting);
    let file_names: Vec<String> = files.iter().map(|f| f.name.clone()).collect();
    let summary_name = summarize_file_names(&file_names);

    // 1. Validate source files & build v2 manifest
    let mut validated: Vec<(SelectedFile, FileEntryV2)> = Vec::with_capacity(files.len());
    let mut total_bytes: u64 = 0;
    for (idx, file) in files.iter().enumerate() {
        let safe_name = match validate_file_name(&file.name) {
            Ok(n) => n,
            Err(err) => {
                let ferr = FerrashError::new(ErrorCode::InvalidPathOrFilename, err.to_string());
                emit_v2_failed(&event_tx, &repaint_ctx, TransferDirection::Sent, &transfer_id, &target_name, &summary_name, total_bytes, ferr.to_string());
                let _ = sm.transition(V2TransferState::Failed);
                return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: None, error: Some(ferr) };
            }
        };
        let meta = match tokio::fs::metadata(&file.path).await {
            Ok(m) if m.is_file() => m,
            _ => {
                let ferr = FerrashError::new(ErrorCode::StorageIoError, format!("Cannot read file '{}'.", file.name));
                emit_v2_failed(&event_tx, &repaint_ctx, TransferDirection::Sent, &transfer_id, &target_name, &summary_name, total_bytes, ferr.to_string());
                let _ = sm.transition(V2TransferState::Failed);
                return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: None, error: Some(ferr) };
            }
        };
        let sz = meta.len();
        total_bytes = total_bytes.saturating_add(sz);
        validated.push((
            file.clone(),
            FileEntryV2 {
                index: idx as u32,
                name: safe_name,
                size_bytes: sz,
                relative_path: file.relative_path.clone(),
            },
        ));
    }

    let entries: Vec<FileEntryV2> = validated.iter().map(|(_, e)| e.clone()).collect();
    let (inline_files, pages) = match paginate_manifest(&transfer_id, &entries) {
        Ok(p) => p,
        Err(ferr) => {
            emit_v2_failed(&event_tx, &repaint_ctx, TransferDirection::Sent, &transfer_id, &target_name, &summary_name, total_bytes, ferr.to_string());
            let _ = sm.transition(V2TransferState::Failed);
            return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: None, error: Some(ferr) };
        }
    };
    let manifest_sha256 = compute_manifest_sha256(&entries);

    // 2. TCP connect (with TCP_NODELAY) + full TLS 1.3 mTLS handshake offering ALPN ["ferrash/2"]
    let target_addr = SocketAddr::new(target_ip, target_port);
    let addr_family = if target_ip.is_ipv4() { "IPv4" } else { "IPv6" };
    log_security_or_net(
        "V2Sender",
        "tcp_connect_started",
        &[
            ("transfer_id", &transfer_id),
            ("target", &target_addr.to_string()),
            ("family", addr_family),
        ],
    );
    let tcp = match timeout(CONNECT_TIMEOUT, TcpStream::connect(target_addr)).await {
        Ok(Ok(s)) => {
            let _ = s.set_nodelay(true);
            log_security_or_net(
                "V2Sender",
                "tcp_connect_ok",
                &[("transfer_id", &transfer_id), ("target", &target_addr.to_string())],
            );
            s
        }
        Ok(Err(e)) => {
            let code = match e.kind() {
                std::io::ErrorKind::ConnectionRefused => ErrorCode::ConnRefused,
                std::io::ErrorKind::TimedOut => ErrorCode::ConnTimeout,
                std::io::ErrorKind::HostUnreachable
                | std::io::ErrorKind::NetworkUnreachable
                | std::io::ErrorKind::AddrNotAvailable => ErrorCode::HostUnreachable,
                _ => ErrorCode::TransferInterrupted,
            };
            log_security_or_net(
                "V2Sender",
                "TCP_CONNECT_FAILURE",
                &[
                    ("transfer_id", &transfer_id),
                    ("target", &target_addr.to_string()),
                    ("kind", &format!("{:?}", e.kind())),
                    ("err", &e.to_string()),
                ],
            );
            let ferr = FerrashError::new(code, format!("Connect failed: {e}"));
            emit_v2_failed(&event_tx, &repaint_ctx, TransferDirection::Sent, &transfer_id, &target_name, &summary_name, total_bytes, ferr.to_string());
            let _ = sm.transition(V2TransferState::Failed);
            return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: None, error: Some(ferr) };
        }
        Err(_) => {
            log_security_or_net(
                "V2Sender",
                "TCP_TIMEOUT",
                &[("transfer_id", &transfer_id), ("target", &target_addr.to_string())],
            );
            let ferr = FerrashError::new(ErrorCode::ConnTimeout, "TCP connect timed out.");
            emit_v2_failed(&event_tx, &repaint_ctx, TransferDirection::Sent, &transfer_id, &target_name, &summary_name, total_bytes, ferr.to_string());
            let _ = sm.transition(V2TransferState::Failed);
            return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: None, error: Some(ferr) };
        }
    };

    let _ = sm.transition(V2TransferState::Authenticating);
    let (connector, _cap) = match build_tls_connector_with_alpn(
        expected_fingerprint.clone(),
        client_identity.as_ref(),
        &[ALPN_V2],
    ) {
        Ok(c) => c,
        Err(e) => {
            let ferr = FerrashError::new(ErrorCode::TlsHandshakeFailed, e);
            emit_v2_failed(&event_tx, &repaint_ctx, TransferDirection::Sent, &transfer_id, &target_name, &summary_name, total_bytes, ferr.to_string());
            let _ = sm.transition(V2TransferState::Failed);
            return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: None, error: Some(ferr) };
        }
    };
    let server_name = ferrash_server_name().unwrap();
    let mut tls = match timeout(HANDSHAKE_TIMEOUT, connector.connect(server_name, tcp)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            let msg = e.to_string();
            let code = if msg.contains("fingerprint mismatch") {
                ErrorCode::FingerprintMismatch
            } else if msg.contains("CERT_EXPIRED_OR_NOT_YET_VALID") {
                ErrorCode::CertExpiredOrNotYetValid
            } else {
                ErrorCode::TlsHandshakeFailed
            };
            let ferr = FerrashError::new(code, msg);
            emit_v2_failed(&event_tx, &repaint_ctx, TransferDirection::Sent, &transfer_id, &target_name, &summary_name, total_bytes, ferr.to_string());
            let _ = sm.transition(V2TransferState::Failed);
            return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: None, error: Some(ferr) };
        }
        Err(_) => {
            let ferr = FerrashError::new(ErrorCode::TlsHandshakeFailed, "TLS handshake timed out.");
            emit_v2_failed(&event_tx, &repaint_ctx, TransferDirection::Sent, &transfer_id, &target_name, &summary_name, total_bytes, ferr.to_string());
            let _ = sm.transition(V2TransferState::Failed);
            return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: None, error: Some(ferr) };
        }
    };

    if tls.get_ref().1.alpn_protocol() != Some(ALPN_V2) {
        graceful_tls_shutdown(&mut tls).await;
        let ferr = FerrashError::new(
            ErrorCode::UnsupportedVersion,
            "Remote peer did not negotiate ALPN ferrash/2.",
        );
        let _ = sm.transition(V2TransferState::Failed);
        return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: None, error: Some(ferr) };
    }

    let mut next_msg_id: u32 = 1;
    let mut alloc_id = || {
        let id = next_msg_id;
        next_msg_id = next_msg_id.wrapping_add(1).max(1);
        id
    };
    let mut read_buf = vec![0u8; MAX_CHUNK_BYTES];

    // 3. SESSION_HELLO -> SESSION_ACK
    let hello = SessionHello {
        protocol_minor: PROTOCOL_V2_MINOR,
        device_id: local.device_id.clone(),
        device_name: local.device_name.clone(),
        device_type: local.device_type,
        listen_port: local.listen_port,
        client_nonce: generate_csprng_hex_256(),
        min_chunk_bytes: MIN_CHUNK_BYTES as u32,
        preferred_chunk_bytes: preferred_chunk_bytes.clamp(MIN_CHUNK_BYTES as u32, MAX_CHUNK_BYTES as u32),
        max_chunk_bytes: MAX_CHUNK_BYTES as u32,
        capabilities: V2_CAPABILITIES.iter().map(|s| (*s).to_string()).collect(),
    };
    let hello_msg_id = alloc_id();
    if let Err(ferr) = timeout(
        HANDSHAKE_TIMEOUT,
        write_v2_json(&mut tls, MsgType::SessionHello, 0, 0, hello_msg_id, &hello),
    )
    .await
    .map_err(|_| FerrashError::new(ErrorCode::TransferInterrupted, "SESSION_HELLO timeout"))
    .and_then(|r| r)
    {
        graceful_tls_shutdown(&mut tls).await;
        let _ = sm.transition(V2TransferState::Failed);
        return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: None, error: Some(ferr) };
    }

    let ack_frame = match timeout(
        HANDSHAKE_TIMEOUT,
        read_v2_frame_into(&mut tls, &mut read_buf, DEFAULT_CHUNK_BYTES),
    )
    .await
    {
        Ok(Ok(f)) => f,
        Ok(Err(ferr)) => {
            graceful_tls_shutdown(&mut tls).await;
            let _ = sm.transition(V2TransferState::Failed);
            return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: None, error: Some(ferr) };
        }
        Err(_) => {
            graceful_tls_shutdown(&mut tls).await;
            let ferr = FerrashError::new(ErrorCode::TransferInterrupted, "SESSION_ACK timeout");
            let _ = sm.transition(V2TransferState::Failed);
            return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: None, error: Some(ferr) };
        }
    };

    let mut last_server_msg_id: u32 = 0;
    if let Err(ferr) = check_monotonic_peer_msg_id(&mut last_server_msg_id, ack_frame.header.msg_id) {
        graceful_tls_shutdown(&mut tls).await;
        let _ = sm.transition(V2TransferState::Failed);
        return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: None, error: Some(ferr) };
    }

    let negotiated_chunk = match ack_frame.body {
        V2FrameBody::SessionAck(ack) => {
            if ack.in_reply_to != hello_msg_id {
                let ferr = FerrashError::new(
                    ErrorCode::UnexpectedMessage,
                    "SESSION_ACK in_reply_to does not match SESSION_HELLO msg_id.",
                );
                graceful_tls_shutdown(&mut tls).await;
                let _ = sm.transition(V2TransferState::Failed);
                return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: None, error: Some(ferr) };
            }
            if !ack.accepted {
                let code = ack
                    .error_code
                    .and_then(ErrorCode::from_u16)
                    .unwrap_or(ErrorCode::AuthFailed);
                let ferr = FerrashError::new(
                    code,
                    ack.reason.unwrap_or_else(|| "Session rejected.".to_string()),
                );
                graceful_tls_shutdown(&mut tls).await;
                let _ = sm.transition(V2TransferState::Rejected);
                return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: None, error: Some(ferr) };
            }
            ack.negotiated_chunk_bytes as usize
        }
        V2FrameBody::Error(e) => {
            let code = ErrorCode::from_u16(e.error_code).unwrap_or(ErrorCode::UnexpectedMessage);
            let ferr = FerrashError::new(code, e.message);
            graceful_tls_shutdown(&mut tls).await;
            let _ = sm.transition(V2TransferState::Failed);
            return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: None, error: Some(ferr) };
        }
        _ => {
            let ferr = FerrashError::new(ErrorCode::UnexpectedMessage, "Expected SESSION_ACK");
            graceful_tls_shutdown(&mut tls).await;
            let _ = sm.transition(V2TransferState::Failed);
            return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: None, error: Some(ferr) };
        }
    };

    // 4. Send TRANSFER_OFFER + paginated MANIFEST_PAGEs
    let stream_id = 1u32;
    let _ = sm.transition(V2TransferState::OfferSent);
    let offer = TransferOfferV2 {
        transfer_id: transfer_id.clone(),
        total_files: entries.len() as u32,
        total_bytes,
        hash_alg: "sha256".to_string(),
        manifest_sha256: manifest_sha256.clone(),
        manifest_pages: pages.len() as u32,
        files: inline_files,
    };
    if let Err(ferr) = timeout(
        STREAM_IO_TIMEOUT,
        write_v2_json(&mut tls, MsgType::TransferOffer, 0, stream_id, alloc_id(), &offer),
    )
    .await
    .map_err(|_| FerrashError::new(ErrorCode::TransferInterrupted, "TRANSFER_OFFER timeout"))
    .and_then(|r| r)
    {
        graceful_tls_shutdown(&mut tls).await;
        let _ = sm.transition(V2TransferState::Failed);
        return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: negotiated_chunk, resume_handle: None, error: Some(ferr) };
    }

    for page in &pages {
        if let Err(ferr) = timeout(
            STREAM_IO_TIMEOUT,
            write_v2_json(&mut tls, MsgType::ManifestPage, 0, stream_id, alloc_id(), page),
        )
        .await
        .map_err(|_| FerrashError::new(ErrorCode::TransferInterrupted, "MANIFEST_PAGE timeout"))
        .and_then(|r| r)
        {
            graceful_tls_shutdown(&mut tls).await;
            let _ = sm.transition(V2TransferState::Failed);
            return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: negotiated_chunk, resume_handle: None, error: Some(ferr) };
        }
    }

    let _ = sm.transition(V2TransferState::WaitingForApproval);
    emit_v2_progress(
        &event_tx,
        &repaint_ctx,
        TransferProgressUpdate {
            transfer_id: transfer_id.clone(),
            direction: TransferDirection::Sent,
            peer_name: target_name.clone(),
            current_file_name: summary_name.clone(),
            current_file_index: 0,
            total_files: validated.len(),
            transferred_bytes: 0,
            total_bytes,
            speed_mb_s: 0.0,
            eta_seconds: None,
            status: TransferStatus::Waiting,
            detail_message: Some(format!("Waiting for {target_name}...")),
        },
    );

    // 5. Wait for TRANSFER_DECISION or local cancel
    let decision = tokio::select! {
        changed = cancel_rx.changed() => {
            if changed.is_ok() && *cancel_rx.borrow() {
                send_v2_cancel(&mut tls, stream_id, alloc_id(), &transfer_id, false, "Cancelled by sender.").await;
                graceful_tls_shutdown(&mut tls).await;
                let _ = sm.cancel();
                emit_v2_cancelled(&event_tx, &repaint_ctx, TransferDirection::Sent, &transfer_id, &target_name, &summary_name, total_bytes, "Cancelled by sender.".to_string());
                return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: negotiated_chunk, resume_handle: None, error: None };
            }
            graceful_tls_shutdown(&mut tls).await;
            let _ = sm.transition(V2TransferState::Failed);
            return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: negotiated_chunk, resume_handle: None, error: Some(FerrashError::new(ErrorCode::TransferInterrupted, "Cancel channel closed")) };
        }
        res = timeout(APPROVAL_WAIT_TIMEOUT, read_v2_frame_into(&mut tls, &mut read_buf, negotiated_chunk)) => {
            match res {
                Ok(Ok(frame)) => {
                    if let Err(ferr) = check_monotonic_peer_msg_id(&mut last_server_msg_id, frame.header.msg_id) {
                        graceful_tls_shutdown(&mut tls).await;
                        let _ = sm.transition(V2TransferState::Failed);
                        emit_v2_failed(&event_tx, &repaint_ctx, TransferDirection::Sent, &transfer_id, &target_name, &summary_name, total_bytes, ferr.to_string());
                        return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: negotiated_chunk, resume_handle: None, error: Some(ferr) };
                    }
                    match frame.body {
                        V2FrameBody::TransferDecision(d) => d,
                        V2FrameBody::Error(e) => {
                            let code = ErrorCode::from_u16(e.error_code).unwrap_or(ErrorCode::MalformedFrame);
                            let ferr = FerrashError::new(code, e.message);
                            graceful_tls_shutdown(&mut tls).await;
                            let _ = sm.transition(V2TransferState::Failed);
                            emit_v2_failed(&event_tx, &repaint_ctx, TransferDirection::Sent, &transfer_id, &target_name, &summary_name, total_bytes, ferr.to_string());
                            return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: negotiated_chunk, resume_handle: None, error: Some(ferr) };
                        }
                        _ => {
                            let ferr = FerrashError::new(ErrorCode::UnexpectedMessage, "Expected TRANSFER_DECISION");
                            graceful_tls_shutdown(&mut tls).await;
                            let _ = sm.transition(V2TransferState::Failed);
                            return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: negotiated_chunk, resume_handle: None, error: Some(ferr) };
                        }
                    }
                }
                Ok(Err(ferr)) => {
                    graceful_tls_shutdown(&mut tls).await;
                    let _ = sm.transition(V2TransferState::Failed);
                    emit_v2_failed(&event_tx, &repaint_ctx, TransferDirection::Sent, &transfer_id, &target_name, &summary_name, total_bytes, ferr.to_string());
                    return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: negotiated_chunk, resume_handle: None, error: Some(ferr) };
                }
                Err(_) => {
                    let ferr = FerrashError::new(ErrorCode::ApprovalTimeout, "Approval timed out.");
                    graceful_tls_shutdown(&mut tls).await;
                    let _ = sm.transition(V2TransferState::Expired);
                    emit_v2_failed(&event_tx, &repaint_ctx, TransferDirection::Sent, &transfer_id, &target_name, &summary_name, total_bytes, ferr.to_string());
                    return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: negotiated_chunk, resume_handle: None, error: Some(ferr) };
                }
            }
        }
    };

    if !decision.accepted {
        let code = decision
            .error_code
            .and_then(ErrorCode::from_u16)
            .unwrap_or(ErrorCode::ReceiverRejected);
        let reason = decision
            .reason
            .unwrap_or_else(|| "Transfer rejected by receiver.".to_string());
        graceful_tls_shutdown(&mut tls).await;
        let _ = sm.transition(V2TransferState::Rejected);
        emit_v2_cancelled(
            &event_tx,
            &repaint_ctx,
            TransferDirection::Sent,
            &transfer_id,
            &target_name,
            &summary_name,
            total_bytes,
            reason.clone(),
        );
        return V2SendOutcome {
            final_state: sm.state(),
            transfer_id,
            negotiated_chunk_bytes: negotiated_chunk,
            resume_handle: None,
            error: Some(FerrashError::new(code, reason)),
        };
    }

    let resume_handle = decision.resume_token.clone().map(|tok| ClientResumeHandle {
        transfer_id: transfer_id.clone(),
        resume_token: tok,
        manifest_sha256: manifest_sha256.clone(),
        target_ip,
        target_port,
        target_name: target_name.clone(),
        expected_fingerprint: expected_fingerprint.clone(),
        files: validated.clone(),
    });

    if let (Some(store), Some(handle)) = (outbound_store.as_ref(), resume_handle.as_ref()) {
        let now = now_unix_secs();
        store.upsert(PersistedOutboundResume {
            transfer_id: handle.transfer_id.clone(),
            resume_token: handle.resume_token.clone(),
            manifest_sha256: handle.manifest_sha256.clone(),
            target_device_id: target_device_id.clone(),
            target_ip: target_ip.to_string(),
            candidate_ips: candidate_ips.clone(),
            target_port,
            target_name: target_name.clone(),
            expected_fingerprint: expected_fingerprint.clone(),
            files: handle
                .files
                .iter()
                .map(|(sel, entry)| PersistedOutboundFile {
                    file_index: entry.index,
                    path: sel.path.clone(),
                    name: entry.name.clone(),
                    relative_path: entry.relative_path.clone(),
                    expected_size: entry.size_bytes,
                    completed: false,
                })
                .collect(),
            transferred_bytes: 0,
            total_bytes,
            status: OutboundResumeStatus::Transferring,
            created_at_unix: now,
            updated_at_unix: now,
            expires_at_unix: now.saturating_add(RESUME_TTL_SECS),
            last_error: None,
        });
    }

    // 6. Stream files with credit-based flow control + single reusable coalesced buffer
    let _ = sm.transition(V2TransferState::Accepted);
    let _ = sm.transition(V2TransferState::Transferring);
    let mut credit_remaining: u32 = decision.initial_window_bytes;
    let mut coalesced_buf = vec![0u8; FRAME_HEADER_LEN + CHUNK_SUBHEADER_LEN + negotiated_chunk];
    let mut tracker = SpeedTracker::start();
    let mut overall_sent: u64 = 0;
    let mut file_hashes: Vec<(u32, String)> = Vec::with_capacity(validated.len());

    for (selected, entry) in &validated {
        match send_single_v2_file(
            &mut tls,
            stream_id,
            &transfer_id,
            &target_name,
            total_bytes,
            validated.len(),
            selected,
            entry,
            0,
            Sha256::new(),
            negotiated_chunk,
            &mut credit_remaining,
            &mut coalesced_buf,
            &mut read_buf,
            &mut cancel_rx,
            &mut tracker,
            &mut overall_sent,
            &mut next_msg_id,
            &mut last_server_msg_id,
            &event_tx,
            &repaint_ctx,
        )
        .await
        {
            Ok(sha) => {
                file_hashes.push((entry.index, sha));
                if let Some(store) = outbound_store.as_ref() {
                    store.update_state(
                        &transfer_id,
                        overall_sent,
                        Some(entry.index),
                        OutboundResumeStatus::Transferring,
                        None,
                    );
                }
            }
            Err(SendFileAbort::Cancelled(reason)) => {
                graceful_tls_shutdown(&mut tls).await;
                let _ = sm.cancel();
                if let Some(store) = outbound_store.as_ref() {
                    store.remove(&transfer_id);
                }
                emit_v2_cancelled(&event_tx, &repaint_ctx, TransferDirection::Sent, &transfer_id, &target_name, &summary_name, total_bytes, reason);
                return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: negotiated_chunk, resume_handle: None, error: None };
            }
            Err(SendFileAbort::Interrupted(ferr)) => {
                graceful_tls_shutdown(&mut tls).await;
                let _ = sm.transition(V2TransferState::Interrupted);
                if let Some(store) = outbound_store.as_ref() {
                    store.update_state(
                        &transfer_id,
                        overall_sent,
                        None,
                        OutboundResumeStatus::Interrupted,
                        Some(ferr.to_string()),
                    );
                }
                emit_v2_interrupted(
                    &event_tx,
                    &repaint_ctx,
                    TransferDirection::Sent,
                    &transfer_id,
                    &target_name,
                    &summary_name,
                    overall_sent,
                    total_bytes,
                    resume_handle.is_some(),
                    ferr.to_string(),
                );
                return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: negotiated_chunk, resume_handle, error: Some(ferr) };
            }
            Err(SendFileAbort::Failed(ferr)) => {
                graceful_tls_shutdown(&mut tls).await;
                let _ = sm.transition(V2TransferState::Failed);
                if let Some(store) = outbound_store.as_ref() {
                    store.remove(&transfer_id);
                }
                emit_v2_failed(&event_tx, &repaint_ctx, TransferDirection::Sent, &transfer_id, &target_name, &summary_name, total_bytes, ferr.to_string());
                return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: negotiated_chunk, resume_handle: None, error: Some(ferr) };
            }
        }
    }

    // 7. Send TRANSFER_COMPLETE + await TRANSFER_COMPLETE_ACK
    let complete = TransferCompleteV2 {
        transfer_id: transfer_id.clone(),
        files_sent: validated.len() as u32,
        transfer_sha256: compute_transfer_sha256(&file_hashes),
    };
    let _ = timeout(
        STREAM_IO_TIMEOUT,
        write_v2_json(&mut tls, MsgType::TransferComplete, FLAG_END_STREAM, stream_id, alloc_msg_id(&mut next_msg_id), &complete),
    )
    .await;

    let ack_ok = match timeout(
        STREAM_IO_TIMEOUT,
        read_v2_frame_into(&mut tls, &mut read_buf, negotiated_chunk),
    )
    .await
    {
        Ok(Ok(f)) => {
            check_monotonic_peer_msg_id(&mut last_server_msg_id, f.header.msg_id).is_ok()
                && matches!(f.body, V2FrameBody::TransferCompleteAck(a) if a.ok)
        }
        _ => false,
    };

    graceful_tls_shutdown(&mut tls).await;

    if !ack_ok {
        let ferr = FerrashError::new(
            ErrorCode::IntegrityMismatch,
            "Receiver did not confirm transfer completion.",
        );
        let _ = sm.transition(V2TransferState::Failed);
        emit_v2_failed(&event_tx, &repaint_ctx, TransferDirection::Sent, &transfer_id, &target_name, &summary_name, total_bytes, ferr.to_string());
        return V2SendOutcome { final_state: sm.state(), transfer_id, negotiated_chunk_bytes: negotiated_chunk, resume_handle: None, error: Some(ferr) };
    }

    let _ = sm.transition(V2TransferState::Verifying);
    let _ = sm.transition(V2TransferState::Committing);
    let _ = sm.transition(V2TransferState::Completed);

    if let Some(store) = outbound_store.as_ref() {
        store.remove(&transfer_id);
    }

    let _ = event_tx.send(TransferEvent::Completed {
        transfer_id: transfer_id.clone(),
        direction: TransferDirection::Sent,
        peer_name: target_name,
        summary_name,
        total_bytes,
        saved_paths: Vec::new(),
    });
    if let Some(c) = repaint_ctx {
        c.request_repaint();
    }

    V2SendOutcome {
        final_state: sm.state(),
        transfer_id,
        negotiated_chunk_bytes: negotiated_chunk,
        resume_handle: None,
        error: None,
    }
}

/// Resumes a single interrupted file from a previously obtained `ClientResumeHandle`
/// using the full 5-message v2 Resume protocol (`RESUME_REQUEST`..`RESUME_COMPLETE`).
#[allow(clippy::too_many_arguments)]
pub async fn run_v2_resume_file(
    handle: &ClientResumeHandle,
    file_index: u32,
    local: LocalIdentity,
    client_identity: Option<TlsIdentity>,
    preferred_chunk_bytes: u32,
    mut cancel_rx: watch::Receiver<bool>,
    event_tx: mpsc::UnboundedSender<TransferEvent>,
    repaint_ctx: Option<egui::Context>,
) -> V2SendOutcome {
    let mut sm = TransferStateMachine::new(V2TransferState::Interrupted);
    let _ = sm.transition(V2TransferState::Resuming);

    let Some((selected, entry)) = handle.files.iter().find(|(_, e)| e.index == file_index) else {
        let ferr = FerrashError::new(ErrorCode::ResumeManifestMismatch, "Unknown file_index for resume");
        let _ = sm.transition(V2TransferState::Failed);
        return V2SendOutcome { final_state: sm.state(), transfer_id: handle.transfer_id.clone(), negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: None, error: Some(ferr) };
    };

    let total_bytes: u64 = handle
        .files
        .iter()
        .fold(0u64, |acc, (_, e)| acc.saturating_add(e.size_bytes));
    let summary_name = entry.name.clone();

    match std::fs::metadata(&selected.path) {
        Ok(meta) if meta.is_file() && meta.len() == entry.size_bytes => {}
        Ok(meta) => {
            let ferr = FerrashError::new(
                ErrorCode::ResumeManifestMismatch,
                format!(
                    "Source file '{}' changed size (expected {} bytes, found {} bytes).",
                    entry.name,
                    entry.size_bytes,
                    meta.len()
                ),
            );
            let _ = sm.transition(V2TransferState::Failed);
            emit_v2_failed(
                &event_tx,
                &repaint_ctx,
                TransferDirection::Sent,
                &handle.transfer_id,
                &handle.target_name,
                &summary_name,
                total_bytes,
                ferr.to_string(),
            );
            return V2SendOutcome {
                final_state: sm.state(),
                transfer_id: handle.transfer_id.clone(),
                negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES,
                resume_handle: None,
                error: Some(ferr),
            };
        }
        Err(e) => {
            let ferr = FerrashError::new(
                ErrorCode::ResumeManifestMismatch,
                format!("Source file '{}' is missing or unreadable: {e}", entry.name),
            );
            let _ = sm.transition(V2TransferState::Failed);
            emit_v2_failed(
                &event_tx,
                &repaint_ctx,
                TransferDirection::Sent,
                &handle.transfer_id,
                &handle.target_name,
                &summary_name,
                total_bytes,
                ferr.to_string(),
            );
            return V2SendOutcome {
                final_state: sm.state(),
                transfer_id: handle.transfer_id.clone(),
                negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES,
                resume_handle: None,
                error: Some(ferr),
            };
        }
    }

    emit_v2_progress(
        &event_tx,
        &repaint_ctx,
        TransferProgressUpdate {
            transfer_id: handle.transfer_id.clone(),
            direction: TransferDirection::Sent,
            peer_name: handle.target_name.clone(),
            current_file_name: entry.name.clone(),
            current_file_index: (file_index as usize) + 1,
            total_files: handle.files.len(),
            transferred_bytes: 0,
            total_bytes,
            speed_mb_s: 0.0,
            eta_seconds: None,
            status: TransferStatus::Resuming,
            detail_message: Some("Verifying partial file before resuming...".to_string()),
        },
    );

    let target_addr = SocketAddr::new(handle.target_ip, handle.target_port);
    let tcp = match timeout(CONNECT_TIMEOUT, TcpStream::connect(target_addr)).await {
        Ok(Ok(s)) => {
            let _ = s.set_nodelay(true);
            s
        }
        _ => {
            let ferr = FerrashError::new(ErrorCode::ConnTimeout, "Reconnect for resume failed.");
            let _ = sm.transition(V2TransferState::Failed);
            return V2SendOutcome { final_state: sm.state(), transfer_id: handle.transfer_id.clone(), negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: Some(handle.clone()), error: Some(ferr) };
        }
    };

    let (connector, _) = match build_tls_connector_with_alpn(
        handle.expected_fingerprint.clone(),
        client_identity.as_ref(),
        &[ALPN_V2],
    ) {
        Ok(c) => c,
        Err(e) => {
            let ferr = FerrashError::new(ErrorCode::TlsHandshakeFailed, e);
            let _ = sm.transition(V2TransferState::Failed);
            return V2SendOutcome { final_state: sm.state(), transfer_id: handle.transfer_id.clone(), negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: None, error: Some(ferr) };
        }
    };

    let mut tls = match timeout(HANDSHAKE_TIMEOUT, connector.connect(ferrash_server_name().unwrap(), tcp)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            let ferr = FerrashError::new(ErrorCode::TlsHandshakeFailed, e.to_string());
            let _ = sm.transition(V2TransferState::Failed);
            return V2SendOutcome { final_state: sm.state(), transfer_id: handle.transfer_id.clone(), negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: None, error: Some(ferr) };
        }
        Err(_) => {
            let ferr = FerrashError::new(ErrorCode::TlsHandshakeFailed, "TLS handshake timeout during resume.");
            let _ = sm.transition(V2TransferState::Failed);
            return V2SendOutcome { final_state: sm.state(), transfer_id: handle.transfer_id.clone(), negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: Some(handle.clone()), error: Some(ferr) };
        }
    };

    let mut next_msg_id: u32 = 1;
    let mut alloc_id = || {
        let id = next_msg_id;
        next_msg_id = next_msg_id.wrapping_add(1).max(1);
        id
    };
    let mut read_buf = vec![0u8; MAX_CHUNK_BYTES];

    // SESSION_HELLO -> SESSION_ACK
    let hello = SessionHello {
        protocol_minor: PROTOCOL_V2_MINOR,
        device_id: local.device_id,
        device_name: local.device_name,
        device_type: local.device_type,
        listen_port: local.listen_port,
        client_nonce: generate_csprng_hex_256(),
        min_chunk_bytes: MIN_CHUNK_BYTES as u32,
        preferred_chunk_bytes: preferred_chunk_bytes.clamp(MIN_CHUNK_BYTES as u32, MAX_CHUNK_BYTES as u32),
        max_chunk_bytes: MAX_CHUNK_BYTES as u32,
        capabilities: V2_CAPABILITIES.iter().map(|s| (*s).to_string()).collect(),
    };
    let hello_msg_id = alloc_id();
    let _ = write_v2_json(&mut tls, MsgType::SessionHello, 0, 0, hello_msg_id, &hello).await;
    let mut last_server_msg_id: u32 = 0;
    let negotiated_chunk = match timeout(HANDSHAKE_TIMEOUT, read_v2_frame_into(&mut tls, &mut read_buf, DEFAULT_CHUNK_BYTES)).await {
        Ok(Ok(f)) => {
            if let Err(ferr) = check_monotonic_peer_msg_id(&mut last_server_msg_id, f.header.msg_id) {
                graceful_tls_shutdown(&mut tls).await;
                let _ = sm.transition(V2TransferState::Failed);
                return V2SendOutcome { final_state: sm.state(), transfer_id: handle.transfer_id.clone(), negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: None, error: Some(ferr) };
            }
            match f.body {
                V2FrameBody::SessionAck(ack) if ack.in_reply_to != hello_msg_id => {
                    graceful_tls_shutdown(&mut tls).await;
                    let _ = sm.transition(V2TransferState::Failed);
                    return V2SendOutcome { final_state: sm.state(), transfer_id: handle.transfer_id.clone(), negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: None, error: Some(FerrashError::new(ErrorCode::UnexpectedMessage, "SESSION_ACK in_reply_to mismatch")) };
                }
                V2FrameBody::SessionAck(ack) if ack.accepted => ack.negotiated_chunk_bytes as usize,
                V2FrameBody::SessionAck(ack) => {
                    let code = ack.error_code.and_then(ErrorCode::from_u16).unwrap_or(ErrorCode::AuthFailed);
                    let ferr = FerrashError::new(code, ack.reason.unwrap_or_else(|| "Session rejected".into()));
                    graceful_tls_shutdown(&mut tls).await;
                    let _ = sm.transition(V2TransferState::Rejected);
                    return V2SendOutcome { final_state: sm.state(), transfer_id: handle.transfer_id.clone(), negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: None, error: Some(ferr) };
                }
                _ => {
                    graceful_tls_shutdown(&mut tls).await;
                    let _ = sm.transition(V2TransferState::Failed);
                    return V2SendOutcome { final_state: sm.state(), transfer_id: handle.transfer_id.clone(), negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: None, error: Some(FerrashError::new(ErrorCode::UnexpectedMessage, "Expected SESSION_ACK")) };
                }
            }
        }
        _ => {
            graceful_tls_shutdown(&mut tls).await;
            let _ = sm.transition(V2TransferState::Failed);
            return V2SendOutcome { final_state: sm.state(), transfer_id: handle.transfer_id.clone(), negotiated_chunk_bytes: DEFAULT_CHUNK_BYTES, resume_handle: Some(handle.clone()), error: Some(FerrashError::new(ErrorCode::TransferInterrupted, "SESSION_ACK failed")) };
        }
    };

    // 1. Send RESUME_REQUEST
    let stream_id = 1u32;
    let req = ResumeRequestV2 {
        transfer_id: handle.transfer_id.clone(),
        resume_token: handle.resume_token.clone(),
        manifest_sha256: handle.manifest_sha256.clone(),
        file_index,
        expected_size_bytes: entry.size_bytes,
    };
    if let Err(ferr) = write_v2_json(&mut tls, MsgType::ResumeRequest, 0, stream_id, alloc_id(), &req).await {
        graceful_tls_shutdown(&mut tls).await;
        let _ = sm.transition(V2TransferState::Failed);
        return V2SendOutcome { final_state: sm.state(), transfer_id: handle.transfer_id.clone(), negotiated_chunk_bytes: negotiated_chunk, resume_handle: Some(handle.clone()), error: Some(ferr) };
    }

    // 2. Read RESUME_ACCEPT or RESUME_REJECT
    let (accept, accept_msg_id) = match timeout(STREAM_IO_TIMEOUT, read_v2_frame_into(&mut tls, &mut read_buf, negotiated_chunk)).await {
        Ok(Ok(f)) => {
            if let Err(ferr) = check_monotonic_peer_msg_id(&mut last_server_msg_id, f.header.msg_id) {
                graceful_tls_shutdown(&mut tls).await;
                let _ = sm.transition(V2TransferState::Failed);
                return V2SendOutcome { final_state: sm.state(), transfer_id: handle.transfer_id.clone(), negotiated_chunk_bytes: negotiated_chunk, resume_handle: None, error: Some(ferr) };
            }
            match f.body {
                V2FrameBody::ResumeAccept(a) => (a, f.header.msg_id),
                V2FrameBody::ResumeReject(r) => {
                    let code = ErrorCode::from_u16(r.error_code).unwrap_or(ErrorCode::ResumeTokenInvalid);
                    let ferr = FerrashError::new(code, r.reason);
                    graceful_tls_shutdown(&mut tls).await;
                    let _ = sm.transition(V2TransferState::Rejected);
                    return V2SendOutcome { final_state: sm.state(), transfer_id: handle.transfer_id.clone(), negotiated_chunk_bytes: negotiated_chunk, resume_handle: None, error: Some(ferr) };
                }
                _ => {
                    graceful_tls_shutdown(&mut tls).await;
                    let _ = sm.transition(V2TransferState::Failed);
                    return V2SendOutcome { final_state: sm.state(), transfer_id: handle.transfer_id.clone(), negotiated_chunk_bytes: negotiated_chunk, resume_handle: None, error: Some(FerrashError::new(ErrorCode::UnexpectedMessage, "Expected RESUME_ACCEPT or RESUME_REJECT")) };
                }
            }
        }
        _ => {
            graceful_tls_shutdown(&mut tls).await;
            let _ = sm.transition(V2TransferState::Failed);
            return V2SendOutcome { final_state: sm.state(), transfer_id: handle.transfer_id.clone(), negotiated_chunk_bytes: negotiated_chunk, resume_handle: Some(handle.clone()), error: Some(FerrashError::new(ErrorCode::TransferInterrupted, "Resume response timeout")) };
        }
    };

    // 3. Verify local source file size and compute local SHA-256 over [0..resume_offset)
    let live_size = std::fs::metadata(&selected.path).map(|m| m.len()).unwrap_or(0);
    let prefix_check = if live_size == entry.size_bytes {
        compute_file_prefix_sha256(&selected.path, accept.resume_offset).ok()
    } else {
        None
    };

    let (prefix_matched, prefix_hasher) = match prefix_check {
        Some((local_prefix_sha, hasher))
            if local_prefix_sha.eq_ignore_ascii_case(&accept.prefix_sha256) =>
        {
            (true, Some(hasher))
        }
        _ => (false, None),
    };

    // 4. Send RESUME_STATUS
    let status = ResumeStatusV2 {
        transfer_id: handle.transfer_id.clone(),
        file_index,
        prefix_matched,
        resume_offset: accept.resume_offset,
        in_reply_to: Some(accept_msg_id),
    };
    let _ = write_v2_json(&mut tls, MsgType::ResumeStatus, 0, stream_id, alloc_id(), &status).await;

    if !prefix_matched {
        // Read receiver's RESUME_REJECT cleanup ack if sent
        let _ = timeout(Duration::from_secs(2), read_v2_frame_into(&mut tls, &mut read_buf, negotiated_chunk)).await;
        graceful_tls_shutdown(&mut tls).await;
        let _ = sm.transition(V2TransferState::Rejected);
        return V2SendOutcome {
            final_state: sm.state(),
            transfer_id: handle.transfer_id.clone(),
            negotiated_chunk_bytes: negotiated_chunk,
            resume_handle: None,
            error: Some(FerrashError::new(
                ErrorCode::ResumePrefixMismatch,
                "Source file modified or partial file corrupted; prefix SHA-256 mismatch.",
            )),
        };
    }

    // 5. Stream remaining bytes from `accept.resume_offset`
    let _ = sm.transition(V2TransferState::Transferring);
    let mut credit_remaining = accept.initial_window_bytes;
    let mut coalesced_buf = vec![0u8; FRAME_HEADER_LEN + CHUNK_SUBHEADER_LEN + negotiated_chunk];
    let mut tracker = SpeedTracker::start();
    let total_bytes: u64 = handle
        .files
        .iter()
        .fold(0u64, |acc, (_, e)| acc.saturating_add(e.size_bytes));
    let mut overall_sent = accept.resume_offset;

    match send_single_v2_file(
        &mut tls,
        stream_id,
        &handle.transfer_id,
        &handle.target_name,
        total_bytes,
        handle.files.len(),
        selected,
        entry,
        accept.resume_offset,
        prefix_hasher.unwrap(),
        negotiated_chunk,
        &mut credit_remaining,
        &mut coalesced_buf,
        &mut read_buf,
        &mut cancel_rx,
        &mut tracker,
        &mut overall_sent,
        &mut next_msg_id,
        &mut last_server_msg_id,
        &event_tx,
        &repaint_ctx,
    )
    .await
    {
        Ok(_) => {
            let resume_complete_ok = match timeout(
                STREAM_IO_TIMEOUT,
                read_v2_frame_into(&mut tls, &mut read_buf, negotiated_chunk),
            )
            .await
            {
                Ok(Ok(f)) => {
                    check_monotonic_peer_msg_id(&mut last_server_msg_id, f.header.msg_id).is_ok()
                        && matches!(f.body, V2FrameBody::ResumeComplete(c) if c.ok)
                }
                _ => false,
            };
            graceful_tls_shutdown(&mut tls).await;
            if resume_complete_ok {
                let _ = sm.transition(V2TransferState::Verifying);
                let _ = sm.transition(V2TransferState::Committing);
                let _ = sm.transition(V2TransferState::Completed);
                let _ = event_tx.send(TransferEvent::Completed {
                    transfer_id: handle.transfer_id.clone(),
                    direction: TransferDirection::Sent,
                    peer_name: handle.target_name.clone(),
                    summary_name,
                    total_bytes,
                    saved_paths: Vec::new(),
                });
                if let Some(c) = repaint_ctx {
                    c.request_repaint();
                }
                V2SendOutcome {
                    final_state: sm.state(),
                    transfer_id: handle.transfer_id.clone(),
                    negotiated_chunk_bytes: negotiated_chunk,
                    resume_handle: None,
                    error: None,
                }
            } else {
                let ferr = FerrashError::new(
                    ErrorCode::IntegrityMismatch,
                    "Did not receive RESUME_COMPLETE confirmation.",
                );
                let _ = sm.transition(V2TransferState::Failed);
                emit_v2_failed(
                    &event_tx,
                    &repaint_ctx,
                    TransferDirection::Sent,
                    &handle.transfer_id,
                    &handle.target_name,
                    &summary_name,
                    total_bytes,
                    ferr.to_string(),
                );
                V2SendOutcome {
                    final_state: sm.state(),
                    transfer_id: handle.transfer_id.clone(),
                    negotiated_chunk_bytes: negotiated_chunk,
                    resume_handle: None,
                    error: Some(ferr),
                }
            }
        }
        Err(SendFileAbort::Cancelled(reason)) => {
            graceful_tls_shutdown(&mut tls).await;
            let _ = sm.cancel();
            emit_v2_cancelled(
                &event_tx,
                &repaint_ctx,
                TransferDirection::Sent,
                &handle.transfer_id,
                &handle.target_name,
                &summary_name,
                total_bytes,
                reason,
            );
            V2SendOutcome { final_state: sm.state(), transfer_id: handle.transfer_id.clone(), negotiated_chunk_bytes: negotiated_chunk, resume_handle: None, error: None }
        }
        Err(SendFileAbort::Interrupted(ferr)) => {
            graceful_tls_shutdown(&mut tls).await;
            let _ = sm.transition(V2TransferState::Interrupted);
            emit_v2_interrupted(
                &event_tx,
                &repaint_ctx,
                TransferDirection::Sent,
                &handle.transfer_id,
                &handle.target_name,
                &summary_name,
                overall_sent,
                total_bytes,
                true,
                ferr.to_string(),
            );
            V2SendOutcome { final_state: sm.state(), transfer_id: handle.transfer_id.clone(), negotiated_chunk_bytes: negotiated_chunk, resume_handle: Some(handle.clone()), error: Some(ferr) }
        }
        Err(SendFileAbort::Failed(ferr)) => {
            graceful_tls_shutdown(&mut tls).await;
            let _ = sm.transition(V2TransferState::Failed);
            emit_v2_failed(
                &event_tx,
                &repaint_ctx,
                TransferDirection::Sent,
                &handle.transfer_id,
                &handle.target_name,
                &summary_name,
                total_bytes,
                ferr.to_string(),
            );
            V2SendOutcome { final_state: sm.state(), transfer_id: handle.transfer_id.clone(), negotiated_chunk_bytes: negotiated_chunk, resume_handle: None, error: Some(ferr) }
        }
    }
}

enum SendFileAbort {
    Cancelled(String),
    Interrupted(FerrashError),
    Failed(FerrashError),
}

#[allow(clippy::too_many_arguments)]
async fn send_single_v2_file<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    stream_id: u32,
    transfer_id: &str,
    target_name: &str,
    total_bytes: u64,
    total_files: usize,
    selected: &SelectedFile,
    entry: &FileEntryV2,
    start_offset: u64,
    mut hasher: Sha256,
    negotiated_chunk: usize,
    credit_remaining: &mut u32,
    coalesced_buf: &mut [u8],
    read_buf: &mut [u8],
    cancel_rx: &mut watch::Receiver<bool>,
    tracker: &mut SpeedTracker,
    overall_sent: &mut u64,
    next_msg_id: &mut u32,
    last_server_msg_id: &mut u32,
    event_tx: &mpsc::UnboundedSender<TransferEvent>,
    repaint_ctx: &Option<egui::Context>,
) -> Result<String, SendFileAbort> {
    let mut alloc_id = || {
        let id = *next_msg_id;
        *next_msg_id = next_msg_id.wrapping_add(1).max(1);
        id
    };

    let fs = FileStartV2 {
        transfer_id: transfer_id.to_string(),
        file_index: entry.index,
        start_offset,
        size_bytes: entry.size_bytes,
    };
    timeout(
        STREAM_IO_TIMEOUT,
        write_v2_json(stream, MsgType::FileStart, 0, stream_id, alloc_id(), &fs),
    )
    .await
    .map_err(|_| SendFileAbort::Interrupted(FerrashError::new(ErrorCode::TransferInterrupted, "FILE_START timeout")))?
    .map_err(SendFileAbort::Interrupted)?;

    let mut file_reader = std::fs::File::open(&selected.path)
        .and_then(|mut f| {
            if start_offset > 0 {
                f.seek(SeekFrom::Start(start_offset))?;
            }
            Ok(std::io::BufReader::with_capacity(256 * 1024, f))
        })
        .map_err(|e| {
            SendFileAbort::Failed(FerrashError::new(
                ErrorCode::StorageIoError,
                format!("Cannot open '{}': {e}", entry.name),
            ))
        })?;

    let mut current_offset = start_offset;
    let payload_start = FRAME_HEADER_LEN + CHUNK_SUBHEADER_LEN;
    let payload_end = payload_start + negotiated_chunk;

    loop {
        if *cancel_rx.borrow() {
            send_v2_cancel(stream, stream_id, alloc_id(), transfer_id, false, "Transfer cancelled by sender.").await;
            return Err(SendFileAbort::Cancelled("Transfer cancelled by sender.".to_string()));
        }

        let n = file_reader
            .read(&mut coalesced_buf[payload_start..payload_end])
            .map_err(|e| {
                SendFileAbort::Failed(FerrashError::new(
                    ErrorCode::StorageIoError,
                    format!("Disk read error on '{}': {e}", entry.name),
                ))
            })?;
        if n == 0 {
            break;
        }

        // Detect file growing while transferring (modification during transfer).
        if current_offset.saturating_add(n as u64) > entry.size_bytes {
            let ferr = FerrashError::new(
                ErrorCode::IntegrityMismatch,
                format!("Source file '{}' changed size during transfer.", entry.name),
            );
            send_v2_error(stream, stream_id, alloc_id(), &ferr).await;
            return Err(SendFileAbort::Failed(ferr));
        }

        // Credit-based flow control with absolute deadline & tiny/zero-credit guard (F9).
        if (*credit_remaining as usize) < n {
            let credit_deadline = tokio::time::Instant::now() + WINDOW_WAIT_DEADLINE;
            let mut tiny_credits: usize = 0;
            let mut unexpected_frames: usize = 0;
            while (*credit_remaining as usize) < n {
                // Flush any buffered stream bytes so receiver receives all chunks needed to replenish credit.
                let _ = timeout(STREAM_IO_TIMEOUT, stream.flush()).await;
                match wait_v2_frame_until(stream, read_buf, negotiated_chunk, cancel_rx, credit_deadline).await {
                    WaitOutcome::Frame(f) => {
                        if let Err(ferr) = check_monotonic_peer_msg_id(last_server_msg_id, f.header.msg_id) {
                            send_v2_error(stream, stream_id, alloc_id(), &ferr).await;
                            return Err(SendFileAbort::Failed(ferr));
                        }
                        match f.body {
                        V2FrameBody::WindowUpdate { credit_bytes } => {
                            if credit_bytes == 0 {
                                let ferr = FerrashError::new(
                                    ErrorCode::MalformedFrame,
                                    "Received zero-byte WINDOW_UPDATE credit.",
                                );
                                send_v2_error(stream, stream_id, alloc_id(), &ferr).await;
                                return Err(SendFileAbort::Failed(ferr));
                            }
                            if credit_bytes < MIN_USEFUL_WINDOW_CREDIT {
                                tiny_credits += 1;
                                if tiny_credits >= MAX_CONSECUTIVE_TINY_CREDITS {
                                    let ferr = FerrashError::new(
                                        ErrorCode::TransferInterrupted,
                                        "Peer sent excessive tiny WINDOW_UPDATE credits.",
                                    );
                                    send_v2_error(stream, stream_id, alloc_id(), &ferr).await;
                                    return Err(SendFileAbort::Interrupted(ferr));
                                }
                            } else {
                                tiny_credits = 0;
                            }
                            *credit_remaining = credit_remaining
                                .saturating_add(credit_bytes)
                                .min(MAX_CREDIT_WINDOW);
                        }
                        V2FrameBody::TransferCancel(c) => {
                            return Err(SendFileAbort::Cancelled(c.reason));
                        }
                        V2FrameBody::Error(e) => {
                            let code = ErrorCode::from_u16(e.error_code).unwrap_or(ErrorCode::MalformedFrame);
                            return Err(SendFileAbort::Failed(FerrashError::new(code, e.message)));
                        }
                        _ => {
                            unexpected_frames += 1;
                            if unexpected_frames >= MAX_CONSECUTIVE_NON_DATA_FRAMES {
                                let ferr = FerrashError::new(
                                    ErrorCode::UnexpectedMessage,
                                    "Too many unexpected frames while waiting for WINDOW_UPDATE.",
                                );
                                send_v2_error(stream, stream_id, alloc_id(), &ferr).await;
                                return Err(SendFileAbort::Failed(ferr));
                            }
                        }
                        }
                    }
                    WaitOutcome::Cancelled => {
                        send_v2_cancel(stream, stream_id, alloc_id(), transfer_id, false, "Transfer cancelled by sender.").await;
                        return Err(SendFileAbort::Cancelled("Transfer cancelled by sender.".to_string()));
                    }
                    WaitOutcome::Error(ferr) => return Err(SendFileAbort::Interrupted(ferr)),
                }
            }
        }

        hasher.update(&coalesced_buf[payload_start..payload_start + n]);
        timeout(
            STREAM_IO_TIMEOUT,
            write_v2_chunk_in_place(
                stream,
                stream_id,
                alloc_id(),
                entry.index,
                current_offset,
                coalesced_buf,
                n,
                negotiated_chunk,
            ),
        )
        .await
        .map_err(|_| SendFileAbort::Interrupted(FerrashError::new(ErrorCode::TransferInterrupted, "Chunk write timeout")))?
        .map_err(SendFileAbort::Interrupted)?;

        *credit_remaining = credit_remaining.saturating_sub(n as u32);
        current_offset += n as u64;
        *overall_sent = overall_sent.saturating_add(n as u64);

        if tracker.should_emit() {
            let (speed, eta) = tracker.metrics(*overall_sent, total_bytes);
            emit_v2_progress(
                event_tx,
                repaint_ctx,
                TransferProgressUpdate {
                    transfer_id: transfer_id.to_string(),
                    direction: TransferDirection::Sent,
                    peer_name: target_name.to_string(),
                    current_file_name: entry.name.clone(),
                    current_file_index: entry.index as usize + 1,
                    total_files,
                    transferred_bytes: *overall_sent,
                    total_bytes,
                    speed_mb_s: speed,
                    eta_seconds: eta,
                    status: TransferStatus::Transferring,
                    detail_message: Some(format!(
                        "Sending file {} of {}...",
                        entry.index + 1,
                        total_files
                    )),
                },
            );
        }
    }

    // Detect file shrinking while transferring.
    if current_offset != entry.size_bytes {
        let ferr = FerrashError::new(
            ErrorCode::IntegrityMismatch,
            format!("Source file '{}' shrank during transfer.", entry.name),
        );
        send_v2_error(stream, stream_id, alloc_id(), &ferr).await;
        return Err(SendFileAbort::Failed(ferr));
    }

    let sha256 = digest_to_hex(&hasher.finalize());
    let done = FileDoneV2 {
        transfer_id: transfer_id.to_string(),
        file_index: entry.index,
        bytes_sent: current_offset,
        sha256: sha256.clone(),
    };
    timeout(
        STREAM_IO_TIMEOUT,
        write_v2_json(stream, MsgType::FileDone, 0, stream_id, alloc_id(), &done),
    )
    .await
    .map_err(|_| SendFileAbort::Interrupted(FerrashError::new(ErrorCode::TransferInterrupted, "FILE_DONE timeout")))?
    .map_err(SendFileAbort::Interrupted)?;

    // Read frames until FILE_VERIFIED (draining any trailing WINDOW_UPDATEs cleanly).
    loop {
        match wait_v2_frame(stream, read_buf, negotiated_chunk, cancel_rx).await {
            WaitOutcome::Frame(f) => {
                if let Err(ferr) = check_monotonic_peer_msg_id(last_server_msg_id, f.header.msg_id) {
                    send_v2_error(stream, stream_id, alloc_id(), &ferr).await;
                    return Err(SendFileAbort::Failed(ferr));
                }
                match f.body {
                    V2FrameBody::WindowUpdate { credit_bytes } => {
                        *credit_remaining = credit_remaining
                            .saturating_add(credit_bytes)
                            .min(MAX_CREDIT_WINDOW);
                    }
                    V2FrameBody::FileVerified(v) => {
                        if v.transfer_id != transfer_id || v.file_index != entry.index {
                            return Err(SendFileAbort::Failed(FerrashError::new(
                                ErrorCode::UnexpectedMessage,
                                "FILE_VERIFIED file_index mismatch.",
                            )));
                        }
                        if v.ok {
                            return Ok(sha256);
                        }
                        let code = v
                            .error_code
                            .and_then(ErrorCode::from_u16)
                            .unwrap_or(ErrorCode::IntegrityMismatch);
                        return Err(SendFileAbort::Failed(FerrashError::new(
                            code,
                            v.message.unwrap_or_else(|| "File verification failed.".to_string()),
                        )));
                    }
                    V2FrameBody::TransferCancel(c) => return Err(SendFileAbort::Cancelled(c.reason)),
                    V2FrameBody::Error(e) => {
                        let code = ErrorCode::from_u16(e.error_code).unwrap_or(ErrorCode::MalformedFrame);
                        return Err(SendFileAbort::Failed(FerrashError::new(code, e.message)));
                    }
                    _ => {
                        return Err(SendFileAbort::Failed(FerrashError::new(
                            ErrorCode::UnexpectedMessage,
                            "Unexpected frame waiting for FILE_VERIFIED.",
                        )));
                    }
                }
            }
            WaitOutcome::Cancelled => {
                send_v2_cancel(stream, stream_id, alloc_id(), transfer_id, false, "Transfer cancelled by sender.").await;
                return Err(SendFileAbort::Cancelled("Transfer cancelled by sender.".to_string()));
            }
            WaitOutcome::Error(ferr) => return Err(SendFileAbort::Interrupted(ferr)),
        }
    }
}

/// Performs a lightweight ALPN-negotiated handshake probe (`ferrash/2` with automatic v1 fallback).
pub async fn connect_and_handshake_v2_or_v1(
    ip: IpAddr,
    port: u16,
    local: &LocalIdentity,
    is_manual: bool,
    expected_fingerprint: Option<String>,
    client_identity: Option<&TlsIdentity>,
) -> Result<(Device, bool), String> {
    if !AppConfig::is_valid_port(port) {
        return Err("Port must be between 1024 and 65535.".to_string());
    }

    let target = SocketAddr::new(ip, port);
    log_security_or_net(
        "Handshake",
        "tcp_connect_started",
        &[
            ("target", &target.to_string()),
            ("family", if ip.is_ipv4() { "IPv4" } else { "IPv6" }),
        ],
    );
    let tcp = match timeout(CONNECT_TIMEOUT, TcpStream::connect(target)).await {
        Ok(Ok(s)) => {
            let _ = s.set_nodelay(true);
            s
        }
        Ok(Err(err)) => {
            log_security_or_net(
                "Handshake",
                "TCP_CONNECT_FAILURE",
                &[
                    ("target", &target.to_string()),
                    ("kind", &format!("{:?}", err.kind())),
                    ("err", &err.to_string()),
                ],
            );
            return Err(format!("Could not connect to {target}: {err}"));
        }
        Err(_) => {
            log_security_or_net(
                "Handshake",
                "TCP_TIMEOUT",
                &[("target", &target.to_string())],
            );
            return Err(format!("Connection to {target} timed out."));
        }
    };

    let (connector, captured_fp) = build_tls_connector_with_alpn(
        expected_fingerprint,
        client_identity,
        &[ALPN_V2, ALPN_V1],
    )?;
    let server_name = ferrash_server_name()?;
    let mut tls = match timeout(HANDSHAKE_TIMEOUT, connector.connect(server_name, tcp)).await {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => return Err(format!("TLS 1.3 handshake failed with {target}: {err}")),
        Err(_) => return Err(format!("TLS 1.3 handshake with {target} timed out.")),
    };

    if tls.get_ref().1.alpn_protocol() == Some(ALPN_V2) {
        let hello = SessionHello {
            protocol_minor: PROTOCOL_V2_MINOR,
            device_id: local.device_id.clone(),
            device_name: local.device_name.clone(),
            device_type: local.device_type,
            listen_port: local.listen_port,
            client_nonce: generate_csprng_hex_256(),
            min_chunk_bytes: MIN_CHUNK_BYTES as u32,
            preferred_chunk_bytes: PREFERRED_CHUNK_BYTES as u32,
            max_chunk_bytes: MAX_CHUNK_BYTES as u32,
            capabilities: V2_CAPABILITIES.iter().map(|s| (*s).to_string()).collect(),
        };
        timeout(
            HANDSHAKE_TIMEOUT,
            write_v2_json(&mut tls, MsgType::SessionHello, 0, 0, 1, &hello),
        )
        .await
        .map_err(|_| "Timed out sending v2 SESSION_HELLO.".to_string())?
        .map_err(|e| e.to_string())?;

        let mut buf = vec![0u8; 16 * 1024];
        let ack_frame = timeout(
            HANDSHAKE_TIMEOUT,
            read_v2_frame_into(&mut tls, &mut buf, DEFAULT_CHUNK_BYTES),
        )
        .await
        .map_err(|_| "Timed out waiting for v2 SESSION_ACK.".to_string())?
        .map_err(|e| e.to_string())?;

        let _ = write_v2_json(
            &mut tls,
            MsgType::SessionClose,
            FLAG_END_STREAM,
            0,
            2,
            &SessionClose { reason: None },
        )
        .await;
        graceful_tls_shutdown(&mut tls).await;

        match ack_frame.body {
            V2FrameBody::SessionAck(ack) => {
                if ack_frame.header.msg_id == 0 {
                    return Err("Remote peer SESSION_ACK msg_id must be non-zero.".to_string());
                }
                if ack.in_reply_to != 1 {
                    return Err("Remote peer SESSION_ACK in_reply_to mismatch.".to_string());
                }
                if !ack.accepted {
                    return Err(ack
                        .reason
                        .unwrap_or_else(|| "Remote peer rejected v2 session.".to_string()));
                }
                if ack.device_id == local.device_id {
                    return Err("This address belongs to your own computer.".to_string());
                }
                return Ok((
                    Device {
                        id: ack.device_id,
                        name: ack.device_name,
                        device_type: ack.device_type,
                        ip_address: ip.to_string(),
                        candidate_ips: vec![ip.to_string()],
                        port,
                        protocol_version: format!("2.{}", ack.protocol_minor),
                        status: ConnectionStatus::Connected,
                        is_manual,
                        mdns_fullname: None,
                        last_error: None,
                        cert_fingerprint: captured_fp.get(),
                        receive_ready: true,
                    },
                    true,
                ));
            }
            V2FrameBody::Error(e) => return Err(e.message),
            _ => return Err("Unexpected response to v2 SESSION_HELLO.".to_string()),
        }
    }

    // Legacy v1 peer (ALPN == None or Some("ferrash/1")): execute v1 Hello/HelloAck over the SAME TLS stream!
    let hello_v1 = crate::network::protocol::ProtocolMessage::Hello {
        device_id: local.device_id.clone(),
        device_name: local.device_name.clone(),
        device_type: local.device_type,
        protocol_version: crate::config::PROTOCOL_VERSION.to_string(),
        listen_port: local.listen_port,
        cert_fingerprint: Some(local.cert_fingerprint.clone()),
        capabilities: crate::network::protocol::STAGE3_CAPABILITIES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    };
    timeout(
        HANDSHAKE_TIMEOUT,
        crate::network::protocol::write_frame(&mut tls, &hello_v1),
    )
    .await
    .map_err(|_| "Timed out sending v1 Hello.".to_string())?
    .map_err(|e| e.to_string())?;

    let reply = timeout(
        HANDSHAKE_TIMEOUT,
        crate::network::protocol::read_frame(&mut tls),
    )
    .await
    .map_err(|_| "Timed out waiting for v1 HelloAck.".to_string())?
    .map_err(|e| e.to_string())?;

    graceful_tls_shutdown(&mut tls).await;

    match reply {
        crate::network::protocol::ProtocolMessage::HelloAck {
            device_id,
            device_name,
            device_type,
            protocol_version,
            accepted,
            reason,
            ..
        } => {
            if !accepted {
                return Err(reason.unwrap_or_else(|| "Handshake rejected.".to_string()));
            }
            if device_id == local.device_id {
                return Err("This address belongs to your own computer.".to_string());
            }
            Ok((
                Device {
                    id: device_id,
                    name: device_name,
                    device_type,
                    ip_address: ip.to_string(),
                    candidate_ips: vec![ip.to_string()],
                    port,
                    protocol_version,
                    status: ConnectionStatus::Connected,
                    is_manual,
                    mdns_fullname: None,
                    last_error: None,
                    cert_fingerprint: captured_fp.get(),
                    receive_ready: true,
                },
                false,
            ))
        }
        crate::network::protocol::ProtocolMessage::Error { message, .. } => Err(message),
        _ => Err("Unexpected v1 handshake response.".to_string()),
    }
}

enum WaitOutcome {
    Frame(crate::network::protocol_v2::V2Frame),
    Cancelled,
    Error(FerrashError),
}

async fn wait_v2_frame<S: AsyncRead + Unpin>(
    stream: &mut S,
    chunk_buf: &mut [u8],
    negotiated_chunk: usize,
    cancel_rx: &mut watch::Receiver<bool>,
) -> WaitOutcome {
    wait_v2_frame_until(
        stream,
        chunk_buf,
        negotiated_chunk,
        cancel_rx,
        tokio::time::Instant::now() + STREAM_IO_TIMEOUT,
    )
    .await
}

async fn wait_v2_frame_until<S: AsyncRead + Unpin>(
    stream: &mut S,
    chunk_buf: &mut [u8],
    negotiated_chunk: usize,
    cancel_rx: &mut watch::Receiver<bool>,
    deadline: tokio::time::Instant,
) -> WaitOutcome {
    if *cancel_rx.borrow() {
        return WaitOutcome::Cancelled;
    }
    tokio::select! {
        changed = cancel_rx.changed() => {
            if changed.is_ok() && *cancel_rx.borrow() {
                WaitOutcome::Cancelled
            } else {
                WaitOutcome::Error(FerrashError::new(ErrorCode::TransferInterrupted, "Cancel channel closed"))
            }
        }
        res = tokio::time::timeout_at(deadline, read_v2_frame_into(stream, chunk_buf, negotiated_chunk)) => {
            match res {
                Ok(Ok(f)) => WaitOutcome::Frame(f),
                Ok(Err(e)) => WaitOutcome::Error(e),
                Err(_) => WaitOutcome::Error(FerrashError::new(ErrorCode::TransferInterrupted, "Stream I/O timeout")),
            }
        }
    }
}

fn check_monotonic_peer_msg_id(last_msg_id: &mut u32, incoming_msg_id: u32) -> Result<(), FerrashError> {
    if incoming_msg_id <= *last_msg_id {
        return Err(FerrashError::new(
            ErrorCode::MalformedFrame,
            format!(
                "Non-monotonic peer msg_id: expected > {}, got {}",
                *last_msg_id, incoming_msg_id
            ),
        ));
    }
    *last_msg_id = incoming_msg_id;
    Ok(())
}

async fn send_v2_reject<S: AsyncWrite + Unpin>(
    stream: &mut S,
    stream_id: u32,
    msg_id: u32,
    transfer_id: &str,
    code: ErrorCode,
    reason: &str,
) {
    let msg = TransferDecisionV2 {
        transfer_id: transfer_id.to_string(),
        accepted: false,
        initial_window_bytes: 0,
        max_in_flight_files: 0,
        resume_token: None,
        resume_expires_unix: None,
        error_code: Some(code.as_u16()),
        reason: Some(reason.to_string()),
    };
    let _ = timeout(
        Duration::from_secs(2),
        write_v2_json(
            stream,
            MsgType::TransferDecision,
            FLAG_END_STREAM | FLAG_PRIORITY,
            stream_id,
            msg_id,
            &msg,
        ),
    )
    .await;
}

async fn send_v2_cancel<S: AsyncWrite + Unpin>(
    stream: &mut S,
    stream_id: u32,
    msg_id: u32,
    transfer_id: &str,
    keep_partial: bool,
    reason: &str,
) {
    let msg = TransferCancelV2 {
        transfer_id: transfer_id.to_string(),
        error_code: ErrorCode::ReceiverRejected.as_u16(),
        keep_partial_for_resume: keep_partial,
        reason: reason.to_string(),
    };
    let _ = timeout(
        Duration::from_secs(2),
        write_v2_json(
            stream,
            MsgType::TransferCancel,
            FLAG_END_STREAM | FLAG_PRIORITY,
            stream_id,
            msg_id,
            &msg,
        ),
    )
    .await;
}

fn alloc_msg_id(counter: &mut u32) -> u32 {
    let id = *counter;
    *counter = counter.wrapping_add(1).max(1);
    id
}

async fn send_v2_error<S: AsyncWrite + Unpin>(
    stream: &mut S,
    stream_id: u32,
    msg_id: u32,
    err: &FerrashError,
) {
    let msg = ErrorV2 {
        error_code: err.code.as_u16(),
        symbolic_code: err.code.symbolic().to_string(),
        message: err.message.clone(),
    };
    let _ = timeout(
        Duration::from_secs(2),
        write_v2_json(
            stream,
            MsgType::Error,
            FLAG_END_STREAM | FLAG_PRIORITY,
            stream_id,
            msg_id,
            &msg,
        ),
    )
    .await;
}

fn emit_v2_progress(
    tx: &mpsc::UnboundedSender<TransferEvent>,
    repaint_ctx: &Option<egui::Context>,
    update: TransferProgressUpdate,
) {
    let _ = tx.send(TransferEvent::Progress(update));
    if let Some(ctx) = repaint_ctx {
        ctx.request_repaint();
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_v2_cancelled(
    tx: &mpsc::UnboundedSender<TransferEvent>,
    repaint_ctx: &Option<egui::Context>,
    direction: TransferDirection,
    transfer_id: &str,
    peer_name: &str,
    summary_name: &str,
    total_bytes: u64,
    reason: String,
) {
    let _ = tx.send(TransferEvent::Cancelled {
        transfer_id: transfer_id.to_string(),
        direction,
        peer_name: peer_name.to_string(),
        summary_name: summary_name.to_string(),
        total_bytes,
        reason,
    });
    if let Some(ctx) = repaint_ctx {
        ctx.request_repaint();
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_v2_interrupted(
    tx: &mpsc::UnboundedSender<TransferEvent>,
    repaint_ctx: &Option<egui::Context>,
    direction: TransferDirection,
    transfer_id: &str,
    peer_name: &str,
    summary_name: &str,
    transferred_bytes: u64,
    total_bytes: u64,
    can_resume: bool,
    error: String,
) {
    let _ = tx.send(TransferEvent::Interrupted {
        transfer_id: transfer_id.to_string(),
        direction,
        peer_name: peer_name.to_string(),
        summary_name: summary_name.to_string(),
        transferred_bytes,
        total_bytes,
        can_resume,
        error,
    });
    if let Some(ctx) = repaint_ctx {
        ctx.request_repaint();
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_v2_failed(
    tx: &mpsc::UnboundedSender<TransferEvent>,
    repaint_ctx: &Option<egui::Context>,
    direction: TransferDirection,
    transfer_id: &str,
    peer_name: &str,
    summary_name: &str,
    total_bytes: u64,
    error: String,
) {
    let _ = tx.send(TransferEvent::Failed {
        transfer_id: transfer_id.to_string(),
        direction,
        peer_name: peer_name.to_string(),
        summary_name: summary_name.to_string(),
        total_bytes,
        error,
    });
    if let Some(ctx) = repaint_ctx {
        ctx.request_repaint();
    }
}
